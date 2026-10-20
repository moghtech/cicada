package provider

import (
	"context"
	"net/http"
	"sort"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/providerserver"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	rschema "github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	"github.com/moghtech/terraform-provider-cicada/internal/client"
)

// The write-only twins (D21): every credential Core never returns has
// a `<attr>_wo` (Terraform 1.11+), which Terraform keeps out of the plan
// and the state, with a `<attr>_wo_version` deciding when it is sent;
// the plain attribute stays for Terraform / OpenTofu without write-only
// attributes.

// writeOnlyTwins are the attributes with a twin, by resource.
var writeOnlyTwins = []struct {
	typeName string
	r        func() resource.Resource
	plain    []string
}{
	{"cicada_secret_provider", newSecretProviderResource, []string{"credential"}},
	{"cicada_filesystem_provider", newFilesystemProviderResource, []string{"credential"}},
	{"cicada_key_provider", newKeyProviderResource, []string{"credential", "certificate", "certificate_key"}},
	{"cicada_login_provider", newLoginProviderResource, []string{"client_secret"}},
	{"cicada_user", newUserResource, []string{"password"}},
}

// tfInt is a raw configuration number.
func tfInt(i int64) tftypes.Value { return tftypes.NewValue(tftypes.Number, i) }

// TestWriteOnlyTwinsSchema checks each credential Core never returns
// has its sensitive, optional write-only twin next to the plain
// attribute (kept, sensitive, in state), and an optional version which
// is neither (it is the twin's change detector, kept in state), and
// that nothing else is write-only.
func TestWriteOnlyTwinsSchema(t *testing.T) {
	for _, c := range writeOnlyTwins {
		s := resourceSchemaOf(t, c.r())
		var writeOnly, want []string
		for name, a := range s.Attributes {
			if a.IsWriteOnly() {
				writeOnly = append(writeOnly, name)
			}
		}
		for _, plain := range c.plain {
			want = append(want, plain+"_wo")
			if p, ok := s.Attributes[plain]; !ok || p.IsWriteOnly() || !p.IsSensitive() {
				t.Errorf("%s.%s: the plain attribute must stay, sensitive, for Terraform without write-only attributes", c.typeName, plain)
			}
			if twin, ok := s.Attributes[plain+"_wo"]; !ok || !twin.IsSensitive() || !twin.IsOptional() || twin.IsComputed() {
				t.Errorf("%s.%s_wo: want an optional, sensitive write-only attribute", c.typeName, plain)
			}
			version, ok := s.Attributes[plain+"_wo_version"].(rschema.Int64Attribute)
			if !ok || !version.IsOptional() || version.IsComputed() || version.IsWriteOnly() || version.IsSensitive() {
				t.Errorf("%s.%s_wo_version: want an optional number kept in state", c.typeName, plain)
			}
		}
		sort.Strings(writeOnly)
		sort.Strings(want)
		if strings.Join(writeOnly, ",") != strings.Join(want, ",") {
			t.Errorf("%s: write-only attributes %v, want %v", c.typeName, writeOnly, want)
		}
	}
}

// validateDiags runs the server's config validation of typeName, as a
// Terraform taking write-only attributes or not asks for it.
func validateDiags(t *testing.T, typeName string, r resource.Resource, set map[string]tftypes.Value, writeOnly bool) []*tfprotov6.Diagnostic {
	t.Helper()
	ctx := context.Background()
	typ := resourceSchemaOf(t, r).Type().TerraformType(ctx)
	config, err := tfprotov6.NewDynamicValue(typ, rawObject(t, typ, set))
	if err != nil {
		t.Fatal(err)
	}
	res, err := providerserver.NewProtocol6(New("test")())().ValidateResourceConfig(ctx, &tfprotov6.ValidateResourceConfigRequest{
		TypeName: typeName, Config: &config,
		ClientCapabilities: &tfprotov6.ValidateResourceConfigClientCapabilities{WriteOnlyAttributesAllowed: writeOnly},
	})
	if err != nil {
		t.Fatal(err)
	}
	return res.Diagnostics
}

// TestWriteOnlyTwinsValidateConfig checks the config rules of the
// twins: a twin goes with its version (both or neither), takes the
// plain attribute's place in its exactly-one-of / conflict rules (never
// both), and counts as the credential everywhere the plain one does (a
// required credential, a bootstrap key, a Cicada credential's format,
// checked on the twin); a Terraform without write-only attributes is
// refused the twin, by the framework, and keeps the plain attribute.
func TestWriteOnlyTwinsValidateConfig(t *testing.T) {
	vault := map[string]tftypes.Value{
		"name": tfString("vault"), "kind": tfString("Vault"), "endpoint": tfString("https://vault.example.com"),
	}
	twin := map[string]tftypes.Value{"credential_wo": tfString("token"), "credential_wo_version": tfInt(1)}
	signing := map[string]tftypes.Value{
		"name": tfString("remote"), "kind": tfString("Cicada"), "endpoint": tfString("https://cicada.example.com"),
		"credential_wo_version": tfInt(1),
	}
	keyed := map[string]tftypes.Value{"encryption_key": tfString("enckey_1")}
	ovh := map[string]tftypes.Value{
		"name": tfString("okms"), "kind": tfString("OvhKms"), "endpoint": tfString("https://eu-west-rbx.okms.ovh.net"),
		"kms_id": tfString("kms"), "encryption_key": tfString("enckey_1"),
	}
	github := map[string]tftypes.Value{"name": tfString("GitHub"), "kind": tfString("Github"), "client_id": tfString("client")}
	user := map[string]tftypes.Value{"username": tfString("alice")}
	for _, c := range []struct {
		name, typeName string
		r              resource.Resource
		set            map[string]tftypes.Value
		// refused is the attribute an error is on ("" accepted, "*" any).
		refused string
	}{
		{"secret provider, twin", "cicada_secret_provider", &secretProviderResource{}, merge(vault, twin), ""},
		{"secret provider, twin under a key", "cicada_secret_provider", &secretProviderResource{}, merge(merge(vault, twin), keyed), ""},
		{"secret provider, plain and twin", "cicada_secret_provider", &secretProviderResource{},
			merge(merge(vault, twin), map[string]tftypes.Value{"credential": tfString("token")}), "*"},
		{"secret provider, twin without version", "cicada_secret_provider", &secretProviderResource{},
			merge(vault, map[string]tftypes.Value{"credential_wo": tfString("token")}), "credential_wo"},
		{"secret provider, version without twin", "cicada_secret_provider", &secretProviderResource{},
			merge(vault, map[string]tftypes.Value{"credential": tfString("token"), "credential_wo_version": tfInt(1)}), "credential_wo_version"},
		{"secret provider, twin and token file", "cicada_secret_provider", &secretProviderResource{},
			merge(merge(vault, twin), map[string]tftypes.Value{"token_path": tfString("/t")}), "*"},
		{"secret provider, no credential", "cicada_secret_provider", &secretProviderResource{}, vault, "*"},
		{"secret provider, twin and workload identity", "cicada_secret_provider", &secretProviderResource{},
			merge(merge(vault, twin), map[string]tftypes.Value{"jwt_path": tfString("/j"), "role": tfString("cicada")}), "jwt_path"},
		{"secret provider, workload identity alone", "cicada_secret_provider", &secretProviderResource{},
			merge(vault, map[string]tftypes.Value{"jwt_path": tfString("/j"), "role": tfString("cicada")}), ""},
		{"secret provider, key without credential", "cicada_secret_provider", &secretProviderResource{},
			merge(merge(vault, keyed), map[string]tftypes.Value{"token_path": tfString("/t")}), "encryption_key"},
		{"cicada secret provider, public key as the twin", "cicada_secret_provider", &secretProviderResource{},
			merge(signing, map[string]tftypes.Value{"credential_wo": tfString(testPublicKey)}), "credential_wo"},
		{"cicada secret provider, signing key as the twin", "cicada_secret_provider", &secretProviderResource{},
			merge(signing, map[string]tftypes.Value{"credential_wo": tfString(testSigningKey)}), ""},
		{"cicada filesystem provider, twin", "cicada_filesystem_provider", &filesystemProviderResource{},
			merge(signing, map[string]tftypes.Value{"credential_wo": tfString(testSigningKey)}), ""},
		{"cicada filesystem provider, no credential", "cicada_filesystem_provider", &filesystemProviderResource{},
			merge(signing, map[string]tftypes.Value{"credential_wo_version": omit}), "kind"},
		{"cicada filesystem provider, twin and workload identity", "cicada_filesystem_provider", &filesystemProviderResource{},
			merge(signing, map[string]tftypes.Value{"credential_wo": tfString(testSigningKey), "jwt_path": tfString("/j")}), "jwt_path"},
		{"cicada filesystem provider, workload identity alone", "cicada_filesystem_provider", &filesystemProviderResource{},
			merge(signing, map[string]tftypes.Value{"credential_wo_version": omit, "jwt_path": tfString("/j")}), ""},
		{"git filesystem provider, twin and token file", "cicada_filesystem_provider", &filesystemProviderResource{},
			merge(map[string]tftypes.Value{"name": tfString("github"), "endpoint": tfString("https://github.com"), "token_path": tfString("/t")}, twin), "*"},
		{"git filesystem provider, twin under a key", "cicada_filesystem_provider", &filesystemProviderResource{},
			merge(merge(map[string]tftypes.Value{"name": tfString("github"), "endpoint": tfString("https://github.com")}, twin), keyed), ""},
		{"key provider, twin", "cicada_key_provider", &keyProviderResource{}, merge(merge(vault, twin), keyed), ""},
		{"key provider, twin without a bootstrap key", "cicada_key_provider", &keyProviderResource{}, merge(vault, twin), "encryption_key"},
		{"key provider, plain and twin", "cicada_key_provider", &keyProviderResource{},
			merge(merge(merge(vault, twin), keyed), map[string]tftypes.Value{"credential": tfString("token")}), "*"},
		{"key provider, twin and token file", "cicada_key_provider", &keyProviderResource{},
			merge(merge(vault, twin), map[string]tftypes.Value{"token_path": tfString("/t")}), "*"},
		{"key provider, twin and workload identity", "cicada_key_provider", &keyProviderResource{},
			merge(merge(merge(vault, twin), keyed), map[string]tftypes.Value{"jwt_path": tfString("/j"), "role": tfString("cicada")}), "jwt_path"},
		{"key provider, workload identity alone", "cicada_key_provider", &keyProviderResource{},
			merge(vault, map[string]tftypes.Value{"jwt_path": tfString("/j"), "role": tfString("cicada")}), ""},
		{"ovh key provider, certificate twin and a service account", "cicada_key_provider", &keyProviderResource{}, merge(ovh, map[string]tftypes.Value{
			"credential_id": tfString("client-id"), "credential": tfString("client-secret"),
			"certificate_wo": tfString("cert"), "certificate_wo_version": tfInt(1),
		}), "credential_id"},
		{"ovh key provider, certificate twins", "cicada_key_provider", &keyProviderResource{}, merge(ovh, map[string]tftypes.Value{
			"certificate_wo": tfString("cert"), "certificate_wo_version": tfInt(1),
			"certificate_key_wo": tfString("key"), "certificate_key_wo_version": tfInt(1),
		}), ""},
		{"ovh key provider, certificate key twin with a plain certificate", "cicada_key_provider", &keyProviderResource{},
			merge(ovh, map[string]tftypes.Value{
				"certificate": tfString("cert"), "certificate_key_wo": tfString("key"), "certificate_key_wo_version": tfInt(1),
			}), ""},
		{"ovh key provider, certificate key twin alone", "cicada_key_provider", &keyProviderResource{}, merge(ovh, map[string]tftypes.Value{
			"credential": tfString("token"), "certificate_key_wo": tfString("key"), "certificate_key_wo_version": tfInt(1),
		}), "certificate_key_wo"},
		{"vault key provider, certificate twin", "cicada_key_provider", &keyProviderResource{},
			merge(merge(merge(vault, twin), keyed), map[string]tftypes.Value{"certificate_wo": tfString("cert"), "certificate_wo_version": tfInt(1)}), "kind"},
		{"github login provider, twin", "cicada_login_provider", &loginProviderResource{},
			merge(github, map[string]tftypes.Value{"client_secret_wo": tfString("secret"), "client_secret_wo_version": tfInt(1)}), ""},
		{"github login provider, no secret", "cicada_login_provider", &loginProviderResource{}, github, "client_secret"},
		{"github login provider, plain and twin", "cicada_login_provider", &loginProviderResource{}, merge(github, map[string]tftypes.Value{
			"client_secret": tfString("secret"), "client_secret_wo": tfString("secret"), "client_secret_wo_version": tfInt(1),
		}), "*"},
		{"user, twin", "cicada_user", &userResource{},
			merge(user, map[string]tftypes.Value{"password_wo": tfString("initial-password"), "password_wo_version": tfInt(1)}), ""},
		{"user, plain and twin", "cicada_user", &userResource{}, merge(user, map[string]tftypes.Value{
			"password": tfString("initial-password"), "password_wo": tfString("initial-password"), "password_wo_version": tfInt(1),
		}), "*"},
		{"user, twin without version", "cicada_user", &userResource{},
			merge(user, map[string]tftypes.Value{"password_wo": tfString("initial-password")}), "password_wo"},
	} {
		var errs []string
		on := map[string]bool{}
		for _, d := range validateDiags(t, c.typeName, c.r, c.set, true) {
			if d.Severity == tfprotov6.DiagnosticSeverityError {
				errs = append(errs, attributeName(d.Attribute)+": "+d.Summary+": "+d.Detail)
				on[attributeName(d.Attribute)] = true
			}
		}
		switch {
		case c.refused == "" && len(errs) > 0:
			t.Errorf("%s: refused: %v", c.name, errs)
		case c.refused == "*" && len(errs) == 0, c.refused != "" && c.refused != "*" && !on[c.refused]:
			t.Errorf("%s: want a refusal on %s, got %v", c.name, c.refused, errs)
		}
	}

	// Terraform before 1.11 cannot send a write-only value: the twin is
	// refused (by the framework), the plain attribute still works.
	refused := false
	for _, d := range validateDiags(t, "cicada_secret_provider", &secretProviderResource{}, merge(vault, twin), false) {
		refused = refused || d.Severity == tfprotov6.DiagnosticSeverityError && strings.Contains(d.Summary, "WriteOnly")
	}
	if !refused {
		t.Error("a twin from a Terraform without write-only attributes: not refused")
	}
	for _, d := range validateDiags(t, "cicada_secret_provider", &secretProviderResource{},
		merge(vault, map[string]tftypes.Value{"credential": tfString("token")}), false) {
		if d.Severity == tfprotov6.DiagnosticSeverityError {
			t.Errorf("the plain credential from a Terraform without write-only attributes: %s: %s", d.Summary, d.Detail)
		}
	}
}

// TestWriteOnlyTwinsPlan plans through the provider server: a twin's
// value never reaches the plan, its version decides whether the
// resource changes (a changed value under the same version plans
// nothing), and the computed attributes that follow the credential
// (a provider's and a login provider's `encryption_key`) see the twin
// as a configured credential. A user's `password_wo_version` replaces
// the user only when it moves from one version to another: appearing
// (the switch from `password`, or on an imported user) keeps the user,
// with a warning saying the password stays as stored.
func TestWriteOnlyTwinsPlan(t *testing.T) {
	str := types.StringValue
	version := types.Int64Value

	// cicada_secret_provider
	secret := secretProviderModel{
		Id: str("secprov_1"), Name: str("vault"), Kind: str("Vault"), Endpoint: str("https://vault.example.com"),
		CredentialWoVersion: version(1), EncryptionKey: str("enckey_1"), CacheTtlSecs: types.Int64Value(120),
		CreatedAt: str(testTime), UpdatedAt: str(testTime),
	}
	config := func(value string, v int64) map[string]tftypes.Value {
		return map[string]tftypes.Value{
			"name": tfString("vault"), "kind": tfString("Vault"), "endpoint": tfString("https://vault.example.com"),
			"credential_wo": tfString(value), "credential_wo_version": tfInt(v),
		}
	}
	for _, c := range []struct {
		name    string
		set     map[string]tftypes.Value
		changes string
	}{
		{"same version", config("token", 1), ""},
		{"new value, same version", config("token-2", 1), ""},
		{"new version", config("token-2", 2), "credential_wo_version,updated_at"},
	} {
		out := planResourceChange(t, "cicada_secret_provider", &secretProviderResource{}, &secret, c.set)
		failOn(t, out.errors())
		if changed := changedAttributes(secret, out.model); changed != c.changes {
			t.Errorf("secret provider, %s: changes %q, want %q", c.name, changed, c.changes)
		}
		if !out.model.CredentialWo.IsNull() || out.model.EncryptionKey != str("enckey_1") {
			t.Errorf("secret provider, %s: planned credential_wo %v, encryption_key %v", c.name, out.model.CredentialWo, out.model.EncryptionKey)
		}
	}
	plain := secret
	plain.Credential, plain.CredentialWoVersion = str("token"), types.Int64Null()
	out := planResourceChange(t, "cicada_secret_provider", &secretProviderResource{}, &plain, config("token", 1))
	failOn(t, out.errors())
	if !out.model.Credential.IsNull() || out.model.CredentialWoVersion != version(1) || out.model.EncryptionKey != str("enckey_1") {
		t.Errorf("secret provider, plain to twin: planned %+v", out.model)
	}
	created := planResourceChange[secretProviderModel](t, "cicada_secret_provider", &secretProviderResource{}, nil, config("token", 1))
	failOn(t, created.errors())
	if !created.model.CredentialWo.IsNull() || !created.model.EncryptionKey.IsUnknown() {
		t.Errorf("secret provider create: planned credential_wo %v, encryption_key %v (want the server's pick)",
			created.model.CredentialWo, created.model.EncryptionKey)
	}

	// cicada_login_provider
	login := withNullCollections(loginProviderModel{
		loginProviderRecordModel: loginProviderRecordModel{
			Id: str("aaaa"), RecordId: str("loginprov_1"), Name: str("SSO"), Slug: str("sso"), Kind: str("Oidc"),
			Enabled: types.BoolValue(true), RegistrationDisabled: types.BoolValue(false), ClientId: str("client"),
			ProviderUrl: str("https://sso.example.com"), RedirectHost: str(""), UseFullEmail: types.BoolValue(false),
			AutoRedirect: types.BoolValue(false), AdditionalAudiences: mustSet(t), AdditionalScopes: mustSet(t),
			GroupsClaim: str(""), AllowedGroups: mustSet(t), AdminGroups: mustSet(t), TokenExchangeEnabled: types.BoolValue(false),
			TokenExchangeAudiences: mustSet(t), TokenExchangeMaxTokenAgeSecs: types.Int64Value(0), EncryptionKey: str("enckey_app"),
			RedirectUri: str("https://cicada/auth/external/sso/callback"), CreatedAt: str(testTime), UpdatedAt: str(testTime),
		},
		ClientSecretWoVersion: version(1),
	})
	loginConfig := map[string]tftypes.Value{
		"name": tfString("SSO"), "kind": tfString("Oidc"), "client_id": tfString("client"), "provider_url": tfString("https://sso.example.com"),
	}
	withSecret := merge(loginConfig, map[string]tftypes.Value{"client_secret_wo": tfString("secret"), "client_secret_wo_version": tfInt(1)})
	kept := planResourceChange(t, "cicada_login_provider", &loginProviderResource{}, &login, withSecret)
	failOn(t, kept.errors())
	if changed := changedAttributes(login, kept.model); changed != "" {
		t.Errorf("login provider, same version: changes %s", changed)
	}
	dropped := planResourceChange(t, "cicada_login_provider", &loginProviderResource{}, &login, loginConfig)
	failOn(t, dropped.errors())
	if !dropped.model.EncryptionKey.IsNull() {
		t.Errorf("login provider, twin dropped: planned encryption_key %v, want null (the update clears it)", dropped.model.EncryptionKey)
	}

	// cicada_user
	user := withNullCollections(userModel{
		Id: str("user_1"), Username: str("alice"), PasswordWoVersion: version(1), Avatar: str(""), Enabled: types.BoolValue(true),
		Groups: mustSet(t), Admin: types.BoolValue(false), SuperAdmin: types.BoolValue(false), CidrWhitelist: mustSet(t),
		CreatedAt: str(testTime), UpdatedAt: str(testTime),
	})
	plainUser := user
	plainUser.Password, plainUser.PasswordWoVersion = str("initial-password"), types.Int64Null()
	userConfig := func(password string, v int64) map[string]tftypes.Value {
		return map[string]tftypes.Value{"username": tfString("alice"), "password_wo": tfString(password), "password_wo_version": tfInt(v)}
	}
	for _, c := range []struct {
		name        string
		prior       *userModel
		set         map[string]tftypes.Value
		replace     string
		refused     bool
		warns       bool
		versionNull bool
	}{
		{"same version", &user, userConfig("initial-password", 1), "", false, false, false},
		{"new password, same version", &user, userConfig("another-password", 1), "", false, false, false},
		{"new version", &user, userConfig("another-password", 2), "password_wo_version", false, false, false},
		{"new version, short password", &user, userConfig("short", 2), "password_wo_version", true, false, false},
		{"same version, short password (kept user)", &user, userConfig("short", 1), "", false, false, false},
		{"twin removed", &user, map[string]tftypes.Value{"username": tfString("alice")}, "", false, false, true},
		{"from the plain password", &plainUser, userConfig("initial-password", 1), "", false, true, false},
		{"create", nil, userConfig("initial-password", 1), "", false, false, false},
		{"create, short password", nil, userConfig("short", 1), "", true, false, false},
	} {
		out := planResourceChange(t, "cicada_user", &userResource{}, c.prior, c.set)
		if refused := out.refused("password_wo", "Invalid password"); refused != c.refused {
			t.Errorf("user, %s: password refused = %v, want %v (%v)", c.name, refused, c.refused, out.errors())
		}
		if c.refused {
			continue
		}
		failOn(t, out.errors())
		if replace := strings.Join(out.replace, ","); replace != c.replace {
			t.Errorf("user, %s: replaced for %q, want %q", c.name, replace, c.replace)
		}
		warned := false
		for _, w := range out.warnings() {
			warned = warned || strings.Contains(w, "password_wo")
		}
		if warned != c.warns {
			t.Errorf("user, %s: warned = %v, want %v (%v)", c.name, warned, c.warns, out.warnings())
		}
		if !out.model.PasswordWo.IsNull() || out.model.PasswordWoVersion.IsNull() != c.versionNull {
			t.Errorf("user, %s: planned password_wo %v, version %v", c.name, out.model.PasswordWo, out.model.PasswordWoVersion)
		}
	}
}

// TestWriteOnlyTwinsApply checks what the apply sends for each form:
// a create sends the twin's value (from the configuration), an update
// sends it when its version changes, or on a switch between the plain
// attribute and the twin, never for an unchanged version (a new
// encryption key alone moves the stored credential), and no state ever
// holds the twin's value.
func TestWriteOnlyTwinsApply(t *testing.T) {
	str := types.StringValue
	version := types.Int64Value

	// cicada_secret_provider
	record := client.SecretProvider{
		Id: "secprov_1", Name: "vault", Kind: "Vault", Endpoint: "https://vault.example.com", CredentialSet: true,
		EncryptionKey: ptr("enckey_1"), CacheTtlSecs: 120, CreatedAt: testTime, UpdatedAt: testTime,
	}
	moved := record
	moved.EncryptionKey = ptr("enckey_2")
	fake, c := newFakeCore(t, map[string]fakeHandler{
		"/write/CreateSecretProvider":              respond(record),
		"/write/UpdateSecretProvider":              respond(record),
		"/write/UpdateSecretProviderEncryptionKey": respond(moved),
	})
	secrets := &secretProviderResource{baseResource{client: c}}
	twin := secretProviderModel{
		Id: str("secprov_1"), Name: str("vault"), Kind: str("Vault"), Endpoint: str("https://vault.example.com"),
		CredentialWo: str("token"), CredentialWoVersion: version(1), EncryptionKey: str("enckey_1"),
		CacheTtlSecs: types.Int64Value(120), CreatedAt: str(testTime), UpdatedAt: str(testTime),
	}
	planned := twin
	planned.Id, planned.EncryptionKey, planned.CreatedAt, planned.UpdatedAt =
		types.StringUnknown(), types.StringUnknown(), types.StringUnknown(), types.StringUnknown()
	out, _, diags := runCreate(t, secrets, planned)
	if diags.HasError() {
		t.Fatal(diags)
	}
	if body := fake.sent("/write/CreateSecretProvider"); body["credential"] != "token" {
		t.Errorf("secret provider create: credential %v, want the twin's value", body["credential"])
	}
	if !out.CredentialWo.IsNull() || !out.Credential.IsNull() || out.CredentialWoVersion != version(1) {
		t.Errorf("secret provider create: state credential %v, credential_wo %v, version %v", out.Credential, out.CredentialWo, out.CredentialWoVersion)
	}
	// State never holds the twin's value: as Terraform hands it back.
	prior := twin
	prior.CredentialWo = types.StringNull()
	plainPrior := prior
	plainPrior.Credential, plainPrior.CredentialWoVersion = str("token"), types.Int64Null()
	bumped := twin
	bumped.CredentialWo, bumped.CredentialWoVersion = str("token-2"), version(2)
	toPlain := prior
	toPlain.Credential, toPlain.CredentialWoVersion = str("token"), types.Int64Null()
	rekeyed := twin
	rekeyed.EncryptionKey = str("enckey_2")
	for _, uc := range []struct {
		name           string
		prior, planned secretProviderModel
		// credential is what the update sends ("" none), requests the
		// paths it sends.
		credential, requests string
	}{
		{"same version", prior, twin, "", "/write/UpdateSecretProvider"},
		{"new version", prior, bumped, "token-2", "/write/UpdateSecretProvider"},
		{"plain to twin", plainPrior, twin, "token", "/write/UpdateSecretProvider"},
		{"twin to plain", prior, toPlain, "token", "/write/UpdateSecretProvider"},
		{"new key alone", prior, rekeyed, "", "/write/UpdateSecretProviderEncryptionKey"},
	} {
		fake.reset()
		out, diags := runUpdate(t, secrets, uc.prior, uc.planned)
		if diags.HasError() {
			t.Fatalf("secret provider, %s: %v", uc.name, diags)
		}
		if paths := strings.Join(fake.paths(), ","); paths != uc.requests {
			t.Errorf("secret provider, %s: requests %s, want %s", uc.name, paths, uc.requests)
		}
		sent, ok := fake.sent("/write/UpdateSecretProvider")["credential"]
		if uc.credential == "" && ok || uc.credential != "" && sent != uc.credential {
			t.Errorf("secret provider, %s: credential sent %v (%v), want %q", uc.name, sent, ok, uc.credential)
		}
		if !out.CredentialWo.IsNull() {
			t.Errorf("secret provider, %s: state holds the twin's value", uc.name)
		}
	}

	// cicada_filesystem_provider: the Git twin dropped clears the stored token.
	fsRecord := client.FilesystemProvider{
		Id: "fsprov_1", Name: "github", Kind: "Git", Endpoint: "https://github.com", PollIntervalSecs: 300,
		EncryptionKey: ptr("enckey_1"), CreatedAt: testTime, UpdatedAt: testTime,
	}
	fake, c = newFakeCore(t, map[string]fakeHandler{
		"/write/CreateFilesystemProvider": respond(fsRecord),
		"/write/UpdateFilesystemProvider": respond(fsRecord),
	})
	git := filesystemProviderModel{
		Id: str("fsprov_1"), Name: str("github"), Kind: str("Git"), Endpoint: str("https://github.com"),
		PollIntervalSecs: types.Int64Value(300), CredentialWo: str("ghp_x"), CredentialWoVersion: version(1),
		EncryptionKey: str("enckey_1"), CreatedAt: str(testTime), UpdatedAt: str(testTime),
	}
	fsPlanned := git
	fsPlanned.Id, fsPlanned.CreatedAt, fsPlanned.UpdatedAt = types.StringUnknown(), types.StringUnknown(), types.StringUnknown()
	if _, _, diags := runCreate(t, &filesystemProviderResource{baseResource{client: c}}, fsPlanned); diags.HasError() {
		t.Fatal(diags)
	}
	if body := fake.sent("/write/CreateFilesystemProvider"); body["credential"] != "ghp_x" {
		t.Errorf("filesystem provider create: credential %v", body["credential"])
	}
	fsPrior := git
	fsPrior.CredentialWo = types.StringNull()
	public := fsPrior
	public.CredentialWoVersion, public.EncryptionKey = types.Int64Null(), types.StringNull()
	fake.reset()
	if _, diags := runUpdate(t, &filesystemProviderResource{baseResource{client: c}}, fsPrior, public); diags.HasError() {
		t.Fatal(diags)
	}
	if body := fake.sent("/write/UpdateFilesystemProvider"); body["clear_credential"] != true {
		t.Errorf("filesystem provider, twin dropped: body %v, want clear_credential", body)
	}

	// cicada_key_provider: an OvhKms inline credential travels whole.
	fake, c = newFakeCore(t, map[string]fakeHandler{
		"/write/UpdateKeyProvider": respond(client.KeyProvider{
			Id: "keyprov_1", Name: "okms", Kind: "OvhKms", Endpoint: "https://eu-west-rbx.okms.ovh.net", KmsId: ptr("kms"),
			CredentialSet: true, EncryptionKey: ptr("enckey_1"), CreatedAt: testTime, UpdatedAt: testTime,
		}),
	})
	keys := &keyProviderResource{baseResource{client: c}}
	okms := keyProviderModel{
		Id: str("keyprov_1"), Name: str("okms"), Kind: str("OvhKms"), Endpoint: str("https://eu-west-rbx.okms.ovh.net"),
		KmsId: str("kms"), CredentialWo: str("token"), CredentialWoVersion: version(1), CertificateWo: str("cert"),
		CertificateWoVersion: version(1), EncryptionKey: str("enckey_1"), CreatedAt: str(testTime), UpdatedAt: str(testTime),
	}
	okmsPrior := okms
	okmsPrior.CredentialWo, okmsPrior.CertificateWo = types.StringNull(), types.StringNull()
	newCertificate := okms
	newCertificate.CertificateWo, newCertificate.CertificateWoVersion = str("cert-2"), version(2)
	noCertificate := okms
	noCertificate.CertificateWo, noCertificate.CertificateWoVersion = types.StringNull(), types.Int64Null()
	for _, kc := range []struct {
		name                string
		planned             keyProviderModel
		credential, cert    any
		sendsTheCredentials bool
	}{
		{"same versions", okms, nil, nil, false},
		{"new certificate version", newCertificate, "token", "cert-2", true},
		{"certificate twin dropped", noCertificate, "token", "", true},
	} {
		fake.reset()
		out, diags := runUpdate(t, keys, okmsPrior, kc.planned)
		if diags.HasError() {
			t.Fatalf("key provider, %s: %v", kc.name, diags)
		}
		body := fake.sent("/write/UpdateKeyProvider")
		_, sent := body["credential"]
		if sent != kc.sendsTheCredentials || sent && (body["credential"] != kc.credential || body["certificate"] != kc.cert) {
			t.Errorf("key provider, %s: credential %v, certificate %v (sent %v)", kc.name, body["credential"], body["certificate"], sent)
		}
		if !out.CredentialWo.IsNull() || !out.CertificateWo.IsNull() {
			t.Errorf("key provider, %s: state holds a twin's value", kc.name)
		}
	}

	// cicada_login_provider
	item := client.ExternalLoginProviderListItem{Provider: client.ExternalLoginProvider{Id: "aaaa", Slug: "sso"}}
	loginRecord := client.LoginProvider{
		Id: "loginprov_1", ProviderId: "aaaa", Name: "SSO", Slug: "sso", Enabled: true,
		Config: &client.ProviderConfig{Kind: "Oidc", Params: client.ProviderParams{
			Enabled: true, ClientId: "client", Provider: "https://sso.example.com", GroupsClaim: "groups", AllowedGroups: []string{"cicada"},
		}},
		TokenExchange: client.TokenExchangeConfig{Enabled: true, Audiences: []string{"cli"}, MaxTokenAgeSecs: 300},
		SecretSet:     true, EncryptionKey: ptr("enckey_app"), CreatedAt: testTime, UpdatedAt: testTime,
	}
	fake, c = newFakeCore(t, map[string]fakeHandler{
		"/auth/manage/CreateExternalLoginProvider": respond(item),
		"/auth/manage/UpdateExternalLoginProvider": respond(item),
		"/read/ListLoginProviders": func(map[string]any) (int, any) {
			return http.StatusOK, []client.LoginProvider{loginRecord}
		},
	})
	logins := &loginProviderResource{baseResource{client: c}}
	sentSecret := func(path string) (any, any) {
		sent := fake.sent(path)
		return sent["config"].(map[string]any)["params"].(map[string]any)["client_secret"], sent["clear_client_secret"]
	}
	ctx := context.Background()
	loginTwin := loginProviderValue(ctx, t, "Oidc")
	loginTwin.ClientSecret, loginTwin.ClientSecretWo, loginTwin.ClientSecretWoVersion = types.StringNull(), str("s3cret"), version(1)
	loginPlanned := loginTwin
	loginPlanned.Id, loginPlanned.RecordId, loginPlanned.Slug = types.StringUnknown(), types.StringUnknown(), types.StringUnknown()
	loginPlanned.EncryptionKey, loginPlanned.RedirectUri = types.StringUnknown(), types.StringUnknown()
	loginPlanned.CreatedAt, loginPlanned.UpdatedAt = types.StringUnknown(), types.StringUnknown()
	loginOut, _, diags := runCreate(t, logins, loginPlanned)
	if diags.HasError() {
		t.Fatal(diags)
	}
	if secret, _ := sentSecret("/auth/manage/CreateExternalLoginProvider"); secret != "s3cret" {
		t.Errorf("login provider create: client_secret %v, want the twin's value", secret)
	}
	if !loginOut.ClientSecretWo.IsNull() || loginOut.ClientSecretWoVersion != version(1) {
		t.Errorf("login provider create: state client_secret_wo %v, version %v", loginOut.ClientSecretWo, loginOut.ClientSecretWoVersion)
	}
	loginPrior := loginOut
	renamed := loginTwin
	renamed.Name = str("Company SSO")
	rotated := loginTwin
	rotated.ClientSecretWo, rotated.ClientSecretWoVersion = str("rotated"), version(2)
	removed := loginTwin
	removed.ClientSecretWo, removed.ClientSecretWoVersion = types.StringNull(), types.Int64Null()
	for _, lc := range []struct {
		name    string
		planned loginProviderModel
		secret  string
		clear   bool
	}{
		{"same version, renamed", renamed, "", false},
		{"new version", rotated, "rotated", false},
		{"twin dropped", removed, "", true},
	} {
		fake.reset()
		planned := lc.planned
		planned.Id, planned.RecordId, planned.Slug = loginPrior.Id, loginPrior.RecordId, loginPrior.Slug
		planned.RedirectUri, planned.CreatedAt = loginPrior.RedirectUri, loginPrior.CreatedAt
		planned.EncryptionKey, planned.UpdatedAt = types.StringUnknown(), types.StringUnknown()
		out, diags := runUpdate(t, logins, loginPrior, planned)
		if diags.HasError() {
			t.Fatalf("login provider, %s: %v", lc.name, diags)
		}
		if secret, clear := sentSecret("/auth/manage/UpdateExternalLoginProvider"); secret != lc.secret || clear != lc.clear {
			t.Errorf("login provider, %s: client_secret %q, clear_client_secret %v; want %q, %v", lc.name, secret, clear, lc.secret, lc.clear)
		}
		if !out.ClientSecretWo.IsNull() {
			t.Errorf("login provider, %s: state holds the twin's value", lc.name)
		}
	}

	// cicada_user
	fake, c = newFakeCore(t, map[string]fakeHandler{
		"/write/CreateUser": respond(client.User{Id: "user_1", Username: "alice", Enabled: true, CreatedAt: testTime, UpdatedAt: testTime}),
	})
	newUser := withNullCollections(userModel{
		Id: types.StringUnknown(), Username: str("alice"), PasswordWo: str("initial-password"), PasswordWoVersion: version(1),
		Avatar: types.StringUnknown(), Enabled: types.BoolValue(true), Groups: mustSet(t), Admin: types.BoolValue(false),
		SuperAdmin: types.BoolValue(false), CidrWhitelist: mustSet(t), CreatedAt: types.StringUnknown(), UpdatedAt: types.StringUnknown(),
	})
	userOut, _, diags := runCreate(t, &userResource{baseResource{client: c}}, newUser)
	if diags.HasError() {
		t.Fatal(diags)
	}
	if body := fake.sent("/write/CreateUser"); body["password"] != "initial-password" {
		t.Errorf("user create: password %v, want the twin's value", body["password"])
	}
	if !userOut.PasswordWo.IsNull() || !userOut.Password.IsNull() || userOut.PasswordWoVersion != version(1) {
		t.Errorf("user create: state password %v, password_wo %v, version %v", userOut.Password, userOut.PasswordWo, userOut.PasswordWoVersion)
	}
}
