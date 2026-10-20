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
	{"cicada_provider", newProviderResource, []string{"credential", "certificate", "certificate_key"}},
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
	github := map[string]tftypes.Value{"name": tfString("github"), "kind": tfString("Git"), "endpoint": tfString("https://github.com")}
	githubLogin := map[string]tftypes.Value{"name": tfString("GitHub"), "kind": tfString("Github"), "client_id": tfString("client")}
	user := map[string]tftypes.Value{"username": tfString("alice")}
	for _, c := range []struct {
		name, typeName string
		r              resource.Resource
		set            map[string]tftypes.Value
		// refused is the attribute an error is on ("" accepted, "*" any).
		refused string
	}{
		{"twin under a key", "cicada_provider", &providerResource{}, merge(merge(vault, twin), keyed), ""},
		{"twin under the default key", "cicada_provider", &providerResource{}, merge(vault, twin), ""},
		{"plain and twin", "cicada_provider", &providerResource{},
			merge(merge(merge(vault, twin), keyed), map[string]tftypes.Value{"credential": tfString("token")}), "*"},
		{"twin without version", "cicada_provider", &providerResource{},
			merge(merge(vault, keyed), map[string]tftypes.Value{"credential_wo": tfString("token")}), "credential_wo"},
		{"version without twin", "cicada_provider", &providerResource{},
			merge(merge(vault, keyed), map[string]tftypes.Value{"credential": tfString("token"), "credential_wo_version": tfInt(1)}), "credential_wo_version"},
		{"twin and token file", "cicada_provider", &providerResource{},
			merge(merge(merge(vault, twin), keyed), map[string]tftypes.Value{"token_path": tfString("/t")}), "*"},
		{"no credential", "cicada_provider", &providerResource{}, vault, "credential"},
		{"twin and workload identity", "cicada_provider", &providerResource{},
			merge(merge(merge(vault, twin), keyed), map[string]tftypes.Value{"jwt_path": tfString("/j"), "role": tfString("cicada")}), "jwt_path"},
		{"workload identity alone", "cicada_provider", &providerResource{},
			merge(vault, map[string]tftypes.Value{"jwt_path": tfString("/j"), "role": tfString("cicada")}), ""},
		{"key without credential", "cicada_provider", &providerResource{},
			merge(merge(vault, keyed), map[string]tftypes.Value{"token_path": tfString("/t")}), "encryption_key"},
		{"cicada, public key as the twin", "cicada_provider", &providerResource{},
			merge(merge(signing, keyed), map[string]tftypes.Value{"credential_wo": tfString(testPublicKey)}), "credential_wo"},
		{"cicada, signing key as the twin", "cicada_provider", &providerResource{},
			merge(merge(signing, keyed), map[string]tftypes.Value{"credential_wo": tfString(testSigningKey)}), ""},
		{"cicada, no credential", "cicada_provider", &providerResource{},
			merge(signing, map[string]tftypes.Value{"credential_wo_version": omit}), "credential"},
		{"cicada, twin and workload identity", "cicada_provider", &providerResource{},
			merge(merge(signing, keyed), map[string]tftypes.Value{"credential_wo": tfString(testSigningKey), "jwt_path": tfString("/j")}), "jwt_path"},
		{"cicada, workload identity alone", "cicada_provider", &providerResource{},
			merge(signing, map[string]tftypes.Value{"credential_wo_version": omit, "jwt_path": tfString("/j")}), ""},
		{"git, twin and token file", "cicada_provider", &providerResource{},
			merge(merge(merge(github, map[string]tftypes.Value{"token_path": tfString("/t")}), twin), keyed), "*"},
		{"git, twin under a key", "cicada_provider", &providerResource{}, merge(merge(github, twin), keyed), ""},
		{"git, twin under the default key", "cicada_provider", &providerResource{}, merge(github, twin), ""},
		{"git, no credential", "cicada_provider", &providerResource{}, github, ""},
		{"ovh, certificate twin and a service account", "cicada_provider", &providerResource{}, merge(ovh, map[string]tftypes.Value{
			"credential_id": tfString("client-id"), "credential": tfString("client-secret"),
			"certificate_wo": tfString("cert"), "certificate_wo_version": tfInt(1),
		}), "credential_id"},
		{"ovh, certificate twins", "cicada_provider", &providerResource{}, merge(ovh, map[string]tftypes.Value{
			"certificate_wo": tfString("cert"), "certificate_wo_version": tfInt(1),
			"certificate_key_wo": tfString("key"), "certificate_key_wo_version": tfInt(1),
		}), ""},
		{"ovh, certificate key twin with a plain certificate", "cicada_provider", &providerResource{},
			merge(ovh, map[string]tftypes.Value{
				"certificate": tfString("cert"), "certificate_key_wo": tfString("key"), "certificate_key_wo_version": tfInt(1),
			}), ""},
		{"ovh, certificate key twin alone", "cicada_provider", &providerResource{}, merge(ovh, map[string]tftypes.Value{
			"credential": tfString("token"), "certificate_key_wo": tfString("key"), "certificate_key_wo_version": tfInt(1),
		}), "certificate_key_wo"},
		{"vault, certificate twin", "cicada_provider", &providerResource{},
			merge(merge(merge(vault, twin), keyed), map[string]tftypes.Value{"certificate_wo": tfString("cert"), "certificate_wo_version": tfInt(1)}), "certificate_wo"},
		{"github login provider, twin", "cicada_login_provider", &loginProviderResource{},
			merge(githubLogin, map[string]tftypes.Value{"client_secret_wo": tfString("secret"), "client_secret_wo_version": tfInt(1)}), ""},
		{"github login provider, no secret", "cicada_login_provider", &loginProviderResource{}, githubLogin, "client_secret"},
		{"github login provider, plain and twin", "cicada_login_provider", &loginProviderResource{}, merge(githubLogin, map[string]tftypes.Value{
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
	for _, d := range validateDiags(t, "cicada_provider", &providerResource{}, merge(merge(vault, twin), keyed), false) {
		refused = refused || d.Severity == tfprotov6.DiagnosticSeverityError && strings.Contains(d.Summary, "WriteOnly")
	}
	if !refused {
		t.Error("a twin from a Terraform without write-only attributes: not refused")
	}
	for _, d := range validateDiags(t, "cicada_provider", &providerResource{},
		merge(merge(vault, keyed), map[string]tftypes.Value{"credential": tfString("token")}), false) {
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

	// cicada_provider
	secret := vaultProviderValue(nil)
	secret.Credential, secret.CredentialWoVersion = types.StringNull(), version(1)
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
		out := planResourceChange(t, "cicada_provider", &providerResource{}, &secret, c.set)
		failOn(t, out.errors())
		if changed := changedAttributes(secret, out.model); changed != c.changes {
			t.Errorf("provider, %s: changes %q, want %q", c.name, changed, c.changes)
		}
		if !out.model.CredentialWo.IsNull() || out.model.EncryptionKey != str("enckey_1") {
			t.Errorf("provider, %s: planned credential_wo %v, encryption_key %v", c.name, out.model.CredentialWo, out.model.EncryptionKey)
		}
	}
	plain := secret
	plain.Credential, plain.CredentialWoVersion = str("token"), types.Int64Null()
	out := planResourceChange(t, "cicada_provider", &providerResource{}, &plain, config("token", 1))
	failOn(t, out.errors())
	if !out.model.Credential.IsNull() || out.model.CredentialWoVersion != version(1) || out.model.EncryptionKey != str("enckey_1") {
		t.Errorf("provider, plain to twin: planned %+v", out.model)
	}
	created := planResourceChange[providerResourceModel](t, "cicada_provider", &providerResource{}, nil, config("token", 1))
	failOn(t, created.errors())
	if !created.model.CredentialWo.IsNull() || !created.model.EncryptionKey.IsUnknown() || !created.model.CacheTtlSecs.IsUnknown() {
		t.Errorf("provider create: planned credential_wo %v, encryption_key %v (want the server's pick), cache_ttl_secs %v",
			created.model.CredentialWo, created.model.EncryptionKey, created.model.CacheTtlSecs)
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

	// cicada_provider: a Vault token.
	record := providerRecord("Vault", "vault", "https://vault.example.com")
	record.CredentialSet, record.EncryptionKey = true, ptr("enckey_1")
	moved := record
	moved.EncryptionKey = ptr("enckey_2")
	fake, c := newFakeCore(t, map[string]fakeHandler{
		"/write/CreateProvider":              respond(record),
		"/write/UpdateProvider":              respond(record),
		"/write/UpdateProviderEncryptionKey": respond(moved),
	})
	providers := &providerResource{baseResource{client: c}}
	twin := vaultProviderValue(nil)
	twin.Credential, twin.CredentialWo, twin.CredentialWoVersion = types.StringNull(), str("token"), version(1)
	planned := twin
	planned.Id, planned.Serves, planned.CreatedAt, planned.UpdatedAt =
		types.StringUnknown(), types.ListUnknown(types.StringType), types.StringUnknown(), types.StringUnknown()
	planned.CacheTtlSecs, planned.PollIntervalSecs = types.Int64Unknown(), types.Int64Unknown()
	out, _, diags := runCreate(t, providers, planned)
	if diags.HasError() {
		t.Fatal(diags)
	}
	if body := fake.sent("/write/CreateProvider"); body["credential"] != "token" {
		t.Errorf("provider create: credential %v, want the twin's value", body["credential"])
	}
	if !out.CredentialWo.IsNull() || !out.Credential.IsNull() || out.CredentialWoVersion != version(1) {
		t.Errorf("provider create: state credential %v, credential_wo %v, version %v", out.Credential, out.CredentialWo, out.CredentialWoVersion)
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
		prior, planned providerResourceModel
		// credential is what the update sends ("" none), requests the
		// paths it sends.
		credential, requests string
	}{
		{"same version", prior, twin, "", "/write/UpdateProvider"},
		{"new version", prior, bumped, "token-2", "/write/UpdateProvider"},
		{"plain to twin", plainPrior, twin, "token", "/write/UpdateProvider"},
		{"twin to plain", prior, toPlain, "token", "/write/UpdateProvider"},
		{"new key alone", prior, rekeyed, "", "/write/UpdateProviderEncryptionKey"},
	} {
		fake.reset()
		out, diags := runUpdate(t, providers, uc.prior, uc.planned)
		if diags.HasError() {
			t.Fatalf("provider, %s: %v", uc.name, diags)
		}
		if paths := strings.Join(fake.paths(), ","); paths != uc.requests {
			t.Errorf("provider, %s: requests %s, want %s", uc.name, paths, uc.requests)
		}
		sent, ok := fake.sent("/write/UpdateProvider")["credential"]
		if uc.credential == "" && ok || uc.credential != "" && sent != uc.credential {
			t.Errorf("provider, %s: credential sent %v (%v), want %q", uc.name, sent, ok, uc.credential)
		}
		if !out.CredentialWo.IsNull() {
			t.Errorf("provider, %s: state holds the twin's value", uc.name)
		}
	}

	// cicada_provider: the Git twin dropped clears the stored token.
	gitRecord := providerRecord("Git", "github", "https://github.com")
	gitRecord.CredentialSet, gitRecord.EncryptionKey = true, ptr("enckey_1")
	fake, c = newFakeCore(t, map[string]fakeHandler{
		"/write/CreateProvider": respond(gitRecord),
		"/write/UpdateProvider": respond(gitRecord),
	})
	git := gitProviderValue(nil, ptr("enckey_1"), nil)
	git.CredentialWo, git.CredentialWoVersion = str("ghp_x"), version(1)
	gitPlanned := git
	gitPlanned.Id, gitPlanned.Serves, gitPlanned.CreatedAt, gitPlanned.UpdatedAt =
		types.StringUnknown(), types.ListUnknown(types.StringType), types.StringUnknown(), types.StringUnknown()
	gitPlanned.CacheTtlSecs, gitPlanned.PollIntervalSecs = types.Int64Unknown(), types.Int64Unknown()
	if _, _, diags := runCreate(t, &providerResource{baseResource{client: c}}, gitPlanned); diags.HasError() {
		t.Fatal(diags)
	}
	if body := fake.sent("/write/CreateProvider"); body["credential"] != "ghp_x" {
		t.Errorf("git provider create: credential %v", body["credential"])
	}
	gitPrior := git
	gitPrior.CredentialWo = types.StringNull()
	public := gitPrior
	public.CredentialWoVersion, public.EncryptionKey = types.Int64Null(), types.StringNull()
	fake.reset()
	if _, diags := runUpdate(t, &providerResource{baseResource{client: c}}, gitPrior, public); diags.HasError() {
		t.Fatal(diags)
	}
	if body := fake.sent("/write/UpdateProvider"); body["clear_credential"] != true {
		t.Errorf("git provider, twin dropped: body %v, want clear_credential", body)
	}

	// cicada_provider: an OvhKms inline credential travels whole.
	ovhRecord := providerRecord("OvhKms", "okms", "https://eu-west-rbx.okms.ovh.net")
	ovhRecord.KmsId, ovhRecord.CredentialSet, ovhRecord.EncryptionKey = ptr("kms"), true, ptr("enckey_1")
	fake, c = newFakeCore(t, map[string]fakeHandler{"/write/UpdateProvider": respond(ovhRecord)})
	keys := &providerResource{baseResource{client: c}}
	okms := ovhProviderValue(nil, nil, nil, nil, nil)
	okms.CredentialWo, okms.CredentialWoVersion, okms.CertificateWo, okms.CertificateWoVersion =
		str("token"), version(1), str("cert"), version(1)
	okms.EncryptionKey = str("enckey_1")
	okmsPrior := okms
	okmsPrior.CredentialWo, okmsPrior.CertificateWo = types.StringNull(), types.StringNull()
	newCertificate := okms
	newCertificate.CertificateWo, newCertificate.CertificateWoVersion = str("cert-2"), version(2)
	noCertificate := okms
	noCertificate.CertificateWo, noCertificate.CertificateWoVersion = types.StringNull(), types.Int64Null()
	for _, kc := range []struct {
		name                string
		planned             providerResourceModel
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
			t.Fatalf("ovh provider, %s: %v", kc.name, diags)
		}
		body := fake.sent("/write/UpdateProvider")
		_, sent := body["credential"]
		if sent != kc.sendsTheCredentials || sent && (body["credential"] != kc.credential || body["certificate"] != kc.cert) {
			t.Errorf("ovh provider, %s: credential %v, certificate %v (sent %v)", kc.name, body["credential"], body["certificate"], sent)
		}
		if !out.CredentialWo.IsNull() || !out.CertificateWo.IsNull() {
			t.Errorf("ovh provider, %s: state holds a twin's value", kc.name)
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
