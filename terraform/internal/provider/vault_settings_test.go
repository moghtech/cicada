package provider

import (
	"sort"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	"github.com/moghtech/terraform-provider-cicada/internal/client"
)

// configuredVaultSettings are a Vault provider's optional namespace
// and mounts (D18), as configured.
var configuredVaultSettings = map[string]tftypes.Value{
	"namespace": tfString("admin/team-a"), "kv_mount": tfString("teams/a"), "approle_mount": tfString("auth/team-approle"),
}

// vaultProvider is a `Vault` secret or key provider's configuration
// (an AppRole login), for the Vault settings' plan-time checks.
type vaultProvider struct {
	typeName string
	r        resource.Resource
	base     map[string]tftypes.Value
}

// vaultProviders are both resources taking the Vault settings.
func vaultProviders() []vaultProvider {
	secretVault := map[string]tftypes.Value{
		"name": tfString("vault"), "kind": tfString("Vault"), "endpoint": tfString("https://vault.example.com"),
		"credential": tfString("token"), "credential_id": tfString("role"),
	}
	keyVault := merge(secretVault, map[string]tftypes.Value{"encryption_key": tfString("enckey_1")})
	return []vaultProvider{
		{"cicada_secret_provider", &secretProviderResource{}, secretVault},
		{"cicada_key_provider", &keyProviderResource{}, keyVault},
	}
}

// TestVaultSettingsValidateConfig checks the Vault namespace and mount
// attributes of the secret and key providers plan on `Vault` providers
// only, spelled as Core stores them: no surrounding slashes or
// whitespace, never empty (leave one out for the default).
func TestVaultSettingsValidateConfig(t *testing.T) {
	for _, c := range vaultProviders() {
		check := func(name string, set map[string]tftypes.Value, ok bool) {
			t.Helper()
			if errs := validateConfig(t, c.typeName, c.r, set); (len(errs) == 0) != ok {
				t.Errorf("%s %s: errors %v, want ok = %v", c.typeName, name, errs, ok)
			}
		}
		check("vault, defaults", c.base, true)
		check("vault, all three", merge(c.base, configuredVaultSettings), true)
		check("vault, namespace only", merge(c.base, map[string]tftypes.Value{"namespace": tfString("admin")}), true)
		check("vault, unknown namespace", merge(c.base, map[string]tftypes.Value{"namespace": tfUnknownString()}), true)
		for attr, bad := range map[string]string{
			"namespace": "admin/", "kv_mount": "/teams/a", "approle_mount": "auth/approle/",
		} {
			check(attr+" with a slash", merge(c.base, map[string]tftypes.Value{attr: tfString(bad)}), false)
			check(attr+" padded", merge(c.base, map[string]tftypes.Value{attr: tfString(" x")}), false)
			check(attr+" empty", merge(c.base, map[string]tftypes.Value{attr: tfString("")}), false)
		}
	}
	// Other kinds have no namespace or mounts.
	barbican := map[string]tftypes.Value{
		"name": tfString("barbican"), "kind": tfString("Barbican"), "endpoint": tfString("https://keymanager.example.com"),
		"auth_endpoint": tfString("https://keystone.example.com"), "credential_id": tfString("app"), "credential": tfString("secret"),
	}
	cicada := map[string]tftypes.Value{
		"name": tfString("remote"), "kind": tfString("Cicada"), "endpoint": tfString("https://cicada.example.com"),
		"credential_id": tfString("K_remote_key_K"), "credential": tfString("S_remote_secret_S"),
	}
	ovh := map[string]tftypes.Value{
		"name": tfString("okms"), "kind": tfString("OvhKms"), "endpoint": tfString("https://eu-west-rbx.okms.ovh.net"),
		"kms_id": tfString("kms"), "token_path": tfString("/run/okms-token"),
	}
	for attr, value := range configuredVaultSettings {
		set := map[string]tftypes.Value{attr: value}
		if errs := validateConfig(t, "cicada_secret_provider", &secretProviderResource{}, merge(barbican, set)); len(errs) == 0 {
			t.Errorf("barbican secret provider with %s: accepted", attr)
		}
		if errs := validateConfig(t, "cicada_secret_provider", &secretProviderResource{}, merge(cicada, set)); len(errs) == 0 {
			t.Errorf("cicada secret provider with %s: accepted", attr)
		}
		key := merge(cicada, map[string]tftypes.Value{"encryption_key": tfString("enckey_1")})
		if errs := validateConfig(t, "cicada_key_provider", &keyProviderResource{}, merge(key, set)); len(errs) == 0 {
			t.Errorf("cicada key provider with %s: accepted", attr)
		}
		if errs := validateConfig(t, "cicada_key_provider", &keyProviderResource{}, merge(ovh, set)); len(errs) == 0 {
			t.Errorf("ovh key provider with %s: accepted", attr)
		}
	}
}

// TestVaultSettingRules checks the Vault namespace and mounts are held
// to Core's rule (validate_vault_setting, provider_rules.rs) at plan
// time, on the secret and the key provider alike, so a value Core
// refuses (400) fails the plan instead of the apply. Rule by rule, in
// Core's order (the first rule a value breaks is the one reported): no
// surrounding slashes or whitespace (refused, never trimmed); every
// `/`-separated segment plain, as a secret mapping's path (not empty,
// `.` or `..`, none of `%`, `?`, `#`, `\` or a control character),
// since each value becomes part of the Vault urls or paths Cicada
// requests; the namespace in ASCII (it is a header); the AppRole mount
// under `auth/`. The empty string is the provider's own rule: Core
// reads it as no value (a clear, on an update), which is what the
// provider sends for an attribute removed from the configuration.
func TestVaultSettingRules(t *testing.T) {
	const (
		ok          = ""
		empty       = "must not be empty"
		surrounding = "without surrounding slashes or whitespace"
		segments    = "must not contain empty, `.` or `..` path components, `%`, `?`, `#`, `\\` or control characters"
		ascii       = "printable ASCII"
		auth        = "must start with `auth/`"
	)
	cases := []struct{ attr, value, want string }{
		{"namespace", "admin", ok},
		{"namespace", "admin/team-a", ok},
		{"kv_mount", "secret", ok},
		{"kv_mount", "teams/a", ok},
		// Only the namespace, a header, is held to ASCII; whitespace
		// inside a value is no surrounding whitespace (Core encodes
		// each segment of a url).
		{"kv_mount", "équipes/a", ok},
		{"kv_mount", "teams/team a", ok},
		{"approle_mount", "auth/approle", ok},
		{"approle_mount", "auth/teams/a/approle", ok},

		{"namespace", "", empty},
		{"kv_mount", "", empty},
		{"approle_mount", "", empty},

		{"namespace", "/admin", surrounding},
		{"namespace", "admin/", surrounding},
		{"kv_mount", "/", surrounding},
		{"kv_mount", " teams/a", surrounding},
		{"kv_mount", "teams/a\n", surrounding},
		// Unicode whitespace, which Core's trim strips as well.
		{"namespace", "admin\u00a0", surrounding},
		{"approle_mount", "auth/", surrounding},
		{"approle_mount", "/approle", surrounding},

		{"kv_mount", "teams//a", segments},
		{"kv_mount", "teams/./a", segments},
		{"kv_mount", "teams/../a", segments},
		{"kv_mount", ".", segments},
		{"namespace", "admin/..", segments},
		{"approle_mount", "auth/../sys", segments},
		{"approle_mount", "approle/..", segments},
		{"kv_mount", "teams%2fa", segments},
		{"kv_mount", "secret?version=1", segments},
		{"kv_mount", "secret#a", segments},
		{"kv_mount", `teams\a`, segments},
		{"namespace", "admin\tteam", segments},
		{"kv_mount", "teams\x7fa", segments},
		// A C1 control character (NEL) inside the value: Unicode
		// whitespace only counts at the ends.
		{"kv_mount", "teams\u0085a", segments},
		{"namespace", "équipe/..", segments},

		{"namespace", "équipe", ascii},
		{"namespace", "admin/équipe", ascii},

		{"approle_mount", "approle", auth},
		{"approle_mount", "auth", auth},
		{"approle_mount", "Auth/approle", auth},
		{"approle_mount", "authn/approle", auth},
	}
	for _, p := range vaultProviders() {
		for _, c := range cases {
			errs := validateConfig(t, p.typeName, p.r, merge(p.base, map[string]tftypes.Value{c.attr: tfString(c.value)}))
			if c.want == ok {
				if len(errs) > 0 {
					t.Errorf("%s %s = %q: refused: %v", p.typeName, c.attr, c.value, errs)
				}
				continue
			}
			if len(errs) != 1 || !strings.Contains(errs[0], c.want) || !strings.Contains(errs[0], "`"+c.attr+"`") {
				t.Errorf("%s %s = %q: errors %q, want one naming `%s` and saying %q", p.typeName, c.attr, c.value, errs,
					c.attr, c.want)
			}
		}
	}
}

// TestVaultSettingsRequests checks the namespace and mounts go out
// with a create, are read back from the record, and travel on an
// update only when they change, a removed one as "" (absent leaves
// the stored value in place), on the secret and the key provider alike.
func TestVaultSettingsRequests(t *testing.T) {
	str := types.StringValue
	stored := struct{ namespace, kvMount, approleMount *string }{}
	apply := func(params map[string]any) {
		for field, target := range map[string]**string{
			"namespace": &stored.namespace, "kv_mount": &stored.kvMount, "approle_mount": &stored.approleMount,
		} {
			if v, ok := params[field].(string); ok {
				*target = nonEmpty(v)
			}
		}
	}
	secretRecord := func(params map[string]any) (int, any) {
		apply(params)
		return 200, client.SecretProvider{
			Id: "secprov_1", Name: "vault", Kind: "Vault", Endpoint: "https://vault.example.com", CredentialId: ptr("role"),
			CredentialSet: true, EncryptionKey: ptr("enckey_1"), CacheTtlSecs: 120, Namespace: stored.namespace,
			KvMount: stored.kvMount, ApproleMount: stored.approleMount, CreatedAt: testTime, UpdatedAt: testTime,
		}
	}
	keyRecord := func(params map[string]any) (int, any) {
		apply(params)
		return 200, client.KeyProvider{
			Id: "keyprov_1", Name: "kms", Kind: "Vault", Endpoint: "https://vault.example.com", CredentialId: ptr("role"),
			CredentialSet: true, EncryptionKey: ptr("enckey_1"), Namespace: stored.namespace, KvMount: stored.kvMount,
			ApproleMount: stored.approleMount, CreatedAt: testTime, UpdatedAt: testTime,
		}
	}
	fake, c := newFakeCore(t, map[string]fakeHandler{
		"/write/CreateSecretProvider": secretRecord, "/write/UpdateSecretProvider": secretRecord,
		"/write/CreateKeyProvider": keyRecord, "/write/UpdateKeyProvider": keyRecord,
	})

	// cicada_secret_provider
	secret := secretProviderValue("Vault", ptr("role"))
	secret.Namespace, secret.KvMount, secret.ApproleMount = str("admin"), str("teams/a"), str("auth/team-approle")
	planned := secret
	planned.Id, planned.EncryptionKey, planned.CreatedAt, planned.UpdatedAt =
		types.StringUnknown(), types.StringUnknown(), types.StringUnknown(), types.StringUnknown()
	out, _, diags := runCreate(t, &secretProviderResource{baseResource{client: c}}, planned)
	if diags.HasError() {
		t.Fatal(diags)
	}
	body := fake.sent("/write/CreateSecretProvider")
	if body["namespace"] != "admin" || body["kv_mount"] != "teams/a" || body["approle_mount"] != "auth/team-approle" {
		t.Errorf("secret provider create body %v", body)
	}
	if out.Namespace != str("admin") || out.KvMount != str("teams/a") || out.ApproleMount != str("auth/team-approle") {
		t.Errorf("secret provider state %v %v %v", out.Namespace, out.KvMount, out.ApproleMount)
	}
	for _, tc := range []struct {
		name   string
		change func(*secretProviderModel)
		want   map[string]any
	}{
		{"renamed", func(m *secretProviderModel) { m.Name = str("vault-2") }, map[string]any{}},
		{"namespace changed", func(m *secretProviderModel) { m.Namespace = str("admin/team-b") },
			map[string]any{"namespace": "admin/team-b"}},
		{"kv mount removed", func(m *secretProviderModel) { m.KvMount = types.StringNull() }, map[string]any{"kv_mount": ""}},
		{"approle mount changed", func(m *secretProviderModel) { m.ApproleMount = str("auth/other") },
			map[string]any{"approle_mount": "auth/other"}},
	} {
		fake.reset()
		stored.namespace, stored.kvMount, stored.approleMount = ptr("admin"), ptr("teams/a"), ptr("auth/team-approle")
		next := secret
		tc.change(&next)
		out, diags := runUpdate(t, &secretProviderResource{baseResource{client: c}}, secret, next)
		if diags.HasError() {
			t.Fatalf("%s: %v", tc.name, diags)
		}
		sent := fake.sent("/write/UpdateSecretProvider")
		for _, field := range []string{"namespace", "kv_mount", "approle_mount"} {
			if want, ok := tc.want[field]; ok != (sent[field] != nil) || ok && sent[field] != want {
				t.Errorf("secret provider %s: %s sent %v, want %v", tc.name, field, sent[field], tc.want[field])
			}
		}
		if !out.Namespace.Equal(next.Namespace) || !out.KvMount.Equal(next.KvMount) || !out.ApproleMount.Equal(next.ApproleMount) {
			t.Errorf("secret provider %s: state %v %v %v", tc.name, out.Namespace, out.KvMount, out.ApproleMount)
		}
	}

	// cicada_key_provider
	stored.namespace, stored.kvMount, stored.approleMount = nil, nil, nil
	fake.reset()
	key := keyProviderModel{
		Id: str("keyprov_1"), Name: str("kms"), Kind: str("Vault"), Endpoint: str("https://vault.example.com"),
		CredentialId: str("role"), Credential: str("secret-id"), EncryptionKey: str("enckey_1"), Namespace: str("admin"),
		KvMount: str("teams/a"), ApproleMount: str("auth/team-approle"), CreatedAt: str(testTime), UpdatedAt: str(testTime),
	}
	plannedKey := key
	plannedKey.Id, plannedKey.CreatedAt, plannedKey.UpdatedAt = types.StringUnknown(), types.StringUnknown(), types.StringUnknown()
	outKey, _, diags := runCreate(t, &keyProviderResource{baseResource{client: c}}, plannedKey)
	if diags.HasError() {
		t.Fatal(diags)
	}
	body = fake.sent("/write/CreateKeyProvider")
	if body["namespace"] != "admin" || body["kv_mount"] != "teams/a" || body["approle_mount"] != "auth/team-approle" {
		t.Errorf("key provider create body %v", body)
	}
	if outKey.Namespace != str("admin") || outKey.KvMount != str("teams/a") || outKey.ApproleMount != str("auth/team-approle") {
		t.Errorf("key provider state %v %v %v", outKey.Namespace, outKey.KvMount, outKey.ApproleMount)
	}
	fake.reset()
	nextKey := key
	nextKey.Namespace, nextKey.ApproleMount = types.StringNull(), str("auth/other")
	if _, diags := runUpdate(t, &keyProviderResource{baseResource{client: c}}, key, nextKey); diags.HasError() {
		t.Fatal(diags)
	}
	sent := fake.sent("/write/UpdateKeyProvider")
	if sent["namespace"] != "" || sent["approle_mount"] != "auth/other" || sent["kv_mount"] != nil {
		t.Errorf("key provider update body %v", sent)
	}
}

// TestVaultSettingsDataSources checks the secret and key provider data
// sources expose the namespace and mounts.
func TestVaultSettingsDataSources(t *testing.T) {
	_, c := newFakeCore(t, map[string]fakeHandler{
		"/read/GetSecretProvider": respond(client.SecretProvider{
			Id: "secprov_1", Name: "vault", Kind: "Vault", Endpoint: "https://vault.example.com", Namespace: ptr("admin"),
			KvMount: ptr("teams/a"), CreatedAt: testTime, UpdatedAt: testTime,
		}),
		"/read/GetKeyProvider": respond(client.KeyProvider{
			Id: "keyprov_1", Name: "kms", Kind: "Vault", Endpoint: "https://vault.example.com", ApproleMount: ptr("auth/kms"),
			CreatedAt: testTime, UpdatedAt: testTime,
		}),
	})
	state, diags := runDataSource(t, &secretProviderDataSource{baseDataSource{client: c}}, map[string]tftypes.Value{"id": tfString("secprov_1")})
	if diags.HasError() {
		t.Fatal(diags)
	}
	if stringAt(t, state, "namespace").ValueString() != "admin" || stringAt(t, state, "kv_mount").ValueString() != "teams/a" ||
		!stringAt(t, state, "approle_mount").IsNull() {
		t.Errorf("secret provider data source %v %v %v", stringAt(t, state, "namespace"), stringAt(t, state, "kv_mount"),
			stringAt(t, state, "approle_mount"))
	}
	state, diags = runDataSource(t, &keyProviderDataSource{baseDataSource{client: c}}, map[string]tftypes.Value{"id": tfString("keyprov_1")})
	if diags.HasError() {
		t.Fatal(diags)
	}
	if !stringAt(t, state, "namespace").IsNull() || stringAt(t, state, "approle_mount").ValueString() != "auth/kms" {
		t.Errorf("key provider data source %v %v", stringAt(t, state, "namespace"), stringAt(t, state, "approle_mount"))
	}
}

// TestKeyProviderRelocationWarning checks a plan changing a `Vault`
// key provider's `namespace` or `kv_mount` warns, on that attribute,
// that every encryption key living on the provider relocates (Core
// never rewrites a key's stored `path`), saying from what to what and
// that the change is a super admin's while keys live on it; and that
// nothing else warns: an unchanged plan, a rename, `approle_mount`
// (which moves no key), a create, a replacement (a new `kind`), and a
// secret provider, whose mappings' paths are reinterpreted instead (its
// descriptions say so). A value known only at apply may change, so it
// warns too. The warning never refuses the plan nor changes the
// planned value.
func TestKeyProviderRelocationWarning(t *testing.T) {
	str := types.StringValue
	prior := keyProviderModel{
		Id: str("keyprov_1"), Name: str("kms"), Kind: str("Vault"), Endpoint: str("https://vault.example.com"),
		CredentialId: str("role"), Credential: str("secret-id"), EncryptionKey: str("enckey_1"), Namespace: str("admin"),
		KvMount: str("teams/a"), ApproleMount: str("auth/team-approle"), CreatedAt: str(testTime), UpdatedAt: str(testTime),
	}
	noMount := prior
	noMount.KvMount = types.StringNull()
	config := map[string]tftypes.Value{
		"name": tfString("kms"), "kind": tfString("Vault"), "endpoint": tfString("https://vault.example.com"),
		"credential_id": tfString("role"), "credential": tfString("secret-id"), "encryption_key": tfString("enckey_1"),
		"namespace": tfString("admin"), "kv_mount": tfString("teams/a"), "approle_mount": tfString("auth/team-approle"),
	}
	set := func(attr string, v tftypes.Value) map[string]tftypes.Value {
		return merge(config, map[string]tftypes.Value{attr: v})
	}
	for _, c := range []struct {
		name  string
		prior *keyProviderModel
		set   map[string]tftypes.Value
		// warns is the attribute warned on ("" for none), and says
		// what the warning must hold.
		warns string
		says  []string
	}{
		{"unchanged", &prior, config, "", nil},
		{"renamed", &prior, set("name", tfString("kms-2")), "", nil},
		{"approle mount changed", &prior, set("approle_mount", tfString("auth/other")), "", nil},
		{"kv mount changed", &prior, set("kv_mount", tfString("teams/b")), "kv_mount",
			[]string{"from `teams/a` to `teams/b`", "never rewrites a key's stored `path`", "super-admin key"}},
		{"kv mount removed", &prior, set("kv_mount", omit), "kv_mount",
			[]string{"from `teams/a` to unset (the first segment of a key's `path` names the mount)"}},
		{"kv mount set", &noMount, config, "kv_mount", []string{"from unset (the first segment of a key's `path` " +
			"names the mount) to `teams/a`"}},
		{"kv mount known at apply", &prior, set("kv_mount", tfUnknownString()), "kv_mount",
			[]string{"known only at apply", "`teams/a`"}},
		{"namespace changed", &prior, set("namespace", tfString("admin/team-b")), "namespace",
			[]string{"from `admin` to `admin/team-b`", "with the new `namespace`"}},
		{"namespace removed", &prior, set("namespace", omit), "namespace",
			[]string{"from `admin` to unset (the root namespace)"}},
		{"create", nil, set("kv_mount", tfString("teams/b")), "", nil},
		{"replaced for a new kind", &prior, map[string]tftypes.Value{
			"name": tfString("kms"), "kind": tfString("Cicada"), "endpoint": tfString("https://cicada.example.com"),
			"credential": tfString(testSigningKey), "encryption_key": tfString("enckey_1"),
		}, "", nil},
	} {
		out := planResourceChange(t, "cicada_key_provider", &keyProviderResource{}, c.prior, c.set)
		failOn(t, out.errors())
		var warned []string
		for _, d := range out.diags {
			if d.Severity == tfprotov6.DiagnosticSeverityWarning {
				warned = append(warned, attributeName(d.Attribute))
				for _, text := range c.says {
					if !strings.Contains(d.Detail, text) {
						t.Errorf("key provider, %s: warning %q does not say %q", c.name, d.Detail, text)
					}
				}
			}
		}
		sort.Strings(warned)
		if want := strings.Fields(c.warns); strings.Join(warned, ",") != strings.Join(want, ",") {
			t.Errorf("key provider, %s: warned on %v, want %v (%v)", c.name, warned, want, out.warnings())
		}
		var configured string
		if v, ok := c.set["kv_mount"]; ok && v.IsKnown() && v.As(&configured) == nil && out.model.KvMount != str(configured) {
			t.Errorf("key provider, %s: planned kv_mount %v, configured %q", c.name, out.model.KvMount, configured)
		}
	}

	// A secret provider's mappings are reinterpreted, not relocated:
	// no warning, the descriptions say what a change does.
	secret := secretProviderValue("Vault", ptr("role"))
	secret.Namespace, secret.KvMount = str("admin"), str("teams/a")
	out := planResourceChange(t, "cicada_secret_provider", &secretProviderResource{}, &secret, map[string]tftypes.Value{
		"name": tfString(secret.Name.ValueString()), "kind": tfString("Vault"), "endpoint": tfString(secret.Endpoint.ValueString()),
		"credential_id": tfString("role"), "credential": tfString(secret.Credential.ValueString()),
		"namespace": tfString("admin/team-b"), "kv_mount": tfString("teams/b"),
	})
	failOn(t, out.errors())
	if warnings := out.warnings(); len(warnings) > 0 {
		t.Errorf("secret provider: warned %v", warnings)
	}
	for _, c := range []struct {
		r          resource.Resource
		attr, says string
	}{
		{&secretProviderResource{}, "namespace", "reinterprets every mapping's `path`"},
		{&secretProviderResource{}, "kv_mount", "reinterprets every mapping's `path`"},
		{&keyProviderResource{}, "namespace", "relocates every encryption key"},
		{&keyProviderResource{}, "kv_mount", "relocates every encryption key"},
		{&keyProviderResource{}, "approle_mount", "**super-admin** key while encryption keys live on the provider"},
	} {
		attr := resourceSchemaOf(t, c.r).Attributes[c.attr]
		if !strings.Contains(attr.GetMarkdownDescription(), c.says) {
			t.Errorf("%T.%s: description does not say %q", c.r, c.attr, c.says)
		}
	}
}
