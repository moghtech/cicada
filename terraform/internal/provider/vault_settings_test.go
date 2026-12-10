package provider

import (
	"sort"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
)

// configuredVaultSettings are a Vault provider's optional namespace
// and mounts (D18), as configured.
var configuredVaultSettings = map[string]tftypes.Value{
	"namespace": tfString("admin/team-a"), "kv_mount": tfString("teams/a"), "auth_mount": tfString("auth/team-approle"),
}

// vaultConfig is a `Vault` provider's configuration (an AppRole login,
// the secret id inline), for the Vault settings' plan-time checks.
var vaultConfig = map[string]tftypes.Value{
	"name": tfString("vault"), "kind": tfString("Vault"), "endpoint": tfString("https://vault.example.com"),
	"credential": tfString("token"), "credential_id": tfString("role"), "encryption_key": tfString("enckey_1"),
}

// TestVaultSettingsValidateConfig checks the Vault namespace and mount
// attributes plan on `Vault` providers only, spelled as Core stores
// them: no surrounding slashes or whitespace, never empty (leave one out
// for the default).
func TestVaultSettingsValidateConfig(t *testing.T) {
	check := func(name string, set map[string]tftypes.Value, ok bool) {
		t.Helper()
		if errs := validateConfig(t, "cicada_provider", &providerResource{}, set); (len(errs) == 0) != ok {
			t.Errorf("%s: errors %v, want ok = %v", name, errs, ok)
		}
	}
	check("vault, defaults", vaultConfig, true)
	check("vault, all three", merge(vaultConfig, configuredVaultSettings), true)
	check("vault, namespace only", merge(vaultConfig, map[string]tftypes.Value{"namespace": tfString("admin")}), true)
	check("vault, unknown namespace", merge(vaultConfig, map[string]tftypes.Value{"namespace": tfUnknownString()}), true)
	for attr, bad := range map[string]string{
		"namespace": "admin/", "kv_mount": "/teams/a", "auth_mount": "auth/approle/",
	} {
		check(attr+" with a slash", merge(vaultConfig, map[string]tftypes.Value{attr: tfString(bad)}), false)
		check(attr+" padded", merge(vaultConfig, map[string]tftypes.Value{attr: tfString(" x")}), false)
		check(attr+" empty", merge(vaultConfig, map[string]tftypes.Value{attr: tfString("")}), false)
	}
	// Other kinds have no namespace or mounts.
	for kind, base := range map[string]map[string]tftypes.Value{
		"barbican": {
			"name": tfString("barbican"), "kind": tfString("Barbican"), "endpoint": tfString("https://keymanager.example.com"),
			"auth_endpoint": tfString("https://keystone.example.com"), "credential_id": tfString("app"), "credential": tfString("secret"),
			"encryption_key": tfString("enckey_1"),
		},
		"cicada": {
			"name": tfString("remote"), "kind": tfString("Cicada"), "endpoint": tfString("https://cicada.example.com"),
			"credential_id": tfString("K_remote_key_K"), "credential": tfString("S_remote_secret_S"), "encryption_key": tfString("enckey_1"),
		},
		"ovh": {
			"name": tfString("okms"), "kind": tfString("OvhKms"), "endpoint": tfString("https://eu-west-rbx.okms.ovh.net"),
			"kms_id": tfString("kms"), "token_path": tfString("/run/okms-token"),
		},
		"git": {"name": tfString("github"), "kind": tfString("Git"), "endpoint": tfString("https://github.com")},
	} {
		check(kind+" without the settings", base, true)
		for attr, value := range configuredVaultSettings {
			check(kind+" with "+attr, merge(base, map[string]tftypes.Value{attr: value}), false)
		}
	}
}

// TestVaultSettingRules checks the Vault namespace and mounts are held
// to Core's rule (validate_vault_setting, provider_rules.rs) at plan
// time, so a value Core refuses (400) fails the plan instead of the
// apply. Rule by rule, in Core's order (the first rule a value breaks is
// the one reported): no surrounding slashes or whitespace (refused,
// never trimmed); every `/`-separated segment plain, as a secret
// mapping's path (not empty, `.` or `..`, none of `%`, `?`, `#`, `\` or
// a control character), since each value becomes part of the Vault urls
// or paths Cicada requests; the namespace in ASCII (it is a header); the
// AppRole mount under `auth/`. The empty string is the provider's own
// rule: Core reads it as no value (a clear, on an update), which is what
// the provider sends for an attribute removed from the configuration.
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
		{"auth_mount", "auth/approle", ok},
		{"auth_mount", "auth/teams/a/approle", ok},

		{"namespace", "", empty},
		{"kv_mount", "", empty},
		{"auth_mount", "", empty},

		{"namespace", "/admin", surrounding},
		{"namespace", "admin/", surrounding},
		{"kv_mount", "/", surrounding},
		{"kv_mount", " teams/a", surrounding},
		{"kv_mount", "teams/a\n", surrounding},
		// Unicode whitespace, which Core's trim strips as well.
		{"namespace", "admin ", surrounding},
		{"auth_mount", "auth/", surrounding},
		{"auth_mount", "/approle", surrounding},

		{"kv_mount", "teams//a", segments},
		{"kv_mount", "teams/./a", segments},
		{"kv_mount", "teams/../a", segments},
		{"kv_mount", ".", segments},
		{"namespace", "admin/..", segments},
		{"auth_mount", "auth/../sys", segments},
		{"auth_mount", "approle/..", segments},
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

		{"auth_mount", "approle", auth},
		{"auth_mount", "auth", auth},
		{"auth_mount", "Auth/approle", auth},
		{"auth_mount", "authn/approle", auth},
	}
	for _, c := range cases {
		errs := validateConfig(t, "cicada_provider", &providerResource{}, merge(vaultConfig, map[string]tftypes.Value{c.attr: tfString(c.value)}))
		if c.want == ok {
			if len(errs) > 0 {
				t.Errorf("%s = %q: refused: %v", c.attr, c.value, errs)
			}
			continue
		}
		if len(errs) != 1 || !strings.Contains(errs[0], c.want) || !strings.Contains(errs[0], "`"+c.attr+"`") {
			t.Errorf("%s = %q: errors %q, want one naming `%s` and saying %q", c.attr, c.value, errs, c.attr, c.want)
		}
	}
}

// TestVaultSettingsRequests checks the namespace and mounts go out
// with a create, are read back from the record, and travel on an
// update only when they change, a removed one as "" (absent leaves the
// stored value in place).
func TestVaultSettingsRequests(t *testing.T) {
	str := types.StringValue
	stored := struct{ namespace, kvMount, authMount *string }{}
	record := func(params map[string]any) (int, any) {
		for field, target := range map[string]**string{
			"namespace": &stored.namespace, "kv_mount": &stored.kvMount, "auth_mount": &stored.authMount,
		} {
			if v, ok := params[field].(string); ok {
				*target = nonEmpty(v)
			}
		}
		r := providerRecord("Vault", "vault", "https://vault.example.com")
		r.CredentialId, r.CredentialSet, r.EncryptionKey = ptr("role"), true, ptr("enckey_1")
		r.Namespace, r.KvMount, r.AuthMount = stored.namespace, stored.kvMount, stored.authMount
		return 200, r
	}
	fake, c := newFakeCore(t, map[string]fakeHandler{"/write/CreateProvider": record, "/write/UpdateProvider": record})
	r := &providerResource{baseResource{client: c}}

	vault := vaultProviderValue(ptr("role"))
	vault.Namespace, vault.KvMount, vault.AuthMount = str("admin"), str("teams/a"), str("auth/team-approle")
	planned := vault
	planned.Id, planned.Serves, planned.CreatedAt, planned.UpdatedAt = types.StringUnknown(), types.ListUnknown(types.StringType),
		types.StringUnknown(), types.StringUnknown()
	planned.CacheTtlSecs, planned.PollIntervalSecs = types.Int64Unknown(), types.Int64Unknown()
	out, _, diags := runCreate(t, r, planned)
	if diags.HasError() {
		t.Fatal(diags)
	}
	body := fake.sent("/write/CreateProvider")
	if body["namespace"] != "admin" || body["kv_mount"] != "teams/a" || body["auth_mount"] != "auth/team-approle" {
		t.Errorf("create body %v", body)
	}
	if out.Namespace != str("admin") || out.KvMount != str("teams/a") || out.AuthMount != str("auth/team-approle") {
		t.Errorf("state %v %v %v", out.Namespace, out.KvMount, out.AuthMount)
	}
	for _, tc := range []struct {
		name   string
		change func(*providerResourceModel)
		want   map[string]any
	}{
		{"renamed", func(m *providerResourceModel) { m.Name = str("vault-2") }, map[string]any{}},
		{"namespace changed", func(m *providerResourceModel) { m.Namespace = str("admin/team-b") },
			map[string]any{"namespace": "admin/team-b"}},
		{"kv mount removed", func(m *providerResourceModel) { m.KvMount = types.StringNull() }, map[string]any{"kv_mount": ""}},
		{"approle mount changed", func(m *providerResourceModel) { m.AuthMount = str("auth/other") },
			map[string]any{"auth_mount": "auth/other"}},
		{"namespace removed, mount changed", func(m *providerResourceModel) { m.Namespace, m.AuthMount = types.StringNull(), str("auth/other") },
			map[string]any{"namespace": "", "auth_mount": "auth/other"}},
	} {
		fake.reset()
		stored.namespace, stored.kvMount, stored.authMount = ptr("admin"), ptr("teams/a"), ptr("auth/team-approle")
		next := vault
		tc.change(&next)
		out, diags := runUpdate(t, r, vault, next)
		if diags.HasError() {
			t.Fatalf("%s: %v", tc.name, diags)
		}
		sent := fake.sent("/write/UpdateProvider")
		for _, field := range []string{"namespace", "kv_mount", "auth_mount"} {
			if want, ok := tc.want[field]; ok != (sent[field] != nil) || ok && sent[field] != want {
				t.Errorf("%s: %s sent %v, want %v", tc.name, field, sent[field], tc.want[field])
			}
		}
		if !out.Namespace.Equal(next.Namespace) || !out.KvMount.Equal(next.KvMount) || !out.AuthMount.Equal(next.AuthMount) {
			t.Errorf("%s: state %v %v %v", tc.name, out.Namespace, out.KvMount, out.AuthMount)
		}
	}
}

// TestVaultSettingsDataSource checks the provider data source exposes
// the namespace and mounts.
func TestVaultSettingsDataSource(t *testing.T) {
	record := providerRecord("Vault", "vault", "https://vault.example.com")
	record.Namespace, record.KvMount = ptr("admin"), ptr("teams/a")
	_, c := newFakeCore(t, map[string]fakeHandler{"/read/GetProvider": respond(record)})
	state, diags := runDataSource(t, &providerDataSource{baseDataSource{client: c}}, map[string]tftypes.Value{"id": tfString("prov_1")})
	if diags.HasError() {
		t.Fatal(diags)
	}
	if stringAt(t, state, "namespace").ValueString() != "admin" || stringAt(t, state, "kv_mount").ValueString() != "teams/a" ||
		!stringAt(t, state, "auth_mount").IsNull() {
		t.Errorf("data source %v %v %v", stringAt(t, state, "namespace"), stringAt(t, state, "kv_mount"),
			stringAt(t, state, "auth_mount"))
	}
}

// TestVaultRelocationWarning checks a plan changing a `Vault`
// provider's `namespace` or `kv_mount` warns, on that attribute, that
// every encryption key living on the provider relocates (Core never
// rewrites a key's stored `path`) and every mapping's path is
// reinterpreted, saying from what to what and that the change takes
// `encryption_key:custody` on the keys living on it; and that nothing
// else warns: an
// unchanged plan, a rename, `auth_mount` (which moves no key), a create
// and a replacement (a new `kind`). A value known only at apply may
// change, so it warns too. The warning never refuses the plan nor
// changes the planned value.
func TestVaultRelocationWarning(t *testing.T) {
	str := types.StringValue
	prior := vaultProviderValue(ptr("role"))
	prior.Credential = str("secret-id")
	prior.Namespace, prior.KvMount, prior.AuthMount = str("admin"), str("teams/a"), str("auth/team-approle")
	noMount := prior
	noMount.KvMount = types.StringNull()
	config := map[string]tftypes.Value{
		"name": tfString("vault"), "kind": tfString("Vault"), "endpoint": tfString("https://vault.example.com"),
		"credential_id": tfString("role"), "credential": tfString("secret-id"), "encryption_key": tfString("enckey_1"),
		"namespace": tfString("admin"), "kv_mount": tfString("teams/a"), "auth_mount": tfString("auth/team-approle"),
	}
	set := func(attr string, v tftypes.Value) map[string]tftypes.Value {
		return merge(config, map[string]tftypes.Value{attr: v})
	}
	for _, c := range []struct {
		name  string
		prior *providerResourceModel
		set   map[string]tftypes.Value
		// warns is the attribute warned on ("" for none), and says
		// what the warning must hold.
		warns string
		says  []string
	}{
		{"unchanged", &prior, config, "", nil},
		{"renamed", &prior, set("name", tfString("vault-2")), "", nil},
		{"approle mount changed", &prior, set("auth_mount", tfString("auth/other")), "", nil},
		{"kv mount changed", &prior, set("kv_mount", tfString("teams/b")), "kv_mount",
			[]string{"from `teams/a` to `teams/b`", "never rewrites a stored `path`", "`encryption_key:custody` on them", "every secret mapping"}},
		{"kv mount removed", &prior, set("kv_mount", omit), "kv_mount",
			[]string{"from `teams/a` to unset (the first segment of a key's or mapping's `path` names the mount)"}},
		{"kv mount set", &noMount, config, "kv_mount", []string{"from unset (the first segment of a key's or mapping's `path` " +
			"names the mount) to `teams/a`"}},
		{"kv mount known at apply", &prior, set("kv_mount", tfUnknownString()), "kv_mount",
			[]string{"known only at apply", "`teams/a`"}},
		{"namespace changed", &prior, set("namespace", tfString("admin/team-b")), "namespace",
			[]string{"from `admin` to `admin/team-b`", "with the new `namespace`"}},
		{"namespace removed", &prior, set("namespace", omit), "namespace",
			[]string{"from `admin` to unset (the root namespace)"}},
		{"create", nil, set("kv_mount", tfString("teams/b")), "", nil},
		{"replaced for a new kind", &prior, map[string]tftypes.Value{
			"name": tfString("vault"), "kind": tfString("Cicada"), "endpoint": tfString("https://cicada.example.com"),
			"credential": tfString(testSigningKey), "encryption_key": tfString("enckey_1"),
		}, "", nil},
	} {
		out := planResourceChange(t, "cicada_provider", &providerResource{}, c.prior, c.set)
		failOn(t, out.errors())
		var warned []string
		for _, d := range out.diags {
			if d.Severity == tfprotov6.DiagnosticSeverityWarning {
				warned = append(warned, attributeName(d.Attribute))
				for _, text := range c.says {
					if !strings.Contains(d.Detail, text) {
						t.Errorf("%s: warning %q does not say %q", c.name, d.Detail, text)
					}
				}
			}
		}
		sort.Strings(warned)
		if want := strings.Fields(c.warns); strings.Join(warned, ",") != strings.Join(want, ",") {
			t.Errorf("%s: warned on %v, want %v (%v)", c.name, warned, want, out.warnings())
		}
		var configured string
		if v, ok := c.set["kv_mount"]; ok && v.IsKnown() && v.As(&configured) == nil && out.model.KvMount != str(configured) {
			t.Errorf("%s: planned kv_mount %v, configured %q", c.name, out.model.KvMount, configured)
		}
	}

	// The descriptions of the namespace and the KV mount say what a
	// change does, and each Vault setting links to the docs.
	for attr, relocates := range map[string]bool{"namespace": true, "kv_mount": true, "auth_mount": false} {
		description := resourceSchemaOf(t, &providerResource{}).Attributes[attr].GetMarkdownDescription()
		if strings.Contains(description, vaultRelocation) != relocates {
			t.Errorf("%s: description says the relocation: %v, want %v", attr, !relocates, relocates)
		}
		if !strings.HasSuffix(description, vaultSettingsLink) {
			t.Errorf("%s: description does not end with the link to the docs: %s", attr, description)
		}
	}
}
