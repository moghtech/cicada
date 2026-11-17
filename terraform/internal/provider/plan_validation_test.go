package provider

import (
	"context"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/providerserver"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
)

// validateConfig runs the framework's config validation of the
// resource typeName with the configured attributes, as a Terraform
// taking write-only attributes (1.11+) asks for it, returning its
// error diagnostics.
func validateConfig(t *testing.T, typeName string, r resource.Resource, set map[string]tftypes.Value) []string {
	t.Helper()
	return validateConfigFrom(t, typeName, r, set, true)
}

// validateConfigFrom is validateConfig from a Terraform taking
// write-only attributes or not (before 1.11).
func validateConfigFrom(t *testing.T, typeName string, r resource.Resource, set map[string]tftypes.Value, writeOnly bool) []string {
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
	var errors []string
	for _, d := range res.Diagnostics {
		if d.Severity == tfprotov6.DiagnosticSeverityError {
			errors = append(errors, d.Summary+": "+d.Detail)
		}
	}
	return errors
}

// TestNamesCoreRefuses checks the names Core refuses (names.rs, plus
// the trimming of every other name and the auth api's username rule)
// fail at plan time, per resource, and ordinary ones pass.
func TestNamesCoreRefuses(t *testing.T) {
	vault := map[string]tftypes.Value{
		"kind": tfString("Vault"), "endpoint": tfString("https://vault.example.com"), "credential": tfString("token"),
		"encryption_key": tfString("enckey_1"),
	}
	// Control characters inside a name (a tab, a CR, an escape, DEL, a
	// C1 next line), which Core refuses in the names no grammar
	// reserves characters in (refuse_control_characters).
	controlled := func(names ...string) []string {
		return append(names, "a\tb", "a\rb", "a\x1b[31mb", "a\x7fb", "a\u0085b")
	}
	cases := []struct {
		typeName  string
		r         resource.Resource
		attribute string
		ok, bad   []string
		base      map[string]tftypes.Value
	}{
		// Filesystem and environment names reserve their grammars'
		// separators, and refuse every control character too (Core's
		// validate_filesystem_name / validate_environment_name, D-C8).
		{"cicada_filesystem", &filesystemResource{}, "name",
			[]string{"app", "my-app.v2_x@eu", "a b", "a=b", "*"},
			controlled(".", "..", "a/b", "a\x00b", "a,b", "a|b", "a;b", "a?b", "a\nb"), nil},
		// Node and secret names refuse every control character too
		// (Core's validate_node_name / validate_secret_name), and a node
		// is not named `*`.
		{"cicada_node", &nodeResource{}, "name",
			[]string{"app.env", ".hidden", "a,b;c?", "a b", "a*", "**"},
			controlled(".", "..", "a/b", "a\x00b", "*", "a\nb"), map[string]tftypes.Value{"filesystem": tfString("fs_1")}},
		{"cicada_environment", &environmentResource{}, "name",
			[]string{"prod", "my-app.v2_x@eu", "a b"},
			controlled(".", "..", "a/b", "c++", "a,b", "a&b", "a|b", "a;b", "a?b", "a=b", "a\nb"), nil},
		{"cicada_secret", &secretResource{}, "name",
			[]string{"DB_PASSWORD", "app/db.password", "a b", "*"},
			controlled("A:B", "A=B", "#A", "export A", "\uFEFFA", "a\nb", "a\x00b"),
			map[string]tftypes.Value{"environment": tfString("env_1")}},
		{"cicada_device", &deviceResource{}, "name", []string{"web-1", "web 1 é"}, controlled("", " web", "web\t"),
			map[string]tftypes.Value{"public_keys": tfStringSet(testPublicKey)}},
		{"cicada_onboarding_key", &onboardingKeyResource{}, "name", []string{"app", "app key"}, controlled("", "app "), nil},
		{"cicada_policy", &policyResource{}, "name", []string{"readers", "read ers"}, controlled("", " readers"), nil},
		{"cicada_role", &roleResource{}, "name", []string{"release-manager", "release managers é"}, controlled("", "release "), nil},
		{"cicada_secret_mapping", &secretMappingResource{}, "name", []string{"vault", "café / prod"}, controlled("", " vault"),
			map[string]tftypes.Value{"environment": tfString("env_1"), "provider_id": tfString("prov_1")}},
		{"cicada_encryption_key", &encryptionKeyResource{}, "name", []string{"main", "main key"}, controlled("", "main\n"),
			map[string]tftypes.Value{"kind": tfString("Database")}},
		{"cicada_provider", &providerResource{}, "name", []string{"vault", "va ult"}, controlled("", "vault "), vault},
		{"cicada_user", &userResource{}, "username",
			[]string{"alice", "a.b-c_d@example.com", strings.Repeat("a", 100)},
			[]string{"", " alice", "al ice", "alice!", "\u00e5lice", strings.Repeat("a", 101)}, nil},
	}
	for _, c := range cases {
		for _, name := range c.ok {
			if errs := validateConfig(t, c.typeName, c.r, merge(c.base, map[string]tftypes.Value{c.attribute: tfString(name)})); len(errs) > 0 {
				t.Errorf("%s %s %q: %v", c.typeName, c.attribute, name, errs)
			}
		}
		for _, name := range c.bad {
			if errs := validateConfig(t, c.typeName, c.r, merge(c.base, map[string]tftypes.Value{c.attribute: tfString(name)})); len(errs) == 0 {
				t.Errorf("%s %s %q: accepted, Core refuses it", c.typeName, c.attribute, name)
			}
		}
	}
}

// TestPlanTimeChecks covers the other values Core refuses or rewrites,
// checked at plan time.
func TestPlanTimeChecks(t *testing.T) {
	fileData := map[string]tftypes.Value{"filesystem": tfString("fs_1"), "name": tfString("a"), "data": tfString("x")}
	envFile := func(text tftypes.Value) map[string]tftypes.Value {
		return map[string]tftypes.Value{"environment": tfString("env_1"), "env_file": text}
	}
	claim := func(name string) map[string]tftypes.Value {
		claimType := tftypes.Object{AttributeTypes: map[string]tftypes.Type{"claim": tftypes.String, "pattern": tftypes.String}}
		return map[string]tftypes.Value{"name": tfString("ci"), "claims": tftypes.NewValue(tftypes.List{ElementType: claimType}, []tftypes.Value{
			tftypes.NewValue(claimType, map[string]tftypes.Value{"claim": tfString(name), "pattern": tfString("org/app")}),
		})}
	}
	issuer := map[string]tftypes.Value{
		"name": tfString("ci"), "issuer_url": tfString("https://token.actions.githubusercontent.com"),
		"audiences": tfStringSet("https://cicada.example.com"),
	}
	cases := []struct {
		name     string
		typeName string
		r        resource.Resource
		set      map[string]tftypes.Value
		ok       bool
	}{
		{"folder (default kind) with data", "cicada_node", &nodeResource{}, fileData, false},
		{"folder with data", "cicada_node", &nodeResource{}, merge(fileData, map[string]tftypes.Value{"kind": tfString("Folder")}), false},
		{"file with data", "cicada_node", &nodeResource{}, merge(fileData, map[string]tftypes.Value{"kind": tfString("File")}), true},
		{"unknown kind with data", "cicada_node", &nodeResource{}, merge(fileData, map[string]tftypes.Value{"kind": tfUnknownString()}), true},
		{"policy filesystem by id", "cicada_policy", &policyResource{}, map[string]tftypes.Value{"name": tfString("p"), "filesystems": tfStringSet("fs_01j9zq3v6sk2m8f4d0c7b5a3e1")}, true},
		{"policy filesystem by name", "cicada_policy", &policyResource{}, map[string]tftypes.Value{"name": tfString("p"), "filesystems": tfStringSet("app")}, false},
		{"policy encryption key by id", "cicada_policy", &policyResource{}, map[string]tftypes.Value{"name": tfString("p"), "encryption_keys": tfStringSet("enckey_01j9zq3v6sk2m8f4d0c7b5a3e1")}, true},
		{"policy encryption key by name", "cicada_policy", &policyResource{}, map[string]tftypes.Value{"name": tfString("p"), "encryption_keys": tfStringSet("kek")}, false},
		{"blank private key", "cicada_onboarding_key", &onboardingKeyResource{}, map[string]tftypes.Value{"name": tfString("k"), "private_key": tfString(" ")}, false},
		{"empty private key", "cicada_onboarding_key", &onboardingKeyResource{}, map[string]tftypes.Value{"name": tfString("k"), "private_key": tfString("")}, false},
		{"own short private key", "cicada_onboarding_key", &onboardingKeyResource{}, map[string]tftypes.Value{"name": tfString("k"), "private_key": tfString("O_mine_O")}, false},
		{"env file", "cicada_environment_env_file", &environmentEnvFileResource{}, envFile(tfString("A=1\n# described\nB=2\n")), true},
		{"env file name with a colon", "cicada_environment_env_file", &environmentEnvFileResource{}, envFile(tfString("A:B=1\n")), false},
		{"env file name with a tab", "cicada_environment_env_file", &environmentEnvFileResource{}, envFile(tfString("A\tB=1\n")), false},
		{"env file name too long", "cicada_environment_env_file", &environmentEnvFileResource{}, envFile(tfString(strings.Repeat("A", 1025) + "=1\n")), false},
		{"env file malformed", "cicada_environment_env_file", &environmentEnvFileResource{}, envFile(tfString("not an entry\n")), false},
		{"env file not known yet", "cicada_environment_env_file", &environmentEnvFileResource{}, envFile(tfUnknownString()), true},
		{"issuer claim", "cicada_trusted_issuer", &trustedIssuerResource{}, merge(issuer, map[string]tftypes.Value{"rules": rulesOf(t, claim("repository"))}), true},
		{"issuer claim padded", "cicada_trusted_issuer", &trustedIssuerResource{}, merge(issuer, map[string]tftypes.Value{"rules": rulesOf(t, claim(" repository"))}), false},
		// The policy scope spellings are no group names: Core 400s
		// them on principals (and `<prefix>/*` outside
		// managed_groups), so they fail at plan time.
		{"user plain group", "cicada_user", &userResource{}, map[string]tftypes.Value{"username": tfString("u"), "groups": tfStringSet("ops")}, true},
		{"user group star", "cicada_user", &userResource{}, map[string]tftypes.Value{"username": tfString("u"), "groups": tfStringSet("*")}, false},
		{"user group prefix entry", "cicada_user", &userResource{}, map[string]tftypes.Value{"username": tfString("u"), "groups": tfStringSet("ops/*")}, false},
		{"device group prefix entry", "cicada_device", &deviceResource{}, map[string]tftypes.Value{"name": tfString("d"), "groups": tfStringSet("ops/*")}, false},
		{"onboarding key group star", "cicada_onboarding_key", &onboardingKeyResource{}, map[string]tftypes.Value{"name": tfString("k"), "groups": tfStringSet("*")}, false},
		{"issuer rule group prefix entry", "cicada_trusted_issuer", &trustedIssuerResource{}, merge(issuer, map[string]tftypes.Value{"rules": rulesOf(t, map[string]tftypes.Value{"name": tfString("r"), "groups": tfStringSet("ops/*")})}), false},
		{"policy groups everyone", "cicada_policy", &policyResource{}, map[string]tftypes.Value{"name": tfString("p"), "groups": tfStringSet("*")}, true},
		{"policy groups prefix entry", "cicada_policy", &policyResource{}, map[string]tftypes.Value{"name": tfString("p"), "groups": tfStringSet("team/*")}, false},
		{"managed groups prefix entry", "cicada_policy", &policyResource{}, map[string]tftypes.Value{"name": tfString("p"), "managed_groups": tfStringSet("team/*")}, true},
		{"managed groups bare prefix", "cicada_policy", &policyResource{}, map[string]tftypes.Value{"name": tfString("p"), "managed_groups": tfStringSet("/*")}, false},
	}
	for _, c := range cases {
		errs := validateConfig(t, c.typeName, c.r, c.set)
		if c.ok && len(errs) > 0 {
			t.Errorf("%s: %v", c.name, errs)
		}
		if !c.ok && len(errs) == 0 {
			t.Errorf("%s: accepted, Core refuses it", c.name)
		}
	}
}

// rulesOf is a trusted issuer `rules` list holding one rule with the
// given attributes (every other one null).
func rulesOf(t *testing.T, set map[string]tftypes.Value) tftypes.Value {
	t.Helper()
	typ := resourceSchemaOf(t, &trustedIssuerResource{}).Type().TerraformType(context.Background()).(tftypes.Object)
	list := typ.AttributeTypes["rules"].(tftypes.List)
	return tftypes.NewValue(list, []tftypes.Value{rawObject(t, list.ElementType, set)})
}

// TestPermRange checks the permission bits Core takes, 0 up to 0o7777
// (the mode bits with setuid, setgid and sticky; it refuses anything
// above with 400), are the ones that plan: a node's `perm` and a
// folder's `permissions` above `7777` fail at plan time, and so does
// the request body built from a value that never went through the
// schema validator.
func TestPermRange(t *testing.T) {
	for _, c := range []struct {
		perm string
		ok   bool
	}{
		{"000", true}, {"644", true}, {"0644", true}, {"4755", true}, {"7777", true},
		{"10000", false}, {"17777", false}, {"77777", false}, {"0o644", false}, {"888", false}, {"64", false},
	} {
		node := map[string]tftypes.Value{"filesystem": tfString("fs_1"), "name": tfString("a"), "perm": tfString(c.perm)}
		if errs := validateConfig(t, "cicada_node", &nodeResource{}, node); (len(errs) == 0) != c.ok {
			t.Errorf("cicada_node perm %q: errors %v, want ok = %v", c.perm, errs, c.ok)
		}
		folder := map[string]tftypes.Value{
			"filesystem": tfString("fs_1"), "files": tfStringMap(map[string]string{"run.sh": "x"}),
			"permissions": tfStringMap(map[string]string{"run.sh": c.perm}),
		}
		if errs := validateConfig(t, "cicada_filesystem_folder", &filesystemFolderResource{}, folder); (len(errs) == 0) != c.ok {
			t.Errorf("cicada_filesystem_folder permissions %q: errors %v, want ok = %v", c.perm, errs, c.ok)
		}
	}
	// The body backstops, for a value the validator never saw.
	for _, c := range []struct {
		perm string
		want int64
	}{{"7777", 0o7777}, {"0644", 0o644}, {"10000", -1}, {"177777", -1}} {
		var diags diag.Diagnostics
		got := permBody(types.StringValue(c.perm), &diags)
		if c.want < 0 {
			if got != nil || !diags.HasError() {
				t.Errorf("node body perm %q: %v, %v; want a refusal", c.perm, got, diags)
			}
		} else if got == nil || *got != c.want || diags.HasError() {
			t.Errorf("node body perm %q: %v, %v; want %o", c.perm, got, diags, c.want)
		}
		diags = nil
		bits := permBits("run.sh", c.perm, &diags)
		if c.want < 0 {
			if bits != nil || !diags.HasError() {
				t.Errorf("folder body perm %q: %v, %v; want a refusal", c.perm, bits, diags)
			}
		} else if bits == nil || int64(*bits) != c.want || diags.HasError() {
			t.Errorf("folder body perm %q: %v, %v; want %o", c.perm, bits, diags, c.want)
		}
	}
}

// TestChosenOnboardingKey checks a chosen onboarding `private_key`
// plans only in a form Core takes (D2): PKCS#8 of an Ed25519 key (PEM,
// or base64 DER, surrounding whitespace ignored) or exactly 32 raw
// bytes used as given, like the `O_..._O` keys Cicada generates. A
// shorter raw value is zero padded into the seed (a guessable key), a
// value reading as a key file's path would be taken as the key its text
// makes, and the rest is no key: each is refused at plan time, as Core
// refuses it (400), and the refusal never repeats the value.
func TestChosenOnboardingKey(t *testing.T) {
	generated := "O_" + strings.Repeat("a1B2", 7) + "_O"
	for _, c := range []struct {
		name, key string
		ok        bool
	}{
		{"generated form", generated, true},
		{"32 raw bytes, not ASCII", strings.Repeat("é", 16), true},
		{"random base64 starting with a slash", "/9Kq3vXbN2pL8wR4tY6uI0oE5aS7dF1g", true},
		{"pkcs8 base64 der", testSigningKey, true},
		{"pkcs8 base64 der read with file()", testSigningKey + "\n", true},
		{"pkcs8 pem", testSigningKeyPem, true},
		{"a word", "prod", false},
		{"short raw key", "O_mine_O", false},
		{"31 raw bytes", generated[:31], false},
		{"33 raw bytes", generated + "x", false},
		{"32 raw bytes read with file()", generated + "\n", false},
		{"all zero", strings.Repeat("\x00", 32), false},
		{"absolute path", "/run/secrets/cicada-onboarding-k", false},
		{"long absolute path", "/run/secrets/cicada/onboarding-key-production", false},
		{"file prefix", "File:/run/secrets/onboarding", false},
		{"relative path", "./onboarding-key", false},
		{"home path", "~/keys/onboarding", false},
		{"drive path", `C:\keys\onboarding`, false},
		{"key file name", "onboarding-production-device.key", false},
		{"public key", testPublicKey, false},
		{"public key pem", testPublicKeyPem, false},
		{"x25519 key", testX25519SigningKey, false},
		{"x25519 key pem", testX25519SigningKeyPem, false},
		{"truncated pkcs8", testSigningKey[:40], false},
		{"not a key", "this is a long passphrase which is no key at all", false},
	} {
		errs := validateConfig(t, "cicada_onboarding_key", &onboardingKeyResource{},
			map[string]tftypes.Value{"name": tfString("k"), "private_key": tfString(c.key)})
		if (len(errs) == 0) != c.ok {
			t.Errorf("%s: errors %v, want ok = %v", c.name, errs, c.ok)
		}
		for _, e := range errs {
			if trimmed := strings.TrimSpace(c.key); len(trimmed) > 3 && strings.Contains(e, trimmed) {
				t.Errorf("%s: the refusal repeats the key: %s", c.name, e)
			}
		}
	}
	// A key only known at apply is checked then.
	if errs := validateConfig(t, "cicada_onboarding_key", &onboardingKeyResource{},
		map[string]tftypes.Value{"name": tfString("k"), "private_key": tfUnknownString()}); len(errs) > 0 {
		t.Errorf("unknown key: %v", errs)
	}
}
