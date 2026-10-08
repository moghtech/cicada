package provider

import (
	"context"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/providerserver"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
)

// validateConfig runs the framework's config validation of the
// resource typeName with the configured attributes, returning its
// error diagnostics.
func validateConfig(t *testing.T, typeName string, r resource.Resource, set map[string]tftypes.Value) []string {
	t.Helper()
	ctx := context.Background()
	typ := resourceSchemaOf(t, r).Type().TerraformType(ctx)
	config, err := tfprotov6.NewDynamicValue(typ, rawObject(t, typ, set))
	if err != nil {
		t.Fatal(err)
	}
	res, err := providerserver.NewProtocol6(New("test")())().ValidateResourceConfig(ctx,
		&tfprotov6.ValidateResourceConfigRequest{TypeName: typeName, Config: &config})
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
	}
	keyProvider := merge(vault, map[string]tftypes.Value{"encryption_key": tfString("enckey_1")})
	cases := []struct {
		typeName  string
		r         resource.Resource
		attribute string
		ok, bad   []string
		base      map[string]tftypes.Value
	}{
		{"cicada_filesystem", &filesystemResource{}, "name",
			[]string{"app", "my-app.v2_x@eu", "a b"},
			[]string{".", "..", "a/b", "a\x00b", "a,b", "a|b", "a;b", "a?b"}, nil},
		{"cicada_node", &nodeResource{}, "name",
			[]string{"app.env", ".hidden", "a,b;c?"},
			[]string{".", "..", "a/b", "a\x00b"}, map[string]tftypes.Value{"filesystem": tfString("fs_1")}},
		{"cicada_environment", &environmentResource{}, "name",
			[]string{"prod", "my-app.v2_x@eu"},
			[]string{".", "..", "a/b", "c++", "a,b", "a&b", "a|b", "a;b", "a?b", "a=b"}, nil},
		{"cicada_secret", &secretResource{}, "name",
			[]string{"DB_PASSWORD", "app/db.password", "a b"},
			[]string{"A:B", "A=B", "#A", "export A", "\uFEFFA", "a\nb"}, map[string]tftypes.Value{"environment": tfString("env_1")}},
		{"cicada_device", &deviceResource{}, "name", []string{"web-1"}, []string{"", " web", "web\t"},
			map[string]tftypes.Value{"public_keys": tfStringSet(testPublicKey)}},
		{"cicada_onboarding_key", &onboardingKeyResource{}, "name", []string{"app"}, []string{"", "app "}, nil},
		{"cicada_policy", &policyResource{}, "name", []string{"readers"}, []string{"", " readers"}, nil},
		{"cicada_encryption_key", &encryptionKeyResource{}, "name", []string{"main"}, []string{"", "main\n"},
			map[string]tftypes.Value{"kind": tfString("Database")}},
		{"cicada_key_provider", &keyProviderResource{}, "name", []string{"kms"}, []string{"", " kms"}, keyProvider},
		{"cicada_secret_provider", &secretProviderResource{}, "name", []string{"vault"}, []string{"", "vault "}, vault},
		{"cicada_filesystem_provider", &filesystemProviderResource{}, "name", []string{"github"}, []string{"", " github"},
			map[string]tftypes.Value{"endpoint": tfString("https://github.com")}},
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
		{"blank private key", "cicada_onboarding_key", &onboardingKeyResource{}, map[string]tftypes.Value{"name": tfString("k"), "private_key": tfString(" ")}, false},
		{"empty private key", "cicada_onboarding_key", &onboardingKeyResource{}, map[string]tftypes.Value{"name": tfString("k"), "private_key": tfString("")}, false},
		{"own private key", "cicada_onboarding_key", &onboardingKeyResource{}, map[string]tftypes.Value{"name": tfString("k"), "private_key": tfString("O_mine_O")}, true},
		{"env file", "cicada_environment_env_file", &environmentEnvFileResource{}, envFile(tfString("A=1\n# described\nB=2\n")), true},
		{"env file name with a colon", "cicada_environment_env_file", &environmentEnvFileResource{}, envFile(tfString("A:B=1\n")), false},
		{"env file name too long", "cicada_environment_env_file", &environmentEnvFileResource{}, envFile(tfString(strings.Repeat("A", 1025) + "=1\n")), false},
		{"env file malformed", "cicada_environment_env_file", &environmentEnvFileResource{}, envFile(tfString("not an entry\n")), false},
		{"env file not known yet", "cicada_environment_env_file", &environmentEnvFileResource{}, envFile(tfUnknownString()), true},
		{"issuer claim", "cicada_trusted_issuer", &trustedIssuerResource{}, merge(issuer, map[string]tftypes.Value{"rules": rulesOf(t, claim("repository"))}), true},
		{"issuer claim padded", "cicada_trusted_issuer", &trustedIssuerResource{}, merge(issuer, map[string]tftypes.Value{"rules": rulesOf(t, claim(" repository"))}), false},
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
