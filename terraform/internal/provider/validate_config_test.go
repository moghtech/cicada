package provider

import (
	"context"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework-validators/setvalidator"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
)

// validateCase is one ValidateConfig run: the configured attributes
// (every other one omitted, null as Terraform hands it over — schema
// defaults do not apply yet) and whether the config must be accepted.
type validateCase struct {
	name string
	set  map[string]tftypes.Value
	ok   bool
}

// runValidateConfig checks r's ValidateConfig against each case.
func runValidateConfig(t *testing.T, r resource.ResourceWithValidateConfig, cases []validateCase) {
	t.Helper()
	s := resourceSchemaOf(t, r)
	for _, c := range cases {
		var res resource.ValidateConfigResponse
		r.ValidateConfig(context.Background(), resource.ValidateConfigRequest{Config: configOf(t, s, c.set)}, &res)
		if res.Diagnostics.HasError() == c.ok {
			t.Errorf("%s: diagnostics = %v, want ok = %v", c.name, res.Diagnostics, c.ok)
		}
	}
}

// merge copies base and applies the overrides (a nil value drops the
// attribute, back to omitted).
func merge(base map[string]tftypes.Value, overrides map[string]tftypes.Value) map[string]tftypes.Value {
	out := make(map[string]tftypes.Value, len(base)+len(overrides))
	for k, v := range base {
		out[k] = v
	}
	for k, v := range overrides {
		if v.Type() == nil {
			delete(out, k)
		} else {
			out[k] = v
		}
	}
	return out
}

// omit is merge's "drop the attribute" value.
var omit = tftypes.Value{}

// TestTrustedIssuerValidateConfig checks the key source rules at plan
// time, on a config that omits the defaulted `keys_source`: the
// default (Discovery) must be what the check assumes, so the shipped
// example (no `keys_source`, no `keys`) validates.
func TestTrustedIssuerValidateConfig(t *testing.T) {
	base := map[string]tftypes.Value{
		"name":       tfString("CI"),
		"issuer_url": tfString("https://token.actions.githubusercontent.com"),
		"audiences":  tfStringSet("https://cicada.example.com"),
	}
	runValidateConfig(t, &trustedIssuerResource{}, []validateCase{
		{"keys_source omitted (Discovery)", base, true},
		{"keys with keys_source omitted", merge(base, map[string]tftypes.Value{"keys": tfString("https://x/jwks")}), false},
		{"explicit Discovery", merge(base, map[string]tftypes.Value{"keys_source": tfString("Discovery")}), true},
		{"JwksUri without keys", merge(base, map[string]tftypes.Value{"keys_source": tfString("JwksUri")}), false},
		{"JwksUri with keys", merge(base, map[string]tftypes.Value{"keys_source": tfString("JwksUri"), "keys": tfString("https://x/jwks")}), true},
		{"Static with empty keys", merge(base, map[string]tftypes.Value{"keys_source": tfString("Static"), "keys": tfString("")}), false},
		{"unknown keys_source", merge(base, map[string]tftypes.Value{"keys_source": tfUnknownString(), "keys": tfString("x")}), true},
	})
}

// TestLoginProviderValidateConfig checks the kind-dependent rules at
// plan time, on configs that omit the defaulted attributes: an
// omitted `enabled` is the default `true`, so an OAuth provider
// without a secret is refused at plan time, not first at apply.
func TestLoginProviderValidateConfig(t *testing.T) {
	github := map[string]tftypes.Value{
		"name":          tfString("GitHub"),
		"kind":          tfString("Github"),
		"client_id":     tfString("client"),
		"client_secret": tfString("secret"),
	}
	oidc := map[string]tftypes.Value{
		"name":         tfString("SSO"),
		"kind":         tfString("Oidc"),
		"client_id":    tfString("client"),
		"provider_url": tfString("https://sso.example.com"),
	}
	runValidateConfig(t, &loginProviderResource{}, []validateCase{
		{"github minimal", github, true},
		{"github without secret, enabled omitted", merge(github, map[string]tftypes.Value{"client_secret": omit}), false},
		{"github without secret, enabled", merge(github, map[string]tftypes.Value{"client_secret": omit, "enabled": tfBool(true)}), false},
		{"github without secret, disabled", merge(github, map[string]tftypes.Value{"client_secret": omit, "enabled": tfBool(false)}), true},
		{"github with an unknown secret", merge(github, map[string]tftypes.Value{"client_secret": tfUnknownString()}), true},
		{"github with oidc config", merge(github, map[string]tftypes.Value{"groups_claim": tfString("groups")}), false},
		{"github token exchange", merge(github, map[string]tftypes.Value{"token_exchange_enabled": tfBool(true)}), false},
		{"oidc without secret (PKCE)", oidc, true},
		{"oidc without provider_url", merge(oidc, map[string]tftypes.Value{"provider_url": omit}), false},
		{"oidc with an unknown provider_url", merge(oidc, map[string]tftypes.Value{"provider_url": tfUnknownString()}), true},
		{"unknown kind", merge(github, map[string]tftypes.Value{"kind": tfUnknownString(), "client_secret": omit}), true},
	})
}

// TestSecretProviderValidateConfig checks the kind-dependent rules on
// minimal configs.
func TestSecretProviderValidateConfig(t *testing.T) {
	vault := map[string]tftypes.Value{
		"name":       tfString("vault"),
		"kind":       tfString("Vault"),
		"endpoint":   tfString("https://vault.example.com:8200"),
		"token_path": tfString("/etc/cicada/vault-token"),
	}
	barbican := map[string]tftypes.Value{
		"name":          tfString("barbican"),
		"kind":          tfString("Barbican"),
		"endpoint":      tfString("https://keymanager.example.com:9311"),
		"auth_endpoint": tfString("https://keystone.example.com:5000"),
		"credential_id": tfString("0b5e7f2e-0000-0000-0000-000000000000"),
		"credential":    tfString("secret"),
	}
	runValidateConfig(t, &secretProviderResource{}, []validateCase{
		{"vault minimal", vault, true},
		{"vault approle", merge(vault, map[string]tftypes.Value{"credential_id": tfString("role")}), true},
		{"vault with auth_endpoint", merge(vault, map[string]tftypes.Value{"auth_endpoint": tfString("https://keystone")}), false},
		{"barbican minimal", barbican, true},
		{"barbican without auth_endpoint", merge(barbican, map[string]tftypes.Value{"auth_endpoint": omit}), false},
		{"barbican without credential_id", merge(barbican, map[string]tftypes.Value{"credential_id": omit}), false},
	})
}

// TestKeyProviderValidateConfig checks the credential / bootstrap key
// pairing and the kind-dependent rules on minimal configs.
func TestKeyProviderValidateConfig(t *testing.T) {
	vault := map[string]tftypes.Value{
		"name":           tfString("vault"),
		"kind":           tfString("Vault"),
		"endpoint":       tfString("https://vault.example.com:8200"),
		"credential":     tfString("token"),
		"encryption_key": tfString("enckey_1"),
	}
	ovh := map[string]tftypes.Value{
		"name":       tfString("ovh"),
		"kind":       tfString("OvhKms"),
		"endpoint":   tfString("https://eu-west-rbx.okms.ovh.net"),
		"kms_id":     tfString("0b5e7f2e-0000-0000-0000-000000000000"),
		"token_path": tfString("/etc/cicada/okms-token"),
	}
	runValidateConfig(t, &keyProviderResource{}, []validateCase{
		{"vault inline", vault, true},
		{"vault from a file", merge(vault, map[string]tftypes.Value{"credential": omit, "encryption_key": omit, "token_path": tfString("/etc/cicada/vault-token")}), true},
		{"no credential", merge(vault, map[string]tftypes.Value{"credential": omit, "encryption_key": omit}), false},
		{"inline without a bootstrap key", merge(vault, map[string]tftypes.Value{"encryption_key": omit}), false},
		{"bootstrap key without inline credential", merge(vault, map[string]tftypes.Value{"credential": omit, "token_path": tfString("/x")}), false},
		{"vault with kms_id", merge(vault, map[string]tftypes.Value{"kms_id": tfString("x")}), false},
		{"ovh minimal", ovh, true},
		{"ovh without kms_id", merge(ovh, map[string]tftypes.Value{"kms_id": omit}), false},
		{"ovh with credential_id", merge(ovh, map[string]tftypes.Value{"credential_id": tfString("x")}), false},
	})
}

// TestNormalizedValueValidators checks the validators guarding the
// attributes Core normalizes (trims, strips a trailing slash) or
// resolves to another spelling (an environment path to its id): a
// value it would change must fail at plan time, or the applied state
// would not match the plan ("inconsistent result after apply", then a
// replacement on every apply).
func TestNormalizedValueValidators(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name      string
		validator validator.String
		value     string
		ok        bool
	}{
		{"endpoint", noSurroundingSpaceOrTrailingSlash, "https://github.com", true},
		{"endpoint with a port", noSurroundingSpaceOrTrailingSlash, "https://git.example.com:8443", true},
		{"endpoint with a trailing slash", noSurroundingSpaceOrTrailingSlash, "https://github.com/", false},
		{"endpoint with two trailing slashes", noSurroundingSpaceOrTrailingSlash, "https://github.com//", false},
		{"endpoint with a trailing space", noSurroundingSpaceOrTrailingSlash, "https://github.com ", false},
		{"endpoint slash only", noSurroundingSpaceOrTrailingSlash, "/", false},
		{"empty endpoint", noSurroundingSpaceOrTrailingSlash, "", false},
		{"id", noSurroundingSpace, "role-id", true},
		{"id with a newline (file())", noSurroundingSpace, "role-id\n", false},
		{"empty id", noSurroundingSpace, "", false},
		{"empty path", emptyOrNoSurroundingSpace, "", true},
		{"path", emptyOrNoSurroundingSpace, "secret/app", true},
		{"padded path", emptyOrNoSurroundingSpace, " secret/app", false},
		{"environment id", environmentId, "env_01j9zq3v6sk2m8f4d0c7b5a3e1", true},
		{"environment path", environmentId, "app/prod", false},
		{"environment root name", environmentId, "app", false},
		{"padded environment id", environmentId, "env_01j9 ", false},
	}
	for _, c := range cases {
		var res validator.StringResponse
		c.validator.ValidateString(ctx, validator.StringRequest{
			Path:        path.Root("attr"),
			ConfigValue: types.StringValue(c.value),
		}, &res)
		if res.Diagnostics.HasError() == c.ok {
			t.Errorf("%s (%q): diagnostics = %v, want ok = %v", c.name, c.value, res.Diagnostics, c.ok)
		}
	}
	// References still plan: an unknown value is validated once known.
	var res validator.StringResponse
	environmentId.ValidateString(ctx, validator.StringRequest{Path: path.Root("parent"), ConfigValue: types.StringUnknown()}, &res)
	if res.Diagnostics.HasError() {
		t.Errorf("unknown environment id refused: %v", res.Diagnostics)
	}
}

// TestNormalizedAttributesAreGuarded checks the attributes Core trims
// (or resolves to another spelling) carry the guard for exactly that
// normalization, so the validators above actually run on them: an
// attribute keeping some other validator (eg. AlsoRequires) or a
// weaker guard (a filesystem provider endpoint without the trailing
// slash check) fails.
func TestNormalizedAttributesAreGuarded(t *testing.T) {
	ctx := context.Background()
	space, emptyOk, endpoint, envId := noSurroundingSpace, emptyOrNoSurroundingSpace, noSurroundingSpaceOrTrailingSlash, environmentId
	guarded := map[resource.Resource]map[string]validator.String{
		&secretProviderResource{}: {"endpoint": space, "auth_endpoint": space, "credential_id": space, "token_path": space},
		&keyProviderResource{}: {
			"endpoint": space, "auth_endpoint": space, "kms_id": space, "credential_id": space,
			"token_path": space, "certificate_path": space, "certificate_key_path": space,
		},
		&filesystemProviderResource{}: {"endpoint": endpoint, "token_path": space},
		&encryptionKeyResource{}:      {"path": space, "key_id": space},
		&secretMappingResource{}:      {"environment": envId, "path": emptyOk, "field": space},
		&filesystemResource{}:         {"name": space},
		&nodeResource{}:               {"name": space},
		&secretResource{}:             {"name": space, "environment": envId},
		&environmentResource{}:        {"name": space, "parent": envId},
	}
	for r, attrs := range guarded {
		s := resourceSchemaOf(t, r)
		for name, want := range attrs {
			attr, ok := s.Attributes[name]
			if !ok {
				t.Errorf("%T: no attribute %s", r, name)
				continue
			}
			sa, ok := attr.(interface{ StringValidators() []validator.String })
			if !ok || !hasValidator(ctx, sa.StringValidators(), want) {
				t.Errorf("%T.%s: not guarded by %q", r, name, want.Description(ctx))
			}
		}
	}

	// A set of environment ids guards each element.
	want := setvalidator.ValueStringsAre(environmentId)
	attr := resourceSchemaOf(t, &policyResource{}).Attributes["environments"]
	sa, ok := attr.(interface{ SetValidators() []validator.Set })
	if !ok || !hasValidator(ctx, sa.SetValidators(), want) {
		t.Errorf("policy environments: not guarded by %q", want.Description(ctx))
	}
}

// hasValidator reports whether validators hold one describing itself
// as want does (validators are not comparable, their descriptions
// are).
func hasValidator[V validator.Describer](ctx context.Context, validators []V, want V) bool {
	for _, v := range validators {
		if v.Description(ctx) == want.Description(ctx) {
			return true
		}
	}
	return false
}

// TestBoundedIntegersAreGuarded runs the schema's own validators of the
// integer attributes Core bounds, so an out of range value fails at
// plan time instead of mid-apply (400): the filesystem provider poll
// interval (0 = manual only, up to 100 years, past which the poller's
// interval arithmetic overflows) and the values Core stores as signed
// 64 bit integers (never negative).
func TestBoundedIntegersAreGuarded(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		r     resource.Resource
		attr  string
		value int64
		ok    bool
	}{
		{&filesystemProviderResource{}, "poll_interval_secs", 0, true},
		{&filesystemProviderResource{}, "poll_interval_secs", 300, true},
		{&filesystemProviderResource{}, "poll_interval_secs", 3153600000, true},
		{&filesystemProviderResource{}, "poll_interval_secs", 3153600001, false},
		{&filesystemProviderResource{}, "poll_interval_secs", 210000000000, false},
		{&filesystemProviderResource{}, "poll_interval_secs", -1, false},
		{&secretProviderResource{}, "cache_ttl_secs", 0, true},
		{&secretProviderResource{}, "cache_ttl_secs", 9223372036854775807, true},
		{&secretProviderResource{}, "cache_ttl_secs", -1, false},
		{&secretMappingResource{}, "position", 0, true},
		{&secretMappingResource{}, "position", 9223372036854775807, true},
		{&secretMappingResource{}, "position", -1, false},
	}
	for _, c := range cases {
		attr, ok := resourceSchemaOf(t, c.r).Attributes[c.attr]
		if !ok {
			t.Fatalf("%T: no attribute %s", c.r, c.attr)
		}
		ia, ok := attr.(interface{ Int64Validators() []validator.Int64 })
		if !ok {
			t.Fatalf("%T.%s: not an int64 attribute", c.r, c.attr)
		}
		var res validator.Int64Response
		for _, v := range ia.Int64Validators() {
			v.ValidateInt64(ctx, validator.Int64Request{Path: path.Root(c.attr), ConfigValue: types.Int64Value(c.value)}, &res)
		}
		if res.Diagnostics.HasError() == c.ok {
			t.Errorf("%T.%s = %d: diagnostics = %v, want ok = %v", c.r, c.attr, c.value, res.Diagnostics, c.ok)
		}
	}
}
