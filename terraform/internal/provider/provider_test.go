package provider

import (
	"context"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/provider"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

// TestSchemas checks every schema against the framework's implementation rules.
func TestSchemas(t *testing.T) {
	ctx := context.Background()
	p := New("test")()

	var pres provider.SchemaResponse
	p.Schema(ctx, provider.SchemaRequest{}, &pres)
	if pres.Diagnostics.HasError() {
		t.Fatal(pres.Diagnostics)
	}
	if diags := pres.Schema.ValidateImplementation(ctx); diags.HasError() {
		t.Fatal(diags)
	}

	for _, newRes := range p.Resources(ctx) {
		r := newRes()
		var mres resource.MetadataResponse
		r.Metadata(ctx, resource.MetadataRequest{ProviderTypeName: "cicada"}, &mres)
		var sres resource.SchemaResponse
		r.Schema(ctx, resource.SchemaRequest{}, &sres)
		if sres.Diagnostics.HasError() {
			t.Fatal(mres.TypeName, sres.Diagnostics)
		}
		if diags := sres.Schema.ValidateImplementation(ctx); diags.HasError() {
			t.Error(mres.TypeName, diags)
		}
		if _, ok := r.(resource.ResourceWithImportState); !ok {
			t.Errorf("%s does not support import", mres.TypeName)
		}
	}

	for _, newDs := range p.DataSources(ctx) {
		d := newDs()
		var mres datasource.MetadataResponse
		d.Metadata(ctx, datasource.MetadataRequest{ProviderTypeName: "cicada"}, &mres)
		var sres datasource.SchemaResponse
		d.Schema(ctx, datasource.SchemaRequest{}, &sres)
		if sres.Diagnostics.HasError() {
			t.Fatal(mres.TypeName, sres.Diagnostics)
		}
		if diags := sres.Schema.ValidateImplementation(ctx); diags.HasError() {
			t.Error(mres.TypeName, diags)
		}
	}
}

// TestCidrWhitelistElements checks the `cidr_whitelist` element
// validators against what the API's parser accepts: a value it would
// trim or reject has to fail at plan time.
func TestCidrWhitelistElements(t *testing.T) {
	ctx := context.Background()
	elements := []validator.String{noSurroundingSpace, cidrOrIp{}}
	cases := []struct {
		entry string
		ok    bool
	}{
		{"10.0.0.0/8", true},
		{"10.0.0.1", true},
		{"::1", true},
		{"fd00::/8", true},
		{"::ffff:1.2.3.4/128", true},
		{" 10.0.0.0/8", false},
		{"10.0.0.1 ", false},
		{"", false},
		{"10.0.0.0/33", false},
		{"10.0.0.256", false},
		{"not-an-ip", false},
		{"fe80::1%eth0", false},
	}
	for _, c := range cases {
		var res validator.StringResponse
		req := validator.StringRequest{
			Path:        path.Root("cidr_whitelist"),
			ConfigValue: types.StringValue(c.entry),
		}
		for _, v := range elements {
			v.ValidateString(ctx, req, &res)
		}
		if res.Diagnostics.HasError() == c.ok {
			t.Errorf("%q: diagnostics = %v, want ok = %v", c.entry, res.Diagnostics, c.ok)
		}
	}
}

// TestKeyMaxAge checks the `key_max_age_secs` /
// `device_key_max_age_secs` validator against the range Core accepts:
// 0 (never expires) or an hour up to 100 years.
func TestKeyMaxAge(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		secs int64
		ok   bool
	}{
		{0, true},
		{3600, true},
		{90 * 24 * 60 * 60, true},
		{3153600000, true},
		{1, false},
		{3599, false},
		{3153600001, false},
		{-1, false},
		{-3600, false},
	}
	for _, c := range cases {
		var res validator.Int64Response
		req := validator.Int64Request{
			Path:        path.Root("key_max_age_secs"),
			ConfigValue: types.Int64Value(c.secs),
		}
		keyMaxAge{}.ValidateInt64(ctx, req, &res)
		if res.Diagnostics.HasError() == c.ok {
			t.Errorf("%d: diagnostics = %v, want ok = %v", c.secs, res.Diagnostics, c.ok)
		}
	}
	for _, v := range []types.Int64{types.Int64Null(), types.Int64Unknown()} {
		var res validator.Int64Response
		keyMaxAge{}.ValidateInt64(ctx, validator.Int64Request{Path: path.Root("key_max_age_secs"), ConfigValue: v}, &res)
		if res.Diagnostics.HasError() {
			t.Errorf("%v: diagnostics = %v, want none", v, res.Diagnostics)
		}
	}
}

// TestResolveCredentials checks the credential is picked as a unit: the
// kind set in the provider block wins over the environment's other
// kind (a CICADA_JWT exported for another tool must not replace a
// configured key, which the client would send the JWT in place of), a
// half of a configured pair may come from the environment, and a key
// pair and a JWT from the same place are refused. An empty attribute
// counts as unset.
func TestResolveCredentials(t *testing.T) {
	env := func(vars map[string]string) func(string) string {
		return func(name string) string { return vars[name] }
	}
	allEnv := map[string]string{
		"CICADA_ADDRESS": "https://cicada.example.com", "CICADA_API_KEY": "env-key",
		"CICADA_API_SECRET": "env-secret", "CICADA_JWT": "env-jwt",
	}
	block := func(key, secret, jwt *string) providerModel {
		return providerModel{
			Address:   types.StringNull(),
			ApiKey:    types.StringPointerValue(key),
			ApiSecret: types.StringPointerValue(secret),
			Jwt:       types.StringPointerValue(jwt),
		}
	}
	s := func(v string) *string { return &v }
	cases := []struct {
		name    string
		cfg     providerModel
		env     map[string]string
		want    credentials
		refused bool
	}{
		{"key in block beats CICADA_JWT", block(s("k"), s("s"), nil), allEnv,
			credentials{address: "https://cicada.example.com", apiKey: "k", apiSecret: "s"}, false},
		{"jwt in block beats CICADA_API_KEY", block(nil, nil, s("j")), allEnv,
			credentials{address: "https://cicada.example.com", jwt: "j"}, false},
		{"secret from the environment", block(s("k"), nil, nil), allEnv,
			credentials{address: "https://cicada.example.com", apiKey: "k", apiSecret: "env-secret"}, false},
		{"key pair from the environment", block(nil, nil, nil), map[string]string{"CICADA_API_KEY": "ek", "CICADA_API_SECRET": "es"},
			credentials{apiKey: "ek", apiSecret: "es"}, false},
		{"jwt from the environment", block(nil, nil, nil), map[string]string{"CICADA_JWT": "ej"},
			credentials{jwt: "ej"}, false},
		{"both in the block", block(s("k"), s("s"), s("j")), nil, credentials{}, true},
		{"both in the environment", block(nil, nil, nil), allEnv, credentials{}, true},
		// An empty attribute (a module variable defaulting to "") is
		// unset: it neither picks the kind nor hides the environment.
		{"empty key pair, jwt in block", block(s(""), s(""), s("j")), allEnv,
			credentials{address: "https://cicada.example.com", jwt: "j"}, false},
		{"empty jwt, key pair in block", block(s("k"), s("s"), s("")), allEnv,
			credentials{address: "https://cicada.example.com", apiKey: "k", apiSecret: "s"}, false},
		{"empty key, CICADA_JWT", block(s(""), nil, nil), map[string]string{"CICADA_JWT": "ej"},
			credentials{jwt: "ej"}, false},
		{"empty secret from the environment", block(s("k"), s(""), s("")), allEnv,
			credentials{address: "https://cicada.example.com", apiKey: "k", apiSecret: "env-secret"}, false},
		{"all empty, key pair from the environment", block(s(""), s(""), s("")), map[string]string{"CICADA_API_KEY": "ek", "CICADA_API_SECRET": "es"},
			credentials{apiKey: "ek", apiSecret: "es"}, false},
	}
	for _, c := range cases {
		var diags diag.Diagnostics
		got := resolveCredentials(c.cfg, env(c.env), &diags)
		if diags.HasError() != c.refused {
			t.Errorf("%s: diagnostics = %v, want refused = %v", c.name, diags, c.refused)
			continue
		}
		if !c.refused && got != c.want {
			t.Errorf("%s: got %+v, want %+v", c.name, got, c.want)
		}
	}

	// An unknown value (eg. from a resource not yet created) is refused.
	var diags diag.Diagnostics
	resolveCredentials(providerModel{Address: types.StringNull(), ApiKey: types.StringUnknown(), ApiSecret: types.StringValue("s"), Jwt: types.StringNull()}, env(nil), &diags)
	if !diags.HasError() {
		t.Error("an unknown api_key must be refused")
	}
}
