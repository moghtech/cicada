package provider

import (
	"context"
	"strings"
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
			// Null unless a case sets them.
			SigningKey:    types.StringNull(),
			CorePublicKey: types.StringNull(),
		}
	}
	signing := func(key, core *string) providerModel {
		cfg := block(nil, nil, nil)
		cfg.SigningKey = types.StringPointerValue(key)
		cfg.CorePublicKey = types.StringPointerValue(core)
		return cfg
	}
	withCore := func(cfg providerModel, core string) providerModel {
		cfg.CorePublicKey = types.StringValue(core)
		return cfg
	}
	signingEnv := map[string]string{
		"CICADA_ADDRESS": "https://cicada.example.com", "CICADA_SIGNING_KEY": "env-signing",
		"CICADA_CORE_PUBLIC_KEY": "env-core",
	}
	mergeEnv := func(a, b map[string]string) map[string]string {
		out := map[string]string{}
		for k, v := range a {
			out[k] = v
		}
		for k, v := range b {
			out[k] = v
		}
		return out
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
		// Signing keys: a third kind, under the same rules.
		{"signing key in block beats the environment's others", signing(s("sk"), nil), mergeEnv(allEnv, signingEnv),
			credentials{address: "https://cicada.example.com", signingKey: "sk", corePublicKey: "env-core"}, false},
		{"signing key and core key in block", signing(s("sk"), s("ck")), signingEnv,
			credentials{address: "https://cicada.example.com", signingKey: "sk", corePublicKey: "ck"}, false},
		{"signing key from the environment", block(nil, nil, nil), signingEnv,
			credentials{address: "https://cicada.example.com", signingKey: "env-signing", corePublicKey: "env-core"}, false},
		{"signing key from the environment, core key in block", withCore(block(nil, nil, nil), "ck"), signingEnv,
			credentials{address: "https://cicada.example.com", signingKey: "env-signing", corePublicKey: "ck"}, false},
		{"signing key without a core key", signing(s("sk"), nil), nil,
			credentials{signingKey: "sk"}, false},
		{"key in block beats CICADA_SIGNING_KEY", block(s("k"), s("s"), nil), signingEnv,
			credentials{address: "https://cicada.example.com", apiKey: "k", apiSecret: "s"}, false},
		{"jwt in block beats CICADA_SIGNING_KEY", block(nil, nil, s("j")), signingEnv,
			credentials{address: "https://cicada.example.com", jwt: "j"}, false},
		{"empty signing key, jwt in block", func() providerModel { c := block(nil, nil, s("j")); c.SigningKey = types.StringValue(""); return c }(), signingEnv,
			credentials{address: "https://cicada.example.com", jwt: "j"}, false},
		{"signing key and key pair in block", func() providerModel {
			c := block(s("k"), s("s"), nil)
			c.SigningKey = types.StringValue("sk")
			return c
		}(), nil, credentials{}, true},
		{"signing key and jwt in block", func() providerModel { c := block(nil, nil, s("j")); c.SigningKey = types.StringValue("sk"); return c }(), nil, credentials{}, true},
		{"signing key and jwt in the environment", block(nil, nil, nil), map[string]string{"CICADA_SIGNING_KEY": "es", "CICADA_JWT": "ej"}, credentials{}, true},
		{"signing key and key pair in the environment", block(nil, nil, nil), map[string]string{"CICADA_SIGNING_KEY": "es", "CICADA_API_KEY": "ek", "CICADA_API_SECRET": "es"}, credentials{}, true},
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
	resolveCredentials(providerModel{Address: types.StringNull(), ApiKey: types.StringUnknown(), ApiSecret: types.StringValue("s"), Jwt: types.StringNull(), SigningKey: types.StringNull(), CorePublicKey: types.StringNull()}, env(nil), &diags)
	if !diags.HasError() {
		t.Error("an unknown api_key must be refused")
	}
	for _, cfg := range []providerModel{signing(nil, nil), signing(s("sk"), nil)} {
		if cfg.SigningKey.IsNull() {
			cfg.SigningKey = types.StringUnknown()
		} else {
			cfg.CorePublicKey = types.StringUnknown()
		}
		var diags diag.Diagnostics
		resolveCredentials(cfg, env(nil), &diags)
		if !diags.HasError() {
			t.Errorf("an unknown signing_key / core_public_key must be refused: %+v", cfg)
		}
	}

	// A core_public_key without a signing key is unused: a warning.
	diags = nil
	got := resolveCredentials(withCore(block(s("k"), s("s"), nil), "ck"), env(nil), &diags)
	if diags.HasError() || diags.WarningsCount() != 1 || got.corePublicKey != "" {
		t.Errorf("core_public_key with an api key: %+v, %v", got, diags)
	}
}

// TestNameLengthCaps checks the name attributes refuse at plan time
// what Core refuses (400) mid-apply: more than 255 bytes (1024 for
// secrets), counted in bytes, not characters.
func TestNameLengthCaps(t *testing.T) {
	ctx := context.Background()
	p := New("test")()
	caps := map[string]int{
		"cicada_filesystem": 255, "cicada_node": 255, "cicada_environment": 255, "cicada_secret": 1024,
	}
	found := 0
	for _, newRes := range p.Resources(ctx) {
		r := newRes()
		var mres resource.MetadataResponse
		r.Metadata(ctx, resource.MetadataRequest{ProviderTypeName: "cicada"}, &mres)
		limit, ok := caps[mres.TypeName]
		if !ok {
			continue
		}
		found++
		var sres resource.SchemaResponse
		r.Schema(ctx, resource.SchemaRequest{}, &sres)
		name, ok := sres.Schema.Attributes["name"].(interface{ StringValidators() []validator.String })
		if !ok {
			t.Fatalf("%s: no string name attribute", mres.TypeName)
		}
		for _, c := range []struct {
			name string
			ok   bool
		}{
			{strings.Repeat("a", limit), true},
			{strings.Repeat("a", limit+1), false},
			// 2 bytes each: half the characters, over the cap in bytes.
			{strings.Repeat("é", limit/2+1), false},
			{strings.Repeat("é", limit/2), true},
		} {
			var res validator.StringResponse
			req := validator.StringRequest{Path: path.Root("name"), ConfigValue: types.StringValue(c.name)}
			for _, v := range name.StringValidators() {
				v.ValidateString(ctx, req, &res)
			}
			if res.Diagnostics.HasError() == c.ok {
				t.Errorf("%s: %d bytes: diagnostics = %v, want ok = %v", mres.TypeName, len(c.name), res.Diagnostics, c.ok)
			}
		}
	}
	if found != len(caps) {
		t.Errorf("found %d of the %d resources", found, len(caps))
	}
}
