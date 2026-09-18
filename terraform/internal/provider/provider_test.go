package provider

import (
	"context"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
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
