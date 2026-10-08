package provider

import (
	"bytes"
	"context"
	"encoding/base64"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/providerserver"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
)

// testMasterKeyBytes / testMasterKey are a 32 byte master key, in the
// form Cicada hands keys out: base64url, padded. Its bytes encode to
// `-` and `_`, where standard base64 has `+` and `/`.
var (
	testMasterKeyBytes = bytes.Repeat([]byte{0xfb, 0xff}, 16)
	testMasterKey      = base64.URLEncoding.EncodeToString(testMasterKeyBytes)
)

// TestInferExternalKind checks the plan modifier defaulting `kind` to
// `External` when `key_provider` is set: only at creation, an unknown
// provider (a reference to one not created yet) counting as set, and
// `key_provider` appearing on an existing non-External key refused at
// plan time.
func TestInferExternalKind(t *testing.T) {
	s := resourceSchemaOf(t, &encryptionKeyResource{})
	cases := []struct {
		name string
		// The configured `kind` (null = omitted) and the other
		// configured attributes.
		kind  types.String
		set   map[string]tftypes.Value
		state types.String // kind in state; null = creation
		plan  types.String // expected planned kind; null = error expected
	}{
		{"create with a provider", types.StringNull(),
			map[string]tftypes.Value{"key_provider": tfString("keyprov_1")},
			types.StringNull(), types.StringValue("External")},
		{"create with an unknown provider", types.StringNull(),
			map[string]tftypes.Value{"key_provider": tfUnknownString()},
			types.StringNull(), types.StringValue("External")},
		{"create without a provider", types.StringNull(),
			nil,
			types.StringNull(), types.StringNull()},
		{"explicit kind untouched", types.StringValue("Memory"),
			map[string]tftypes.Value{"kind": tfString("Memory")},
			types.StringNull(), types.StringValue("Memory")},
		{"explicit External replacing a Memory key", types.StringValue("External"),
			map[string]tftypes.Value{"kind": tfString("External"), "key_provider": tfString("keyprov_1")},
			types.StringValue("Memory"), types.StringValue("External")},
		{"update keeps the state kind", types.StringNull(),
			map[string]tftypes.Value{"key_provider": tfString("keyprov_1")},
			types.StringValue("External"), types.StringValue("External")},
		{"update without a provider keeps the state kind", types.StringNull(),
			nil,
			types.StringValue("Memory"), types.StringValue("Memory")},
		{"provider added to an existing Memory key", types.StringNull(),
			map[string]tftypes.Value{"key_provider": tfString("keyprov_1")},
			types.StringValue("Memory"), types.StringNull()},
	}
	for _, c := range cases {
		// The initial plan value, as the framework hands it over: the
		// config value when configured, otherwise the state value
		// (Optional + Computed), unknown at creation.
		planValue := c.kind
		if planValue.IsNull() {
			planValue = c.state
		}
		if planValue.IsNull() {
			planValue = types.StringUnknown()
		}
		req := planmodifier.StringRequest{
			Config:      configOf(t, s, c.set),
			ConfigValue: c.kind,
			StateValue:  c.state,
			PlanValue:   planValue,
		}
		res := planmodifier.StringResponse{PlanValue: req.PlanValue}
		inferExternalKind{}.PlanModifyString(context.Background(), req, &res)
		if c.plan.IsNull() {
			if !res.Diagnostics.HasError() {
				t.Errorf("%s: no error, planned kind %v", c.name, res.PlanValue)
			}
			continue
		}
		if res.Diagnostics.HasError() {
			t.Errorf("%s: %v", c.name, res.Diagnostics)
			continue
		}
		if !res.PlanValue.Equal(c.plan) {
			t.Errorf("%s: planned kind %v, want %v", c.name, res.PlanValue, c.plan)
		}
	}
}

// TestMemoryKeyPlan checks a `Memory` key is never created without its
// material: Core would generate it and return it only in the create
// response, which Terraform does not keep, so the next Core restart
// would lose every record under the key. The plan refuses it whenever
// it creates the key (a create, or the create half of a replacement,
// which Terraform plans with a null prior state), while a `Memory` key
// the plan keeps (eg. an imported one) plans without `key`.
func TestMemoryKeyPlan(t *testing.T) {
	memory := func(set map[string]tftypes.Value) map[string]tftypes.Value {
		return merge(map[string]tftypes.Value{"name": tfString("memory"), "kind": tfString("Memory")}, set)
	}
	existing := encryptionKeyValue("Memory")
	existing.Name, existing.Initialized = types.StringValue("memory"), types.BoolValue(false)
	cases := []struct {
		name    string
		prior   *encryptionKeyModel
		set     map[string]tftypes.Value
		refused bool
	}{
		{"create without key", nil, memory(nil), true},
		{"create with a blank key", nil, memory(map[string]tftypes.Value{"key": tfString(" \n")}), true},
		{"create with a key", nil, memory(map[string]tftypes.Value{"key": tfString(testMasterKey)}), false},
		{"create with a key not known yet", nil, memory(map[string]tftypes.Value{"key": tfUnknownString()}), false},
		{"create a Database key without key", nil, map[string]tftypes.Value{"name": tfString("db"), "kind": tfString("Database")}, false},
		{"keep an existing key without key", &existing, memory(nil), false},
		{"rename an existing key without key", &existing, memory(map[string]tftypes.Value{"name": tfString("renamed")}), false},
	}
	for _, c := range cases {
		out := planResourceChange(t, "cicada_encryption_key", &encryptionKeyResource{}, c.prior, c.set)
		if refused := out.refused("key", "Memory"); refused != c.refused {
			t.Errorf("%s: refused = %v, want %v (errors: %v)", c.name, refused, c.refused, out.errors())
		}
		if !c.refused && len(out.errors()) > 0 {
			t.Errorf("%s: errors: %v", c.name, out.errors())
		}
	}
}

// TestMemoryKeyCreate checks a `Memory` key is created with the
// configured material, which stays in state (sensitive), and that a
// create without it (a `kind` unknown at plan time skips the plan
// check) is refused before anything is sent.
func TestMemoryKeyCreate(t *testing.T) {
	entity := encryptionKeyEntity()
	entity.Kind, entity.Initialized = "Memory", ptr(true)
	record := map[string]any{
		"id": "enckey_1", "name": "main", "kind": "Memory", "cipher": "XChaCha20Poly1305",
		"key": testMasterKey, "created_at": testTime, "updated_at": testTime,
	}
	fake, c := newFakeCore(t, map[string]fakeHandler{
		"/write/CreateEncryptionKey": respond(record),
		"/read/GetEncryptionKey":     respond(entity),
	})
	r := &encryptionKeyResource{baseResource{client: c}}
	planned := plannedNewKey(false)
	planned.Kind, planned.Key = types.StringValue("Memory"), types.StringValue(testMasterKey)
	out, stored, diags := runCreate(t, r, planned)
	if diags.HasError() || !stored {
		t.Fatalf("create: stored=%v diags=%v", stored, diags)
	}
	if sent := fake.sent("/write/CreateEncryptionKey"); sent["kind"] != "Memory" || sent["key"] != testMasterKey {
		t.Errorf("create body: %v", sent)
	}
	if out.Key.ValueString() != testMasterKey || !out.Initialized.ValueBool() {
		t.Errorf("state: key kept=%v initialized=%v", out.Key.ValueString() == testMasterKey, out.Initialized)
	}

	fake.reset()
	planned.Key = types.StringNull()
	_, stored, diags = runCreate(t, r, planned)
	if !errorsContain(diags, "Key is required for Memory") || stored {
		t.Errorf("without key: stored=%v diags=%v", stored, diags)
	}
	if paths := fake.paths(); len(paths) != 0 {
		t.Errorf("without key: sent %v", paths)
	}
}

// TestMasterKeyValidator checks a configured `key` against Core's
// decoding (decode_master_key) at plan time: a 32 byte key, base64url
// encoded, padded or not, surrounding whitespace ignored; blank is no
// key. A refusal never repeats the (sensitive) value.
func TestMasterKeyValidator(t *testing.T) {
	ctx := context.Background()
	typ := resourceSchemaOf(t, &encryptionKeyResource{}).Type().TerraformType(ctx)
	server := providerserver.NewProtocol6(New("test")())()
	standard := base64.StdEncoding.EncodeToString(testMasterKeyBytes)
	if !strings.ContainsAny(standard, "+/") {
		t.Fatal("the standard encoding must differ from base64url")
	}
	for name, c := range map[string]struct {
		key tftypes.Value
		ok  bool
	}{
		"padded":                  {tfString(testMasterKey), true},
		"unpadded":                {tfString(strings.TrimRight(testMasterKey, "=")), true},
		"read with file()":        {tfString(testMasterKey + "\n"), true},
		"blank (generated)":       {tfString(""), true},
		"not known yet":           {tfUnknownString(), true},
		"standard base64":         {tfString(standard), false},
		"31 bytes":                {tfString(base64.URLEncoding.EncodeToString(testMasterKeyBytes[:31])), false},
		"33 bytes":                {tfString(base64.URLEncoding.EncodeToString(append(testMasterKeyBytes, 1))), false},
		"a line break inside":     {tfString(testMasterKey[:20] + "\n" + testMasterKey[20:]), false},
		"hex":                     {tfString(strings.Repeat("ab", 32)), false},
		"non-canonical last char": {tfString(testMasterKey[:42] + "9="), false},
	} {
		config, err := tfprotov6.NewDynamicValue(typ, rawObject(t, typ, map[string]tftypes.Value{
			"name": tfString("main"), "kind": tfString("Database"), "key": c.key,
		}))
		if err != nil {
			t.Fatal(err)
		}
		res, err := server.ValidateResourceConfig(ctx, &tfprotov6.ValidateResourceConfigRequest{TypeName: "cicada_encryption_key", Config: &config})
		if err != nil {
			t.Fatal(err)
		}
		failed := false
		for _, d := range res.Diagnostics {
			failed = failed || d.Severity == tfprotov6.DiagnosticSeverityError
			var value string
			if c.key.IsKnown() {
				_ = c.key.As(&value)
			}
			if value = strings.TrimSpace(value); len(value) > 8 && strings.Contains(d.Summary+d.Detail, value[:8]) {
				t.Errorf("%s: the refusal repeats the key: %s", name, d.Detail)
			}
		}
		if failed == c.ok {
			t.Errorf("%s: failed = %v, want %v (%v)", name, failed, !c.ok, res.Diagnostics)
		}
	}
}

// TestInferredKindKeptOnUpdate checks an `External` key configured
// without `kind` (inferred from `key_provider`) keeps its kind through
// an update: the framework marks the omitted computed `kind` unknown
// on any change, and the kind must be planned from state, never as a
// change replacing the key.
func TestInferredKindKeptOnUpdate(t *testing.T) {
	prior := encryptionKeyValue("External")
	prior.KeyProvider, prior.Initialized = types.StringValue("keyprov_1"), types.BoolValue(true)
	out := planResourceChange(t, "cicada_encryption_key", &encryptionKeyResource{}, &prior, map[string]tftypes.Value{
		"name": tfString("renamed"), "key_provider": tfString("keyprov_1"),
	})
	if errs := out.errors(); len(errs) > 0 {
		t.Fatal(errs)
	}
	if len(out.replace) > 0 || out.model.Kind.ValueString() != "External" {
		t.Errorf("rename: replaced for %v, planned kind %v", out.replace, out.model.Kind)
	}
}
