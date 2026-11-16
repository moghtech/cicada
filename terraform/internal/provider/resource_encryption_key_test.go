package provider

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/providerserver"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	"github.com/moghtech/terraform-provider-cicada/internal/client"
)

// testMasterKeyBytes / testMasterKey are a 32 byte master key, in the
// form Cicada hands keys out: base64url, padded. Its bytes encode to
// `-` and `_`, where standard base64 has `+` and `/`.
var (
	testMasterKeyBytes = bytes.Repeat([]byte{0xfb, 0xff}, 16)
	testMasterKey      = base64.URLEncoding.EncodeToString(testMasterKeyBytes)
)

// TestInferKind checks the plan modifier defaulting `kind` to
// `External` when `provider_id` is set, and to `Split` when `parts`
// is: only at creation, an unknown value (a reference to a provider or
// keys not created yet) counting as set, and `provider_id` or `parts`
// appearing on an existing key of another kind refused at plan time,
// like both on a new key.
func TestInferKind(t *testing.T) {
	s := resourceSchemaOf(t, &encryptionKeyResource{})
	parts := tfStringSet("enckey_a", "enckey_b")
	unknownParts := tftypes.NewValue(tftypes.Set{ElementType: tftypes.String}, tftypes.UnknownValue)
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
			map[string]tftypes.Value{"provider_id": tfString("prov_1")},
			types.StringNull(), types.StringValue("External")},
		{"create with an unknown provider", types.StringNull(),
			map[string]tftypes.Value{"provider_id": tfUnknownString()},
			types.StringNull(), types.StringValue("External")},
		{"create without a provider", types.StringNull(),
			nil,
			types.StringNull(), types.StringNull()},
		{"explicit kind untouched", types.StringValue("Memory"),
			map[string]tftypes.Value{"kind": tfString("Memory")},
			types.StringNull(), types.StringValue("Memory")},
		{"explicit External replacing a Memory key", types.StringValue("External"),
			map[string]tftypes.Value{"kind": tfString("External"), "provider_id": tfString("prov_1")},
			types.StringValue("Memory"), types.StringValue("External")},
		{"update keeps the state kind", types.StringNull(),
			map[string]tftypes.Value{"provider_id": tfString("prov_1")},
			types.StringValue("External"), types.StringValue("External")},
		{"update without a provider keeps the state kind", types.StringNull(),
			nil,
			types.StringValue("Memory"), types.StringValue("Memory")},
		{"provider added to an existing Memory key", types.StringNull(),
			map[string]tftypes.Value{"provider_id": tfString("prov_1")},
			types.StringValue("Memory"), types.StringNull()},
		{"create with parts", types.StringNull(),
			map[string]tftypes.Value{"parts": parts},
			types.StringNull(), types.StringValue("Split")},
		{"create with parts not known yet", types.StringNull(),
			map[string]tftypes.Value{"parts": unknownParts},
			types.StringNull(), types.StringValue("Split")},
		{"create with a provider and parts", types.StringNull(),
			map[string]tftypes.Value{"provider_id": tfString("prov_1"), "parts": parts},
			types.StringNull(), types.StringNull()},
		{"explicit Split replacing a Memory key", types.StringValue("Split"),
			map[string]tftypes.Value{"kind": tfString("Split"), "parts": parts},
			types.StringValue("Memory"), types.StringValue("Split")},
		{"update keeps the Split state kind", types.StringNull(),
			map[string]tftypes.Value{"parts": parts},
			types.StringValue("Split"), types.StringValue("Split")},
		{"update of a Split key without parts keeps the state kind", types.StringNull(),
			nil,
			types.StringValue("Split"), types.StringValue("Split")},
		{"parts added to an existing Memory key", types.StringNull(),
			map[string]tftypes.Value{"parts": parts},
			types.StringValue("Memory"), types.StringNull()},
		{"provider added to an existing Split key", types.StringNull(),
			map[string]tftypes.Value{"provider_id": tfString("prov_1"), "parts": parts},
			types.StringValue("Split"), types.StringNull()},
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
		inferKind{}.PlanModifyString(context.Background(), req, &res)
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
// response, which Terraform keeps only with `keep_generated_key`, so
// the next Core restart would otherwise lose every record under the
// key. The plan refuses it whenever it creates the key (a create, or
// the create half of a replacement, which Terraform plans with a null
// prior state) with neither `key` nor `keep_generated_key`, while a
// `Memory` key the plan keeps (eg. an imported one) plans without
// `key`.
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
		{"create keeping the generated key", nil, memory(map[string]tftypes.Value{"keep_generated_key": tfBool(true)}), false},
		{"create keeping it, not known yet", nil, memory(map[string]tftypes.Value{"keep_generated_key": tftypes.NewValue(tftypes.Bool, tftypes.UnknownValue)}), false},
		{"create declining the generated key", nil, memory(map[string]tftypes.Value{"keep_generated_key": tfBool(false)}), true},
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

// TestEncryptionKeyPathPlan checks the plan refuses a `path` on a kind
// which has none, and plans the rest: a `Disk` key without one (Core
// names the file after the key: unknown on a create, the stored path
// when removed from the configuration of an existing key, which Core
// keeps), a new path for a `Disk` key, an `External` key's location and
// a path not known yet.
func TestEncryptionKeyPathPlan(t *testing.T) {
	disk := encryptionKeyValue("Disk")
	disk.Path = types.StringValue("/keys/main.key")
	database := encryptionKeyValue("Database")
	diskConfig := func(set map[string]tftypes.Value) map[string]tftypes.Value {
		return merge(map[string]tftypes.Value{"name": tfString("main"), "kind": tfString("Disk")}, set)
	}
	databaseConfig := map[string]tftypes.Value{"name": tfString("main"), "kind": tfString("Database")}
	cases := []struct {
		name    string
		prior   *encryptionKeyModel
		set     map[string]tftypes.Value
		refused string // the refusal's text, "" when the plan is accepted
	}{
		{"disk path removed", &disk, diskConfig(nil), ""},
		{"disk path kept", &disk, diskConfig(map[string]tftypes.Value{"path": tfString("/keys/main.key")}), ""},
		{"disk path moved", &disk, diskConfig(map[string]tftypes.Value{"path": tfString("/keys/main-2.key")}), ""},
		{"disk path not known yet", &disk, diskConfig(map[string]tftypes.Value{"path": tfUnknownString()}), ""},
		{"create a disk key without path", nil, diskConfig(nil), ""},
		{"create a disk key", nil, diskConfig(map[string]tftypes.Value{"path": tfString("/keys/main.key")}), ""},
		{"path added to a database key", &database, merge(databaseConfig, map[string]tftypes.Value{"path": tfString("/keys/x")}),
			"Path is only valid for Disk and External encryption keys"},
		{"create a database key with a path", nil, merge(databaseConfig, map[string]tftypes.Value{"path": tfString("/keys/x")}),
			"Path is only valid for Disk and External encryption keys"},
		{"create an external key with a location", nil, map[string]tftypes.Value{
			"name": tfString("vault"), "provider_id": tfString("prov_1"), "path": tfString("secret/cicada/key"),
		}, ""},
	}
	for _, c := range cases {
		out := planResourceChange(t, "cicada_encryption_key", &encryptionKeyResource{}, c.prior, c.set)
		if c.refused == "" {
			if errs := out.errors(); len(errs) > 0 {
				t.Errorf("%s: errors: %v", c.name, errs)
			}
			continue
		}
		if !out.refused("path", c.refused) || len(out.errors()) != 1 {
			t.Errorf("%s: errors %v, want one on path: %q", c.name, out.errors(), c.refused)
		}
	}
	// The path Core computes: unknown on a create without one, the
	// stored path on an existing key without one, and null on a key
	// of a kind without one.
	created := planResourceChange[encryptionKeyModel](t, "cicada_encryption_key", &encryptionKeyResource{}, nil, diskConfig(nil))
	if !created.model.Path.IsUnknown() {
		t.Errorf("create a disk key without path: planned path %v, want unknown", created.model.Path)
	}
	kept := planResourceChange(t, "cicada_encryption_key", &encryptionKeyResource{}, &disk, diskConfig(nil))
	if kept.model.Path.ValueString() != "/keys/main.key" {
		t.Errorf("disk path removed: planned path %v, want the stored one", kept.model.Path)
	}
	databaseCreated := planResourceChange[encryptionKeyModel](t, "cicada_encryption_key", &encryptionKeyResource{}, nil, databaseConfig)
	if !databaseCreated.model.Path.IsNull() {
		t.Errorf("create a database key: planned path %v, want null", databaseCreated.model.Path)
	}
	externalCreated := planResourceChange[encryptionKeyModel](t, "cicada_encryption_key", &encryptionKeyResource{}, nil, map[string]tftypes.Value{
		"name": tfString("okms"), "provider_id": tfString("prov_1"), "key_id": tfString("service-key"),
	})
	if !externalCreated.model.Path.IsNull() {
		t.Errorf("create an external key without a location: planned path %v, want null", externalCreated.model.Path)
	}
}

// TestEncryptionKeyProviderPlan checks the plan refuses a
// `provider_id` / `key_id` Cicada cannot apply, for a key the plan
// creates or keeps: an `External` key without a provider (created
// without one, or dropping it from an existing key: Core never takes an
// External key off its provider, so the key would read back
// contradicting the plan), and a provider or a wrapping key id on
// another kind (a key's kind is fixed). They used to fail the apply
// (Create / Update refused them before sending anything). Keeping or
// moving a key's provider, and values not known yet, plan.
func TestEncryptionKeyProviderPlan(t *testing.T) {
	external := encryptionKeyValue("External")
	external.ProviderId, external.Path = types.StringValue("prov_1"), types.StringValue("secret/cicada/key")
	database := encryptionKeyValue("Database")
	externalConfig := func(set map[string]tftypes.Value) map[string]tftypes.Value {
		return merge(map[string]tftypes.Value{"name": tfString("main"), "path": tfString("secret/cicada/key")}, set)
	}
	databaseConfig := func(set map[string]tftypes.Value) map[string]tftypes.Value {
		return merge(map[string]tftypes.Value{"name": tfString("main"), "kind": tfString("Database")}, set)
	}
	const required, onlyExternal = "Provider is required for External encryption keys",
		"Provider is only valid for External encryption keys"
	cases := []struct {
		name  string
		prior *encryptionKeyModel
		set   map[string]tftypes.Value
		// attribute and refused are the refusal, "" when the plan is
		// accepted.
		attribute, refused string
	}{
		{"provider kept", &external, externalConfig(map[string]tftypes.Value{"provider_id": tfString("prov_1")}), "", ""},
		{"provider moved", &external, externalConfig(map[string]tftypes.Value{"provider_id": tfString("prov_2")}), "", ""},
		{"provider not known yet", &external, externalConfig(map[string]tftypes.Value{"provider_id": tfUnknownString()}), "", ""},
		{"provider dropped", &external, externalConfig(nil), "provider_id", required},
		{"provider dropped, kind set", &external, externalConfig(map[string]tftypes.Value{"kind": tfString("External")}),
			"provider_id", required},
		{"create an external key without a provider", nil, externalConfig(map[string]tftypes.Value{"kind": tfString("External")}),
			"provider_id", required},
		{"provider added to a database key", &database, databaseConfig(map[string]tftypes.Value{"provider_id": tfString("prov_1")}),
			"provider_id", onlyExternal},
		{"create a database key on a provider", nil, databaseConfig(map[string]tftypes.Value{"provider_id": tfString("prov_1")}),
			"provider_id", onlyExternal},
		{"create a database key on a provider not known yet", nil,
			databaseConfig(map[string]tftypes.Value{"provider_id": tfUnknownString()}), "", ""},
		{"create a database key with a key id", nil, databaseConfig(map[string]tftypes.Value{"key_id": tfString("wrap")}),
			"key_id", "Key ID is only valid for External encryption keys"},
		{"create an external key with a key id", nil, map[string]tftypes.Value{
			"name": tfString("kms"), "provider_id": tfString("prov_1"), "key_id": tfString("wrap"),
		}, "", ""},
	}
	for _, c := range cases {
		out := planResourceChange(t, "cicada_encryption_key", &encryptionKeyResource{}, c.prior, c.set)
		if c.refused == "" {
			if errs := out.errors(); len(errs) > 0 {
				t.Errorf("%s: errors: %v", c.name, errs)
			}
			continue
		}
		if !out.refused(c.attribute, c.refused) || len(out.errors()) != 1 {
			t.Errorf("%s: errors %v, want one on %s: %q", c.name, out.errors(), c.attribute, c.refused)
		}
	}

	// Create keeps the rule for a value only known at apply time:
	// refused before anything is sent (the fake Core answers nothing).
	_, c := newFakeCore(t, map[string]fakeHandler{})
	onProvider := encryptionKeyValue("Database")
	onProvider.ProviderId = types.StringValue("prov_1")
	if _, stored, diags := runCreate(t, &encryptionKeyResource{baseResource{client: c}}, onProvider); stored ||
		!errorsContain(diags, onlyExternal) {
		t.Errorf("create a database key on a provider: stored %v, %v", stored, diags)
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
	if !errorsContain(diags, "Key or keep_generated_key is required for Memory") || stored {
		t.Errorf("without key: stored=%v diags=%v", stored, diags)
	}
	if paths := fake.paths(); len(paths) != 0 {
		t.Errorf("without key: sent %v", paths)
	}

	// Without `key` but keeping the generated material: created, the
	// material Core returned once kept as `generated_key`.
	fake.reset()
	planned.KeepGeneratedKey = types.BoolValue(true)
	out, stored, diags = runCreate(t, r, planned)
	if diags.HasError() || !stored {
		t.Fatalf("kept: stored=%v diags=%v", stored, diags)
	}
	if sent := fake.sent("/write/CreateEncryptionKey"); sent["kind"] != "Memory" || sent["key"] != nil {
		t.Errorf("kept: create body %v", sent)
	}
	if !out.Key.IsNull() || out.GeneratedKey.ValueString() != testMasterKey {
		t.Errorf("kept: key=%v generated_key kept=%v", out.Key, out.GeneratedKey.ValueString() == testMasterKey)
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
// without `kind` (inferred from `provider_id`) keeps its kind through
// an update: the framework marks the omitted computed `kind` unknown
// on any change, and the kind must be planned from state, never as a
// change replacing the key.
func TestInferredKindKeptOnUpdate(t *testing.T) {
	prior := encryptionKeyValue("External")
	prior.ProviderId, prior.Initialized = types.StringValue("prov_1"), types.BoolValue(true)
	out := planResourceChange(t, "cicada_encryption_key", &encryptionKeyResource{}, &prior, map[string]tftypes.Value{
		"name": tfString("renamed"), "provider_id": tfString("prov_1"),
	})
	if errs := out.errors(); len(errs) > 0 {
		t.Fatal(errs)
	}
	if len(out.replace) > 0 || out.model.Kind.ValueString() != "External" {
		t.Errorf("rename: replaced for %v, planned kind %v", out.replace, out.model.Kind)
	}
}

// TestGeneratedKeyKept checks the master key Core generates at creation
// lands in the state as `generated_key` only when asked
// (`keep_generated_key`), never when `key` is configured, and that
// a read leaves the kept copy alone (Core never returns it again).
func TestGeneratedKeyKept(t *testing.T) {
	entity := encryptionKeyEntity()
	entity.Kind = "Database"
	record := map[string]any{
		"id": "enckey_1", "name": "main", "kind": "Database", "cipher": "XChaCha20Poly1305",
		"key": testMasterKey, "created_at": testTime, "updated_at": testTime,
	}
	_, c := newFakeCore(t, map[string]fakeHandler{
		"/write/CreateEncryptionKey": respond(record),
		"/read/GetEncryptionKey":     respond(entity),
	})
	r := &encryptionKeyResource{baseResource{client: c}}
	for _, tc := range []struct {
		name string
		keep bool
		key  types.String
		want types.String
	}{
		{"kept when asked", true, types.StringNull(), types.StringValue(testMasterKey)},
		{"not kept by default", false, types.StringNull(), types.StringNull()},
		{"configured key is not a generated one", true, types.StringValue(testMasterKey), types.StringNull()},
	} {
		planned := plannedNewKey(false)
		planned.Kind, planned.Key = types.StringValue("Database"), tc.key
		if tc.keep {
			planned.KeepGeneratedKey = types.BoolValue(true)
		}
		out, stored, diags := runCreate(t, r, planned)
		if diags.HasError() || !stored {
			t.Fatalf("%s: stored=%v diags=%v", tc.name, stored, diags)
		}
		if !out.GeneratedKey.Equal(tc.want) {
			t.Errorf("%s: generated_key %v, want %v", tc.name, out.GeneratedKey, tc.want)
		}
	}
}

// TestGeneratedKeyPlan checks `generated_key` is planned unknown only
// on a create that asks for the copy of a key Core generates, null on
// every other create, and kept as the state has it (null included) on
// an update: Core never returns the key again, so an update must not
// plan it as known after apply. A `Memory` key without `key` plans
// only with `keep_generated_key`, which keeps its material.
func TestGeneratedKeyPlan(t *testing.T) {
	r := &encryptionKeyResource{}
	database := func(set map[string]tftypes.Value) map[string]tftypes.Value {
		return merge(map[string]tftypes.Value{"name": tfString("main"), "kind": tfString("Database")}, set)
	}
	memory := func(set map[string]tftypes.Value) map[string]tftypes.Value {
		return merge(map[string]tftypes.Value{"name": tfString("main"), "kind": tfString("Memory")}, set)
	}
	for name, c := range map[string]struct {
		set     map[string]tftypes.Value
		unknown bool
		refused bool
	}{
		"kept":            {database(map[string]tftypes.Value{"keep_generated_key": tfBool(true)}), true, false},
		"not asked":       {database(nil), false, false},
		"declined":        {database(map[string]tftypes.Value{"keep_generated_key": tfBool(false)}), false, false},
		"configured":      {database(map[string]tftypes.Value{"keep_generated_key": tfBool(true), "key": tfString(testMasterKey)}), false, false},
		"memory kept":     {memory(map[string]tftypes.Value{"keep_generated_key": tfBool(true)}), true, false},
		"memory with key": {memory(map[string]tftypes.Value{"key": tfString(testMasterKey)}), false, false},
		"memory bare":     {memory(nil), false, true},
		"memory declined": {memory(map[string]tftypes.Value{"keep_generated_key": tfBool(false)}), false, true},
	} {
		out := planResourceChange[encryptionKeyModel](t, "cicada_encryption_key", r, nil, c.set)
		if c.refused {
			if errs := out.errors(); len(errs) != 1 || !strings.Contains(errs[0], "Key or keep_generated_key is required for Memory") {
				t.Errorf("create %s: errors %v, want the Memory key refusal", name, errs)
			}
			continue
		}
		if errs := out.errors(); len(errs) != 0 {
			t.Fatalf("create %s: %v", name, errs)
		}
		if got := out.model.GeneratedKey; got.IsUnknown() != c.unknown || (!c.unknown && !got.IsNull()) {
			t.Errorf("create %s: planned generated_key %v, want unknown=%v", name, got, c.unknown)
		}
	}
	prior := encryptionKeyValue("Database")
	for name, kept := range map[string]types.String{"null": types.StringNull(), "kept": types.StringValue(testMasterKey)} {
		prior.GeneratedKey = kept
		out := planResourceChange(t, "cicada_encryption_key", r, &prior, database(map[string]tftypes.Value{"name": tfString("renamed")}))
		if errs := out.errors(); len(errs) != 0 {
			t.Fatalf("rename with %s copy: %v", name, errs)
		}
		if !out.model.GeneratedKey.Equal(kept) {
			t.Errorf("rename with %s copy: planned generated_key %v, want the state's", name, out.model.GeneratedKey)
		}
	}
}

// TestSplitKeyPlan checks the plan of a `Split` key. Created over two
// to eight parts (`kind` inferred from `parts` when left out, parts
// not known yet included) it plans no `generated_key`: Cicada hands no
// `Split` key's material out. An existing one plans new parts in
// place, and no change at all for the same parts. Refused at plan
// time: a `Split` key without two to eight parts (created so, or
// dropping them), `parts` on a key of another kind,
// `keep_generated_key` on a `Split` key, a `path`, and `kind` left out
// next to both a provider and parts. The attribute's own validators
// refuse a size out of range and a part named rather than referenced
// by id.
func TestSplitKeyPlan(t *testing.T) {
	split := func(set map[string]tftypes.Value) map[string]tftypes.Value {
		return merge(map[string]tftypes.Value{
			"name": tfString("split"), "kind": tfString("Split"), "parts": tfStringSet("enckey_a", "enckey_b"),
		}, set)
	}
	existing := encryptionKeyValue("Split")
	existing.Name, existing.Parts = types.StringValue("split"), mustSet(t, "enckey_a", "enckey_b")
	database := encryptionKeyValue("Database")
	unknownParts := tftypes.NewValue(tftypes.Set{ElementType: tftypes.String}, tftypes.UnknownValue)
	partNotKnown := tftypes.NewValue(tftypes.Set{ElementType: tftypes.String}, []tftypes.Value{tfString("enckey_a"), tfUnknownString()})
	// Both parts created in the same apply: two unknown ids, which
	// Terraform keeps apart (two unknown values are never equal).
	partsCreated := tftypes.NewValue(tftypes.Set{ElementType: tftypes.String}, []tftypes.Value{tfUnknownString(), tfUnknownString()})
	var nine []string
	for i := 1; i <= 9; i++ {
		nine = append(nine, fmt.Sprintf("enckey_%d", i))
	}
	const needParts = "Split encryption keys need 2 to 8 parts"
	cases := []struct {
		name  string
		prior *encryptionKeyModel
		set   map[string]tftypes.Value
		// attribute and refused are the refusal, "" when the plan is
		// accepted.
		attribute, refused string
	}{
		{"create", nil, split(nil), "", ""},
		{"create with kind inferred", nil, split(map[string]tftypes.Value{"kind": omit}), "", ""},
		{"create over parts not known yet", nil, split(map[string]tftypes.Value{"kind": omit, "parts": unknownParts}), "", ""},
		{"create over a part not known yet", nil, split(map[string]tftypes.Value{"parts": partNotKnown}), "", ""},
		{"create over parts created alongside", nil, split(map[string]tftypes.Value{"kind": omit, "parts": partsCreated}), "", ""},
		{"create over eight parts", nil, split(map[string]tftypes.Value{"parts": tfStringSet(nine[:8]...)}), "", ""},
		{"create with a provided key", nil, split(map[string]tftypes.Value{"key": tfString(testMasterKey)}), "", ""},
		{"create declining the generated key", nil, split(map[string]tftypes.Value{"keep_generated_key": tfBool(false)}), "", ""},
		{"create keeping it, not known yet", nil,
			split(map[string]tftypes.Value{"keep_generated_key": tftypes.NewValue(tftypes.Bool, tftypes.UnknownValue)}), "", ""},
		{"create without parts", nil, split(map[string]tftypes.Value{"parts": omit}), "parts", needParts},
		{"create over one part", nil, split(map[string]tftypes.Value{"parts": tfStringSet("enckey_a")}), "parts", needParts},
		{"create over nine parts", nil, split(map[string]tftypes.Value{"parts": tfStringSet(nine...)}), "parts", needParts},
		{"create keeping the generated key", nil, split(map[string]tftypes.Value{"keep_generated_key": tfBool(true)}),
			"keep_generated_key", splitKeyMaterialSummary},
		{"create a database key over parts", nil, split(map[string]tftypes.Value{"kind": tfString("Database")}),
			"parts", splitPartsOnlySummary},
		{"create with a provider and parts", nil, split(map[string]tftypes.Value{"kind": omit, "provider_id": tfString("prov_1")}),
			"kind", "Kind is required with both a provider and parts"},
		{"create with a path", nil, split(map[string]tftypes.Value{"path": tfString("split.ec")}),
			"path", "Path is only valid for Disk and External encryption keys"},
		{"same parts", &existing, split(nil), "", ""},
		{"same parts, kind inferred", &existing, split(map[string]tftypes.Value{"kind": omit}), "", ""},
		{"parts changed", &existing, split(map[string]tftypes.Value{"parts": tfStringSet("enckey_a", "enckey_c")}), "", ""},
		{"parts changed, kind inferred", &existing,
			split(map[string]tftypes.Value{"kind": omit, "parts": tfStringSet("enckey_c", "enckey_d", "enckey_e")}), "", ""},
		{"parts dropped", &existing, split(map[string]tftypes.Value{"parts": omit}), "parts", needParts},
		{"parts dropped, kind inferred", &existing, split(map[string]tftypes.Value{"kind": omit, "parts": omit}), "parts", needParts},
		{"keeping the generated key of an existing key", &existing, split(map[string]tftypes.Value{"keep_generated_key": tfBool(true)}),
			"keep_generated_key", splitKeyMaterialSummary},
		{"parts added to a database key", &database, split(map[string]tftypes.Value{"name": tfString("main"), "kind": tfString("Database")}),
			"parts", splitPartsOnlySummary},
		{"parts added to a database key, kind left out", &database, split(map[string]tftypes.Value{"name": tfString("main"), "kind": omit}),
			"parts", splitPartsOnlySummary},
	}
	for _, c := range cases {
		out := planResourceChange(t, "cicada_encryption_key", &encryptionKeyResource{}, c.prior, c.set)
		if c.refused != "" {
			if !out.refused(c.attribute, c.refused) || len(out.errors()) != 1 {
				t.Errorf("%s: errors %v, want one on %s: %q", c.name, out.errors(), c.attribute, c.refused)
			}
			continue
		}
		if errs := out.errors(); len(errs) > 0 {
			t.Errorf("%s: errors: %v", c.name, errs)
			continue
		}
		if len(out.replace) > 0 || out.model.Kind.ValueString() != "Split" {
			t.Errorf("%s: replaced for %v, planned kind %v", c.name, out.replace, out.model.Kind)
		}
		if c.prior == nil && !out.model.GeneratedKey.IsNull() {
			t.Errorf("%s: planned generated_key %v, want null", c.name, out.model.GeneratedKey)
		}
	}

	// The same parts plan no change at all; new ones an update of the
	// parts alone.
	same := planResourceChange(t, "cicada_encryption_key", &encryptionKeyResource{}, &existing,
		split(map[string]tftypes.Value{"parts": tfStringSet("enckey_b", "enckey_a")}))
	failOn(t, same.errors())
	if unknown := unknownAttributes(same.model); unknown != "" || !same.model.Parts.Equal(existing.Parts) {
		t.Errorf("same parts: planned unknown %q, parts %v", unknown, same.model.Parts)
	}
	changed := planResourceChange(t, "cicada_encryption_key", &encryptionKeyResource{}, &existing,
		split(map[string]tftypes.Value{"parts": tfStringSet("enckey_a", "enckey_c")}))
	failOn(t, changed.errors())
	if !changed.model.Parts.Equal(mustSet(t, "enckey_a", "enckey_c")) || !changed.model.Id.Equal(existing.Id) {
		t.Errorf("parts changed: planned parts %v, id %v", changed.model.Parts, changed.model.Id)
	}
	// Another kind plans `parts` null, matching what a refresh reads.
	databaseCreated := planResourceChange[encryptionKeyModel](t, "cicada_encryption_key", &encryptionKeyResource{}, nil,
		map[string]tftypes.Value{"name": tfString("main"), "kind": tfString("Database")})
	failOn(t, databaseCreated.errors())
	if !databaseCreated.model.Parts.IsNull() {
		t.Errorf("create a database key: planned parts %v, want null", databaseCreated.model.Parts)
	}

	for name, c := range map[string]struct {
		parts tftypes.Value
		ok    bool
	}{
		"two parts":         {tfStringSet("enckey_a", "enckey_b"), true},
		"eight parts":       {tfStringSet(nine[:8]...), true},
		"not known yet":     {unknownParts, true},
		"a part not known":  {partNotKnown, true},
		"parts created":     {partsCreated, true},
		"one part":          {tfStringSet("enckey_a"), false},
		"no parts":          {tfStringSet(), false},
		"nine parts":        {tfStringSet(nine...), false},
		"a part by name":    {tfStringSet("enckey_a", "main"), false},
		"a capitalized id":  {tfStringSet("enckey_a", "enckey_B"), false},
		"a padded id":       {tfStringSet("enckey_a", " enckey_b"), false},
		"another kind's id": {tfStringSet("enckey_a", "prov_1"), false},
	} {
		errs := validateConfig(t, "cicada_encryption_key", &encryptionKeyResource{}, split(map[string]tftypes.Value{"parts": c.parts}))
		if (len(errs) == 0) != c.ok {
			t.Errorf("%s: errors %v, want ok = %v", name, errs, c.ok)
		}
	}
}

// TestSplitKeyCreate checks a `Split` key's create: the body carries
// `parts` (and no location, provider or wrapping key), and the state
// reads the parts back without a generated key (the create response's
// `key` is null). A key of another kind sends no `parts` at all (Core
// takes no null there). A `Split` key without two to eight parts, or
// keeping the generated key, and parts on another kind (values not
// known at plan time skip the plan checks) are refused before anything
// is sent.
func TestSplitKeyCreate(t *testing.T) {
	entity := encryptionKeyEntity()
	entity.Kind, entity.Initialized = "Split", ptr(true)
	entity.Parts, entity.PartNames = []string{"enckey_b", "enckey_a"}, []string{"vault", "memory"}
	record := map[string]any{
		"id": "enckey_1", "name": "main", "kind": "Split", "cipher": "XChaCha20Poly1305", "key": nil,
		"parts": entity.Parts, "part_names": entity.PartNames, "created_at": testTime, "updated_at": testTime,
	}
	fake, c := newFakeCore(t, map[string]fakeHandler{
		"/write/CreateEncryptionKey": respond(record),
		"/read/GetEncryptionKey":     respond(entity),
	})
	r := &encryptionKeyResource{baseResource{client: c}}
	planned := plannedNewKey(false)
	planned.Kind, planned.Parts = types.StringValue("Split"), mustSet(t, "enckey_a", "enckey_b")
	planned.GeneratedKey = types.StringNull()
	out, stored, diags := runCreate(t, r, planned)
	if diags.HasError() || !stored {
		t.Fatalf("create: stored=%v diags=%v", stored, diags)
	}
	sent := fake.sent("/write/CreateEncryptionKey")
	if parts := sentStrings(sent["parts"]); sent["kind"] != "Split" ||
		!slices.Equal(slices.Sorted(slices.Values(parts)), []string{"enckey_a", "enckey_b"}) {
		t.Errorf("create body: %v", sent)
	}
	for _, field := range []string{"key", "path", "provider", "key_id"} {
		if sent[field] != nil {
			t.Errorf("create body: %s = %v", field, sent[field])
		}
	}
	if out.Kind.ValueString() != "Split" || !out.Parts.Equal(mustSet(t, "enckey_a", "enckey_b")) ||
		!out.GeneratedKey.IsNull() || !out.Initialized.ValueBool() {
		t.Errorf("state: kind=%v parts=%v generated_key=%v initialized=%v", out.Kind, out.Parts, out.GeneratedKey, out.Initialized)
	}

	// Another kind sends no `parts`.
	fake.reset()
	if _, _, diags := runCreate(t, r, plannedNewKey(false)); diags.HasError() {
		t.Fatalf("create a database key: %v", diags)
	}
	if parts, ok := fake.sent("/write/CreateEncryptionKey")["parts"]; ok {
		t.Errorf("create a database key: sent parts %v", parts)
	}

	withParts := func(kind string, parts types.Set) encryptionKeyModel {
		m := plannedNewKey(false)
		m.Kind, m.Parts = types.StringValue(kind), parts
		return m
	}
	keeping := withParts("Split", mustSet(t, "enckey_a", "enckey_b"))
	keeping.KeepGeneratedKey = types.BoolValue(true)
	for name, c := range map[string]struct {
		planned encryptionKeyModel
		refused string
	}{
		"without parts":              {withParts("Split", types.SetNull(types.StringType)), "Split encryption keys need 2 to 8 parts"},
		"over one part":              {withParts("Split", mustSet(t, "enckey_a")), "Split encryption keys need 2 to 8 parts"},
		"keeping the generated key":  {keeping, splitKeyMaterialSummary},
		"a database key over parts":  {withParts("Database", mustSet(t, "enckey_a", "enckey_b")), splitPartsOnlySummary},
		"a database key, empty list": {withParts("Database", mustSet(t)), splitPartsOnlySummary},
	} {
		fake.reset()
		_, stored, diags := runCreate(t, r, c.planned)
		if stored || !errorsContain(diags, c.refused) {
			t.Errorf("%s: stored=%v diags=%v, want %q", name, stored, diags, c.refused)
		}
		if paths := fake.paths(); len(paths) != 0 {
			t.Errorf("%s: sent %v", name, paths)
		}
	}
}

// TestEncryptionKeyReadsParts checks a refresh (and so an import) reads
// `parts` back as the configuration spells them: the part ids of a
// `Split` key as a set, whatever their order, and null on every other
// kind, whose `parts` the API answers empty.
func TestEncryptionKeyReadsParts(t *testing.T) {
	split := encryptionKeyEntity()
	split.Kind, split.Initialized = "Split", ptr(false)
	split.Parts, split.PartNames = []string{"enckey_b", "enckey_a"}, []string{"vault", "memory"}
	database := map[string]any{
		"id": "enckey_1", "name": "main", "kind": "Database", "cipher": "XChaCha20Poly1305",
		"parts": []string{}, "part_names": []string{}, "created_at": testTime, "updated_at": testTime,
	}
	var entity any = split
	_, c := newFakeCore(t, map[string]fakeHandler{
		"/read/GetEncryptionKey": func(map[string]any) (int, any) { return http.StatusOK, entity },
	})
	r := &encryptionKeyResource{baseResource{client: c}}
	out, kept, diags := runRead(t, r, encryptionKeyValue("Split"))
	if diags.HasError() || !kept {
		t.Fatalf("split: kept=%v diags=%v", kept, diags)
	}
	// A `Split` key tracks initialization: unloaded while a part is.
	if !out.Parts.Equal(mustSet(t, "enckey_a", "enckey_b")) || out.Initialized.ValueBool() {
		t.Errorf("split: parts=%v initialized=%v", out.Parts, out.Initialized)
	}
	entity = database
	out, kept, diags = runRead(t, r, encryptionKeyValue("Database"))
	if diags.HasError() || !kept {
		t.Fatalf("database: kept=%v diags=%v", kept, diags)
	}
	if !out.Parts.IsNull() {
		t.Errorf("database: parts %v, want null", out.Parts)
	}
	// Without `initialized` (the create record), a `Split` key reads
	// unloaded, like the other kinds tracking initialization.
	if got := initializedValue(&client.EncryptionKey{Kind: "Split"}); got.ValueBool() {
		t.Errorf("split without initialized: %v", got)
	}
}

// encryptionKeyCore is a fake Core holding one encryption key as Core
// does: a create stores it, a read answers the stored entity, and an
// update applies the fields sent. An update changing `cipher`, setting
// `app` or re-splitting `parts` loads the key itself
// (usable_encryption_key), so it reads back initialized afterwards.
func encryptionKeyCore(t *testing.T, stored client.EncryptionKey) (map[string]fakeHandler, *client.EncryptionKey) {
	key := &stored
	return map[string]fakeHandler{
		"/read/GetEncryptionKey": func(map[string]any) (int, any) { return http.StatusOK, *key },
		"/write/UpdateEncryptionKey": func(params map[string]any) (int, any) {
			if name, ok := params["name"].(string); ok {
				key.Name = name
			}
			if cipher, ok := params["cipher"].(string); ok {
				key.Cipher = cipher
				key.Initialized = ptr(true)
			}
			if app, ok := params["app"].(bool); ok {
				key.App = app
				if app {
					key.Initialized = ptr(true)
				}
			}
			return http.StatusOK, *key
		},
	}, key
}

// TestEncryptionKeyUpdateLoadingTheKey applies updates of an
// `External` key Core holds unloaded (its KMS was down at startup, or
// it was uninitialized) through Terraform's apply check: a change of
// `cipher` (or setting `app`) loads the key, so `initialized` reads
// back true where the refresh read false. The plan holds it unknown
// on every update, so the apply goes through; a rename, which does not
// load the key, plans it unknown too. No change plans nothing.
func TestEncryptionKeyUpdateLoadingTheKey(t *testing.T) {
	stored := client.EncryptionKey{
		Id: "enckey_1", Name: "kms", Kind: "External", Cipher: "XChaCha20Poly1305", Provider: ptr("prov_1"),
		Initialized: ptr(false), CreatedAt: testTime, UpdatedAt: testTime,
	}
	handlers, key := encryptionKeyCore(t, stored)
	config := map[string]tftypes.Value{
		"name": tfString("kms"), "provider_id": tfString("prov_1"), "path": tfString("secret/kms"),
	}
	var prior encryptionKeyModel
	prior.fromApi(&stored)
	prior.Path = types.StringValue("secret/kms")
	prior.KeepGeneratedKey = types.BoolNull()
	prior.GeneratedKey = types.StringNull()
	prior.Key = types.StringNull()

	// A no-change plan keeps the refreshed value.
	if p := planResourceChange(t, "cicada_encryption_key", &encryptionKeyResource{}, &prior, config); len(p.errors()) > 0 ||
		changedAttributes(prior, p.model) != "" {
		t.Fatalf("no change: errors %v, changed %q", p.errors(), changedAttributes(prior, p.model))
	}
	// A rename plans it unknown, like the other live counts.
	config["name"] = tfString("kms-2")
	if p := planResourceChange(t, "cicada_encryption_key", &encryptionKeyResource{}, &prior, config); !p.model.Initialized.IsUnknown() {
		t.Errorf("a rename plans initialized %v", p.model.Initialized)
	}
	config["name"] = tfString("kms")

	config["cipher"] = tfString("Aes256Gcm")
	applied := applyThroughServer(t, "cicada_encryption_key", &encryptionKeyResource{}, &prior, config, handlers)
	if !applied.Initialized.ValueBool() || !*key.Initialized || applied.Cipher.ValueString() != "Aes256Gcm" {
		t.Errorf("after the cipher change: initialized %v (Core %v), cipher %v",
			applied.Initialized, *key.Initialized, applied.Cipher)
	}

	// Unloaded again (UninitializeEncryptionKey): setting `app` loads it.
	key.Initialized = ptr(false)
	applied.Initialized = types.BoolValue(false)
	config["app"] = tfBool(true)
	applied = applyThroughServer(t, "cicada_encryption_key", &encryptionKeyResource{}, &applied, config, handlers)
	if !applied.Initialized.ValueBool() || !applied.App.ValueBool() {
		t.Errorf("after setting app: initialized %v, app %v", applied.Initialized, applied.App)
	}
}

// TestDiskKeyFileNamePlan checks a `Disk` key created without `path`,
// whose file Core names after the key (`<name>.ec`), is refused at plan
// time when the name is no single path component (`.`, `..`, a `/`):
// Core refuses it (400) and the apply would fail mid-way. With a
// `path`, on another kind, on an existing key (a rename keeps the
// stored file) and for a name not known yet, the plan goes through;
// Create refuses it once the name is known.
func TestDiskKeyFileNamePlan(t *testing.T) {
	disk := encryptionKeyValue("Disk")
	disk.Path = types.StringValue("main.ec")
	cases := []struct {
		name    string
		prior   *encryptionKeyModel
		set     map[string]tftypes.Value
		refused bool
	}{
		{"a name with a slash", nil, map[string]tftypes.Value{"name": tfString("payments/main"), "kind": tfString("Disk")}, true},
		{"dot", nil, map[string]tftypes.Value{"name": tfString("."), "kind": tfString("Disk")}, true},
		{"dot dot", nil, map[string]tftypes.Value{"name": tfString(".."), "kind": tfString("Disk")}, true},
		{"a plain name", nil, map[string]tftypes.Value{"name": tfString("payments-main"), "kind": tfString("Disk")}, false},
		{"dots in a name", nil, map[string]tftypes.Value{"name": tfString("main.v2"), "kind": tfString("Disk")}, false},
		{"with a path", nil, map[string]tftypes.Value{
			"name": tfString("payments/main"), "kind": tfString("Disk"), "path": tfString("payments-main.ec"),
		}, false},
		{"another kind", nil, map[string]tftypes.Value{"name": tfString("payments/main"), "kind": tfString("Database")}, false},
		{"a rename of an existing key", &disk, map[string]tftypes.Value{"name": tfString("payments/main"), "kind": tfString("Disk")}, false},
		{"a name not known yet", nil, map[string]tftypes.Value{"name": tfUnknownString(), "kind": tfString("Disk")}, false},
	}
	for _, c := range cases {
		out := planResourceChange(t, "cicada_encryption_key", &encryptionKeyResource{}, c.prior, c.set)
		refused := out.refused("name", "names its key file after the key") && out.refused("name", "Set `path`")
		if refused != c.refused || !c.refused && len(out.errors()) > 0 {
			t.Errorf("%s: errors %v, want refused = %v", c.name, out.errors(), c.refused)
		}
	}

	// Create checks it again once the name is known: nothing is sent.
	fake, c := newFakeCore(t, map[string]fakeHandler{})
	planned := encryptionKeyValue("Disk")
	planned.Name = types.StringValue("payments/main")
	planned.Id, planned.Path = types.StringUnknown(), types.StringUnknown()
	if _, _, diags := runCreate(t, &encryptionKeyResource{baseResource{client: c}}, planned); !errorsContain(diags, "Set `path`") {
		t.Errorf("create: %v", diags)
	}
	if len(fake.paths()) > 0 {
		t.Errorf("create sent %v", fake.paths())
	}
}
