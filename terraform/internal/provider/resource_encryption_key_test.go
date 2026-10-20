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
// `External` when `provider_id` is set: only at creation, an unknown
// provider (a reference to one not created yet) counting as set, and
// `provider_id` appearing on an existing non-External key refused at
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
