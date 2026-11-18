package provider

import (
	"bytes"
	"encoding/base64"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	"github.com/moghtech/terraform-provider-cicada/internal/client"
)

// testDeviceKey is a device public key in the form Core stores it (the
// base64 of an Ed25519 SPKI der), its 32 key bytes all b.
func testDeviceKey(b byte) string {
	der := append([]byte{0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00}, bytes.Repeat([]byte{b}, 32)...)
	return base64.StdEncoding.EncodeToString(der)
}

// The keys of the device tests: the one the configuration starts with,
// and the ones the device's Periphery rotates to.
var keyA, keyB, keyC = testDeviceKey(1), testDeviceKey(2), testDeviceKey(3)

// deviceValue is the state of the device `dev_1`: configured are the
// keys the configuration last set (nil: none, as after an import),
// current the ones the device holds.
func deviceValue(t *testing.T, configured []string, current ...string) deviceModel {
	t.Helper()
	keys := types.SetNull(types.StringType)
	if configured != nil {
		keys = mustSet(t, configured...)
	}
	return deviceModel{
		Id: types.StringValue("dev_1"), Name: types.StringValue("device"), PublicKeys: keys,
		CurrentPublicKeys: mustSet(t, current...), Enabled: types.BoolValue(true), Groups: mustSet(t),
		CidrWhitelist: mustSet(t), KeyMaxAgeSecs: types.Int64Value(0), DeleteAfterDisconnectSecs: types.Int64Value(0),
		CreatedAt: types.StringValue(testTime), UpdatedAt: types.StringValue(testTime),
	}
}

// deviceConfig is a device configuration: its name and `public_keys`
// (none: left out).
func deviceConfig(name string, keys ...string) map[string]tftypes.Value {
	config := map[string]tftypes.Value{"name": tfString(name)}
	if len(keys) > 0 {
		config["public_keys"] = tfStringSet(keys...)
	}
	return config
}

// deviceCore is a fake Core holding the device `dev_1`. CreateDevice
// and UpdateDevice store what they are sent the way Core does (the
// key list is replaced only by a request carrying `public_keys`), and
// GetDevice answers the stored device.
type deviceCore struct {
	device client.Device
	// sent are the params of the last write, nil when none went out
	// since the last look (written).
	sent map[string]any
}

// written hands out the params of the last write since the previous
// call, nil for none.
func (c *deviceCore) written() map[string]any {
	sent := c.sent
	c.sent = nil
	return sent
}

// rotate stands for the device's Periphery rotating its key pair: the
// stored keys change with no request from the provider.
func (c *deviceCore) rotate(keys ...string) {
	c.device.PublicKeys = c.device.PublicKeys[:0]
	for _, key := range keys {
		c.device.PublicKeys = append(c.device.PublicKeys, client.DevicePublicKey{PublicKey: key, CreatedAt: testTime})
	}
}

// keys are the stored keys.
func (c *deviceCore) keys() []string { return c.device.PublicKeyStrings() }

// sameKeys reports whether two key lists hold the same keys: a set
// has no order to send them in.
func sameKeys(a, b []string) bool {
	return slices.Equal(slices.Sorted(slices.Values(a)), slices.Sorted(slices.Values(b)))
}

// sentKeys are the `public_keys` of a write's params, and whether it
// carried any.
func sentKeys(params map[string]any) ([]string, bool) {
	keys, sent := params["public_keys"]
	return sentStrings(keys), sent
}

func (c *deviceCore) handlers() map[string]fakeHandler {
	write := func(params map[string]any) (int, any) {
		c.sent = params
		c.device.Id, c.device.CreatedAt, c.device.UpdatedAt = "dev_1", testTime, testTime
		c.device.Name, _ = params["name"].(string)
		c.device.Enabled, _ = params["enabled"].(bool)
		c.device.Groups = sentStrings(params["groups"])
		c.device.CidrWhitelist = sentStrings(params["cidr_whitelist"])
		if keys, ok := params["public_keys"]; ok {
			c.rotate(sentStrings(keys)...)
		}
		return http.StatusOK, c.device
	}
	return map[string]fakeHandler{
		"/write/CreateDevice": write,
		"/write/UpdateDevice": write,
		"/read/GetDevice":     func(map[string]any) (int, any) { return http.StatusOK, c.device },
	}
}

// TestDeviceKeysPlan checks what a plan makes of a device's keys.
// `public_keys` is what the configuration sets: state holds the keys
// configured before, so a device whose Periphery rotated its key pair
// (Core holds other keys than the configured ones) plans no change,
// and an unrelated update leaves the keys alone, `current_public_keys`
// planned from state. Only a change of the configuration plans the
// keys: new ones replace the device's (the plan warns, and
// `current_public_keys` is unknown), while the ones the device holds
// and their removal only move the configured value, which sends
// nothing (`updated_at` stays). Keys known at apply may replace the
// device's, which the plan warns of. An imported device holds none in
// state, and needs none in the configuration. Nor does a create: the
// device is then created without a key.
func TestDeviceKeysPlan(t *testing.T) {
	rotated := deviceValue(t, []string{keyA}, keyB)
	imported := deviceValue(t, nil, keyB)
	set := tftypes.Set{ElementType: tftypes.String}
	knownAtApply := func(name string, keys tftypes.Value) map[string]tftypes.Value {
		return map[string]tftypes.Value{"name": tfString(name), "public_keys": keys}
	}
	const (
		sets     = "current_public_keys,public_keys,updated_at"
		replaced = "Device public keys replaced"
		maybe    = "Device public keys may be replaced"
	)
	for _, c := range []struct {
		name  string
		prior deviceModel
		set   map[string]tftypes.Value
		// changes are the attributes the plan changes from state,
		// unknown the ones it plans unknown.
		changes, unknown string
		// warns is the summary of the plan's warning, "" for none.
		warns string
	}{
		{"rotated, the configuration unchanged", rotated, deviceConfig("device", keyA), "", "", ""},
		{"rotated, renamed", rotated, deviceConfig("renamed", keyA), "name,updated_at", "updated_at", ""},
		{"imported, without keys", imported, deviceConfig("device"), "", "", ""},
		{"imported, without keys, renamed", imported, deviceConfig("renamed"), "name,updated_at", "updated_at", ""},
		{"new keys", rotated, deviceConfig("device", keyC), sets, "current_public_keys,updated_at", replaced},
		{"a key added", rotated, deviceConfig("device", keyA, keyB), sets, "current_public_keys,updated_at", replaced},
		{"imported, other keys", imported, deviceConfig("device", keyA), sets, "current_public_keys,updated_at", replaced},
		// The configured value alone moves: nothing is sent.
		{"the keys the device holds", rotated, deviceConfig("device", keyB), "public_keys", "", ""},
		{"imported, the keys the device holds", imported, deviceConfig("device", keyB), "public_keys", "", ""},
		{"keys removed", rotated, deviceConfig("device"), "public_keys", "", ""},
		{"the keys the device holds, renamed", rotated, deviceConfig("renamed", keyB), "name,public_keys,updated_at", "updated_at", ""},
		// Keys another resource hands over at apply may be the
		// configured ones, or new ones.
		{"a key known at apply", rotated, knownAtApply("device", tftypes.NewValue(set, []tftypes.Value{tfUnknownString()})),
			sets, "current_public_keys,updated_at", maybe},
		{"keys known at apply", rotated, knownAtApply("device", tftypes.NewValue(set, tftypes.UnknownValue)), sets, sets, maybe},
	} {
		out := planResourceChange(t, "cicada_device", &deviceResource{}, &c.prior, c.set)
		if errs := out.errors(); len(errs) > 0 {
			t.Errorf("%s: %v", c.name, errs)
			continue
		}
		if changes := changedAttributes(c.prior, out.model); changes != c.changes {
			t.Errorf("%s: the plan changes %q, want %q", c.name, changes, c.changes)
		}
		if unknown := unknownAttributes(out.model); unknown != c.unknown {
			t.Errorf("%s: the plan holds %q unknown, want %q", c.name, unknown, c.unknown)
		}
		want := []string(nil)
		if c.warns != "" {
			want = []string{"public_keys: " + c.warns}
		}
		warnings := out.warnings()
		for i, warning := range warnings {
			// The summary: the detail follows the second colon.
			warnings[i] = strings.Join(strings.SplitN(warning, ": ", 3)[:2], ": ")
		}
		if !slices.Equal(warnings, want) {
			t.Errorf("%s: warnings %q, want %q", c.name, warnings, want)
		}
	}

	created := planResourceChange[deviceModel](t, "cicada_device", &deviceResource{}, nil, deviceConfig("device", keyA))
	if errs := out(created); errs != "" || unknownAttributes(created.model) != "created_at,current_public_keys,id,updated_at" ||
		!created.model.PublicKeys.Equal(mustSet(t, keyA)) {
		t.Errorf("create: errors %q, unknown %q, keys %v", errs, unknownAttributes(created.model), created.model.PublicKeys)
	}
	late := planResourceChange[deviceModel](t, "cicada_device", &deviceResource{}, nil,
		knownAtApply("device", tftypes.NewValue(set, tftypes.UnknownValue)))
	if errs := out(late); errs != "" {
		t.Errorf("create with keys known at apply: %s", errs)
	}
	keyless := planResourceChange[deviceModel](t, "cicada_device", &deviceResource{}, nil, deviceConfig("device"))
	if errs := out(keyless); errs != "" || unknownAttributes(keyless.model) != "created_at,current_public_keys,id,updated_at" ||
		!keyless.model.PublicKeys.IsNull() || len(keyless.warnings()) > 0 {
		t.Errorf("create without keys: errors %q, unknown %q, keys %v, warnings %v", errs, unknownAttributes(keyless.model),
			keyless.model.PublicKeys, keyless.warnings())
	}
}

// out spells a plan's errors for a test failure, "" for none.
func out[M any](p plannedChange[M]) string { return strings.Join(p.errors(), "; ") }

// TestDeviceUpdateSendsKeysOnlyWhenConfigured checks the whole-list
// `public_keys` only goes out when the configuration changes it to
// keys the device does not hold, so no other update undoes a rotation:
// neither an unrelated change, nor the configuration catching up with
// the keys the device rotated to, nor the keys leaving it. The latter
// two alone send no request at all: Core closes the device's session
// on every update. State takes the configured keys, and
// `current_public_keys` as planned: the state's when the keys stay,
// Core's answer when they are set.
func TestDeviceUpdateSendsKeysOnlyWhenConfigured(t *testing.T) {
	// Core's answer: the device rotated once more since the refresh.
	answer := client.Device{
		Id: "dev_1", Name: "renamed", Enabled: true,
		PublicKeys: []client.DevicePublicKey{{PublicKey: keyC, CreatedAt: testTime}},
		CreatedAt:  testTime, UpdatedAt: "2026-01-02T00:00:00Z",
	}
	fake, c := newFakeCore(t, map[string]fakeHandler{"/write/UpdateDevice": respond(answer)})
	r := &deviceResource{baseResource{client: c}}
	prior := deviceValue(t, []string{keyA}, keyB)
	const settings = deviceUpdateSettings
	unknown, none := types.SetUnknown(types.StringType), types.SetNull(types.StringType)
	for _, c := range []struct {
		name string
		// renamed: the update changes a setting too.
		renamed bool
		// keys are the planned `public_keys`, current the planned
		// `current_public_keys`.
		keys, current types.Set
		// body are the keys of the request's body, "" for no request,
		// and sent the `public_keys` it carries.
		body  string
		sent  []string
		holds string // the key `current_public_keys` ends with
	}{
		{"an unrelated change", true, prior.PublicKeys, prior.CurrentPublicKeys, settings, nil, keyB},
		{"new keys", false, mustSet(t, keyA, keyC), unknown, settings + ",public_keys", []string{keyA, keyC}, keyC},
		{"new keys, renamed", true, mustSet(t, keyC), unknown, settings + ",public_keys", []string{keyC}, keyC},
		{"the keys the device holds", false, mustSet(t, keyB), prior.CurrentPublicKeys, "", nil, keyB},
		{"the keys the device holds, renamed", true, mustSet(t, keyB), prior.CurrentPublicKeys, settings, nil, keyB},
		{"keys removed", false, none, prior.CurrentPublicKeys, "", nil, keyB},
		{"keys removed, renamed", true, none, prior.CurrentPublicKeys, settings, nil, keyB},
		// Keys known at apply which turn out to be the configured
		// ones, or the ones the device holds.
		{"the configured keys, known at apply, renamed", true, prior.PublicKeys, unknown, settings, nil, keyC},
		{"the keys the device holds, known at apply", false, mustSet(t, keyB), unknown, "", nil, keyB},
	} {
		fake.reset()
		planned := prior
		planned.PublicKeys, planned.CurrentPublicKeys = c.keys, c.current
		if c.renamed || c.body != "" {
			planned.UpdatedAt = types.StringUnknown()
		}
		if c.renamed {
			planned.Name = types.StringValue("renamed")
		}
		out, diags := runUpdate(t, r, prior, planned)
		if diags.HasError() {
			t.Errorf("%s: %v", c.name, diags)
			continue
		}
		body := fake.sent("/write/UpdateDevice")
		if keys := keysOf(body); keys != strings.Join(slices.Sorted(slices.Values(strings.Split(c.body, ","))), ",") {
			t.Errorf("%s: body keys %q, want %q", c.name, keys, c.body)
		}
		if requests := len(fake.paths()); (requests > 0) != (c.body != "") {
			t.Errorf("%s: %d requests, want one: %v", c.name, requests, c.body != "")
		}
		if sent, _ := sentKeys(body); !sameKeys(sent, c.sent) {
			t.Errorf("%s: sent the keys %v, want %v", c.name, sent, c.sent)
		}
		if !out.PublicKeys.Equal(c.keys) {
			t.Errorf("%s: state holds the configured keys %v, want %v", c.name, out.PublicKeys, c.keys)
		}
		if !out.CurrentPublicKeys.Equal(mustSet(t, c.holds)) {
			t.Errorf("%s: state holds the device's keys %v, want %s", c.name, out.CurrentPublicKeys, c.holds)
		}
		// An update which sends nothing keeps the state as it is.
		if want := map[bool]string{true: answer.UpdatedAt, false: testTime}[c.body != ""]; out.UpdatedAt.ValueString() != want {
			t.Errorf("%s: updated_at %v, want %s", c.name, out.UpdatedAt, want)
		}
	}
}

// deviceUpdateSettings are the keys of an UpdateDevice body carrying no
// public keys: the device's id and its settings.
const deviceUpdateSettings = "cidr_whitelist,delete_after_disconnect_secs,enabled,groups,id,key_max_age_secs,name"

// TestDeviceSettingsChangedCoversTheModel checks deviceSettingsChanged
// against the model, attribute by attribute: a change of any setting an
// UpdateDevice carries is one (the update then sends its request), and
// a change of the others is none: the keys, which sendsDeviceKeys
// decides, and what Core computes. A setting added to the model is
// classified here, or an update of it alone would send nothing and
// answer the prior state.
func TestDeviceSettingsChangedCoversTheModel(t *testing.T) {
	base := deviceValue(t, []string{keyA}, keyB)
	notSettings := map[string]bool{
		"id": true, "public_keys": true, "current_public_keys": true, "created_at": true, "updated_at": true,
	}
	settings := []string{"id"}
	typ := reflect.TypeOf(base)
	for i := 0; i < typ.NumField(); i++ {
		name := typ.Field(i).Tag.Get("tfsdk")
		changed := base
		field := reflect.ValueOf(&changed).Elem().Field(i)
		switch value := field.Interface().(type) {
		case types.String:
			field.Set(reflect.ValueOf(types.StringValue(value.ValueString() + "-changed")))
		case types.Bool:
			field.Set(reflect.ValueOf(types.BoolValue(!value.ValueBool())))
		case types.Int64:
			field.Set(reflect.ValueOf(types.Int64Value(value.ValueInt64() + 3600)))
		case types.Set:
			field.Set(reflect.ValueOf(mustSet(t, "changed")))
		default:
			t.Fatalf("%s: a %T, which this test does not change", name, value)
		}
		if got := deviceSettingsChanged(&changed, &base); got == notSettings[name] {
			t.Errorf("%s changed: deviceSettingsChanged is %v", name, got)
		}
		if !notSettings[name] {
			settings = append(settings, name)
		}
	}
	// The settings are what the update's body carries.
	if got := strings.Join(slices.Sorted(slices.Values(settings)), ","); got != deviceUpdateSettings {
		t.Errorf("settings %s, want the update's body %s", got, deviceUpdateSettings)
	}
}

// TestDeviceCreateSendsTheConfiguredKeys checks a create sends the
// configured keys, which state keeps beside the ones Core answers
// with (none for a provider key without `device:read`), and that a
// create without configured keys sends none: Core then creates the
// device without a key.
func TestDeviceCreateSendsTheConfiguredKeys(t *testing.T) {
	created := client.Device{Id: "dev_1", Name: "device", Enabled: true, CreatedAt: testTime, UpdatedAt: testTime}
	fake, c := newFakeCore(t, map[string]fakeHandler{"/write/CreateDevice": respond(created)})
	r := &deviceResource{baseResource{client: c}}
	planned := deviceValue(t, []string{keyA})
	planned.Id, planned.CreatedAt, planned.UpdatedAt = types.StringUnknown(), types.StringUnknown(), types.StringUnknown()
	planned.CurrentPublicKeys = types.SetUnknown(types.StringType)
	out, stored, diags := runCreate(t, r, planned)
	if diags.HasError() || !stored {
		t.Fatalf("create: stored %v, %v", stored, diags)
	}
	if sent, _ := sentKeys(fake.sent("/write/CreateDevice")); !sameKeys(sent, []string{keyA}) {
		t.Errorf("sent the keys %v", sent)
	}
	if !out.PublicKeys.Equal(mustSet(t, keyA)) || !out.CurrentPublicKeys.Equal(mustSet(t)) {
		t.Errorf("state: public_keys %v, current_public_keys %v", out.PublicKeys, out.CurrentPublicKeys)
	}

	fake.reset()
	planned.PublicKeys = types.SetNull(types.StringType)
	out, stored, diags = runCreate(t, r, planned)
	if diags.HasError() || !stored {
		t.Fatalf("create without keys: stored %v, %v", stored, diags)
	}
	if _, sent := sentKeys(fake.sent("/write/CreateDevice")); sent {
		t.Errorf("create without keys: sent %v", fake.sent("/write/CreateDevice"))
	}
	if !out.PublicKeys.IsNull() || !out.CurrentPublicKeys.Equal(mustSet(t)) {
		t.Errorf("create without keys: public_keys %v, current_public_keys %v", out.PublicKeys, out.CurrentPublicKeys)
	}
}

// TestDeviceCreatedWithoutKeys runs a device prepared without keys
// through Terraform's own checks (applyThroughServer): created with its
// name and settings alone, it holds no key until a recovery key gives
// it its first, which changes the keys in Core and nothing in the
// configuration. The plan stays empty, and an update of its settings
// sends no keys.
func TestDeviceCreatedWithoutKeys(t *testing.T) {
	core := &deviceCore{}
	handlers := core.handlers()
	r := &deviceResource{}
	config := deviceConfig("device")
	applied := applyThroughServer[deviceModel](t, "cicada_device", r, nil, config, handlers)
	written := core.written()
	if _, sent := sentKeys(written); written == nil || sent || !applied.PublicKeys.IsNull() ||
		!applied.CurrentPublicKeys.Equal(mustSet(t)) || len(core.keys()) > 0 {
		t.Errorf("created: wrote %v, public_keys %v, current_public_keys %v, the device holds %v",
			written, applied.PublicKeys, applied.CurrentPublicKeys, core.keys())
	}

	// Its Periphery starts with the recovery key: the device holds the
	// key pair it generated.
	core.rotate(keyA)
	refreshed, diags := refreshThroughServer(t, "cicada_device", r, applied, handlers)
	failOnErrors(t, "recovered: refresh", diags)
	if refreshed == nil || !refreshed.PublicKeys.IsNull() || !refreshed.CurrentPublicKeys.Equal(mustSet(t, keyA)) {
		t.Fatalf("recovered: %+v", refreshed)
	}
	plan := planResourceChange(t, "cicada_device", r, refreshed, config)
	if changes := changedAttributes(*refreshed, plan.model); out(plan) != "" || changes != "" {
		t.Errorf("recovered: errors %q, the plan changes %q", out(plan), changes)
	}

	config["groups"] = tfStringSet("app-servers")
	applied = applyThroughServer(t, "cicada_device", r, refreshed, config, handlers)
	written = core.written()
	if _, sent := sentKeys(written); written == nil || sent || !sameKeys(core.keys(), []string{keyA}) {
		t.Errorf("regrouped: wrote %v, the device holds %v", written, core.keys())
	}
}

// TestDeviceKeyRotationLeftAlone runs a device through Terraform's own
// checks (applyThroughServer: the applied state against the plan, then
// a refresh and a plan which must change nothing) while its Periphery
// rotates the key pair, which changes the keys in Core and nothing in
// the configuration. No refresh, plan or apply sets the rotated keys
// back to the configured ones, which would lock the device out: the
// keys go out when the device is created, and again only when the
// configuration changes them to keys the device does not hold.
func TestDeviceKeyRotationLeftAlone(t *testing.T) {
	core := &deviceCore{}
	handlers := core.handlers()
	r := &deviceResource{}
	// wrote tells whether the step sent a write, and sent the keys it
	// carried (nil: none).
	check := func(step string, applied deviceModel, wrote bool, sent []string, configured types.Set, holds ...string) {
		t.Helper()
		written := core.written()
		if (written != nil) != wrote {
			t.Errorf("%s: wrote %v, want a write: %v", step, written, wrote)
		}
		if got, carried := sentKeys(written); carried != (sent != nil) || !sameKeys(got, sent) {
			t.Errorf("%s: sent the keys %v (%v), want %v", step, got, carried, sent)
		}
		if !applied.PublicKeys.Equal(configured) {
			t.Errorf("%s: state holds the configured keys %v, want %v", step, applied.PublicKeys, configured)
		}
		if got := core.keys(); !sameKeys(got, holds) {
			t.Errorf("%s: the device holds %v, want %v", step, got, holds)
		}
	}
	refresh := func(step string, state deviceModel) deviceModel {
		t.Helper()
		refreshed, diags := refreshThroughServer(t, "cicada_device", r, state, handlers)
		failOnErrors(t, step+": refresh", diags)
		if refreshed == nil {
			t.Fatalf("%s: the device is gone", step)
		}
		return *refreshed
	}

	config := deviceConfig("device", keyA)
	applied := applyThroughServer[deviceModel](t, "cicada_device", r, nil, config, handlers)
	check("create", applied, true, []string{keyA}, mustSet(t, keyA), keyA)
	if !applied.CurrentPublicKeys.Equal(mustSet(t, keyA)) {
		t.Errorf("create: current_public_keys %v", applied.CurrentPublicKeys)
	}

	// The Periphery rotates its key pair. The refresh reads the new
	// key, and the same configuration plans nothing.
	core.rotate(keyB)
	refreshed := refresh("rotated", applied)
	if !refreshed.PublicKeys.Equal(mustSet(t, keyA)) || !refreshed.CurrentPublicKeys.Equal(mustSet(t, keyB)) {
		t.Errorf("rotated: public_keys %v, current_public_keys %v", refreshed.PublicKeys, refreshed.CurrentPublicKeys)
	}
	plan := planResourceChange(t, "cicada_device", r, &refreshed, config)
	if changes := changedAttributes(refreshed, plan.model); out(plan) != "" || changes != "" {
		t.Errorf("rotated: errors %q, the plan changes %q", out(plan), changes)
	}

	// It rotates again between the refresh and an unrelated apply,
	// which keeps the key that landed meanwhile.
	core.rotate(keyC)
	config["name"] = tfString("renamed")
	applied = applyThroughServer(t, "cicada_device", r, &refreshed, config, handlers)
	check("renamed", applied, true, nil, mustSet(t, keyA), keyC)

	// The configuration catches up with the key the device holds:
	// nothing is sent, the state alone takes it.
	refreshed = refresh("renamed", applied)
	config["public_keys"] = tfStringSet(keyC)
	applied = applyThroughServer(t, "cicada_device", r, &refreshed, config, handlers)
	check("caught up", applied, false, nil, mustSet(t, keyC), keyC)

	// Another configured key replaces the device's.
	config["public_keys"] = tfStringSet(keyA)
	applied = applyThroughServer(t, "cicada_device", r, &applied, config, handlers)
	check("rekeyed", applied, true, []string{keyA}, mustSet(t, keyA), keyA)
	if !applied.CurrentPublicKeys.Equal(mustSet(t, keyA)) {
		t.Errorf("rekeyed: current_public_keys %v", applied.CurrentPublicKeys)
	}

	// The keys leave the configuration: the device keeps them, and
	// nothing is sent.
	delete(config, "public_keys")
	applied = applyThroughServer(t, "cicada_device", r, &applied, config, handlers)
	check("keys removed", applied, false, nil, types.SetNull(types.StringType), keyA)
}

// TestImportedDeviceNeedsNoKeys checks a device imported by its id (one
// that onboarded with an onboarding key) is managed without
// `public_keys`: the refresh following the import reads its keys into
// `current_public_keys` alone, the configuration without keys plans no
// change, and an update of its settings sends none, whatever the
// device rotates to.
func TestImportedDeviceNeedsNoKeys(t *testing.T) {
	core := &deviceCore{device: client.Device{Id: "dev_1", Name: "device", Enabled: true, CreatedAt: testTime, UpdatedAt: testTime}}
	core.rotate(keyB)
	handlers := core.handlers()
	r := &deviceResource{}
	// What `terraform import` hands the refresh: the id alone.
	imported, diags := refreshThroughServer(t, "cicada_device", r, deviceModel{Id: types.StringValue("dev_1")}, handlers)
	failOnErrors(t, "import", diags)
	if imported == nil || !imported.PublicKeys.IsNull() || !imported.CurrentPublicKeys.Equal(mustSet(t, keyB)) {
		t.Fatalf("imported: %+v", imported)
	}
	config := deviceConfig("device")
	plan := planResourceChange(t, "cicada_device", r, imported, config)
	if changes := changedAttributes(*imported, plan.model); out(plan) != "" || changes != "" {
		t.Errorf("imported: errors %q, the plan changes %q", out(plan), changes)
	}

	core.rotate(keyC)
	config["groups"] = tfStringSet("app-servers")
	applied := applyThroughServer(t, "cicada_device", r, imported, config, handlers)
	written := core.written()
	if _, sent := sentKeys(written); written == nil || sent || !applied.PublicKeys.IsNull() || !sameKeys(core.keys(), []string{keyC}) {
		t.Errorf("regrouped: wrote %v, public_keys %v, the device holds %v", written, applied.PublicKeys, core.keys())
	}
}

// TestDeviceReadKeepsTheConfiguredKeys checks a refresh reads the keys
// Core holds into `current_public_keys` and keeps `public_keys` as the
// configuration set them: refreshed from Core, a rotated key would
// read as a change for the next apply to undo.
func TestDeviceReadKeepsTheConfiguredKeys(t *testing.T) {
	core := &deviceCore{device: client.Device{Id: "dev_1", Name: "device", Enabled: true, CreatedAt: testTime, UpdatedAt: testTime}}
	core.rotate(keyB, keyC)
	_, c := newFakeCore(t, core.handlers())
	out, kept, diags := runRead(t, &deviceResource{baseResource{client: c}}, deviceValue(t, []string{keyA}, keyA))
	if diags.HasError() || !kept {
		t.Fatalf("read: kept %v, %v", kept, diags)
	}
	if !out.PublicKeys.Equal(mustSet(t, keyA)) || !out.CurrentPublicKeys.Equal(mustSet(t, keyB, keyC)) {
		t.Errorf("read: public_keys %v, current_public_keys %v", out.PublicKeys, out.CurrentPublicKeys)
	}
}
