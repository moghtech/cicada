package provider

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	"github.com/moghtech/terraform-provider-cicada/internal/client"
)

// recoveryKeyCore is a fake Core holding the recovery keys of the
// device `dev_1`: CreateRecoveryKey mints one (the private key in its
// answer alone, the expiry kept to the second, enrolled for
// post-quantum signatures with the fingerprint Core derives, as Core
// does),
// ListRecoveryKeys lists them, DeleteRecoveryKey removes one.
type recoveryKeyCore struct {
	keys []client.RecoveryKey
	// gone: the device was deleted, and its recovery keys with it.
	gone bool
	// refused answers the listing with a 403 (no `device:read`).
	refused bool
	// outside answers the delete with a 403: the key's device is
	// outside the groups the provider's `device:credential` reaches.
	outside bool
	// created are the params of the last CreateRecoveryKey.
	created map[string]any
}

// consume stands for the device's Periphery recovering with the key.
func (c *recoveryKeyCore) consume(id string) {
	for i := range c.keys {
		if c.keys[i].Id == id {
			c.keys[i].ConsumedAt = ptr("2026-01-02T00:00:00Z")
		}
	}
}

func (c *recoveryKeyCore) handlers() map[string]fakeHandler {
	return map[string]fakeHandler{
		"/write/CreateRecoveryKey": func(params map[string]any) (int, any) {
			c.created = params
			n := len(c.keys) + 1
			key := client.RecoveryKey{
				Id: fmt.Sprintf("reckey_%d", n), Device: params["device"].(string),
				PublicKey: fmt.Sprintf("recovery-public-%d", n), PostQuantum: ptr(fmt.Sprintf("recovery-fingerprint-%d", n)),
				CreatedAt: testTime, UpdatedAt: testTime,
			}
			if ms, _ := params["expires"].(float64); ms > 0 {
				key.ExpiresAt = ptr(time.Unix(int64(ms)/1000, 0).UTC().Format(time.RFC3339))
			}
			c.keys = append(c.keys, key)
			return http.StatusOK, client.CreateRecoveryKeyResponse{PrivateKey: fmt.Sprintf("R_secret%d_R", n), Created: key}
		},
		"/read/ListRecoveryKeys": func(map[string]any) (int, any) {
			switch {
			case c.gone:
				return http.StatusNotFound, map[string]any{"error": "No device found with given ID"}
			case c.refused:
				return http.StatusForbidden, map[string]any{"error": "Needs device:read"}
			}
			return http.StatusOK, c.keys
		},
		"/write/DeleteRecoveryKey": func(params map[string]any) (int, any) {
			if c.outside {
				return http.StatusForbidden, map[string]any{"error": "Permission denied: outside your managed groups"}
			}
			for i, key := range c.keys {
				if key.Id == params["id"] {
					c.keys = append(c.keys[:i], c.keys[i+1:]...)
					return http.StatusOK, key
				}
			}
			return http.StatusNotFound, map[string]any{"error": "No recovery key found with given ID"}
		},
	}
}

// recoveryKeyConfig is a recovery key configuration: its device, and
// `expires` in unix ms (negative: left out).
func recoveryKeyConfig(device string, expires int64) map[string]tftypes.Value {
	config := map[string]tftypes.Value{"device": tfString(device)}
	if expires >= 0 {
		config["expires"] = tftypes.NewValue(tftypes.Number, expires)
	}
	return config
}

// TestRecoveryKeyLifecycle runs a recovery key through Terraform's own
// checks (applyThroughServer: the applied state against the plan, then
// a refresh and a plan which must change nothing). The create sends the
// device and the expiry, and state keeps the private key Core returns
// once. The device's Periphery then uses the key, which is no change of
// the configuration: `consumed_at` reports it and nothing is planned.
// Nothing of a key changes in place: another device or expiry replaces
// it, while an expiry left out keeps the stored one.
func TestRecoveryKeyLifecycle(t *testing.T) {
	core := &recoveryKeyCore{}
	handlers := core.handlers()
	r := &recoveryKeyResource{}
	// 2027-01-01T00:00:00Z, with a millisecond remainder Core drops.
	const expires = int64(1798761600123)
	config := recoveryKeyConfig("dev_1", expires)
	applied := applyThroughServer[recoveryKeyModel](t, "cicada_recovery_key", r, nil, config, handlers)
	if keys := keysOf(core.created); keys != "device,expires" || core.created["device"] != "dev_1" ||
		core.created["expires"] != float64(expires) {
		t.Errorf("created with %v", core.created)
	}
	if applied.Id.ValueString() != "reckey_1" || applied.PrivateKey.ValueString() != "R_secret1_R" ||
		applied.PublicKey.ValueString() != "recovery-public-1" || applied.PostQuantum.ValueString() != "recovery-fingerprint-1" ||
		applied.Expires.ValueInt64() != expires ||
		applied.ExpiresAt.ValueString() != "2027-01-01T00:00:00Z" || !applied.ConsumedAt.IsNull() {
		t.Errorf("created: %+v", applied)
	}

	// The device's Periphery recovers with it.
	core.consume("reckey_1")
	refreshed, diags := refreshThroughServer(t, "cicada_recovery_key", r, applied, handlers)
	failOnErrors(t, "consumed: refresh", diags)
	if refreshed == nil || refreshed.ConsumedAt.ValueString() != "2026-01-02T00:00:00Z" ||
		refreshed.PrivateKey.ValueString() != "R_secret1_R" {
		t.Fatalf("consumed: %+v", refreshed)
	}
	for _, c := range []struct {
		name    string
		set     map[string]tftypes.Value
		replace string
	}{
		{"the configuration unchanged", config, ""},
		{"expires left out", recoveryKeyConfig("dev_1", -1), ""},
		{"another expiry", recoveryKeyConfig("dev_1", expires+60_000), "expires"},
		{"no expiry", recoveryKeyConfig("dev_1", 0), "expires"},
		{"another device", recoveryKeyConfig("dev_2", expires), "device"},
	} {
		plan := planResourceChange(t, "cicada_recovery_key", r, refreshed, c.set)
		if errs := out(plan); errs != "" {
			t.Errorf("%s: %s", c.name, errs)
			continue
		}
		if replace := strings.Join(plan.replace, ","); replace != c.replace {
			t.Errorf("%s: replaced for %q, want %q", c.name, replace, c.replace)
		}
		if changes := changedAttributes(*refreshed, plan.model); c.replace == "" && changes != "" {
			t.Errorf("%s: the plan changes %q", c.name, changes)
		}
	}

	// A replacement mints a new key: the used one is deleted.
	replaced := applyThroughServer[recoveryKeyModel](t, "cicada_recovery_key", r, nil, recoveryKeyConfig("dev_1", -1), handlers)
	if replaced.Id.ValueString() != "reckey_2" || replaced.PrivateKey.ValueString() != "R_secret2_R" ||
		core.created["expires"] != float64(0) || replaced.Expires.ValueInt64() != 0 || !replaced.ExpiresAt.IsNull() {
		t.Errorf("created without an expiry: %+v, sent %v", replaced, core.created)
	}
}

// TestRecoveryKeyRead checks a refresh finds the key among its device's
// recovery keys, and reads a key which is not there as gone (the next
// plan creates a new one): deleted by itself, or with its device. Any
// other failure of the listing is an error which keeps the state.
func TestRecoveryKeyRead(t *testing.T) {
	core := &recoveryKeyCore{keys: []client.RecoveryKey{
		{Id: "reckey_other", Device: "dev_1", PublicKey: "other", CreatedAt: testTime, UpdatedAt: testTime},
		{Id: "reckey_1", Device: "dev_1", PublicKey: "pub", CreatedAt: testTime, UpdatedAt: testTime},
	}}
	_, c := newFakeCore(t, core.handlers())
	r := &recoveryKeyResource{baseResource{client: c}}
	state := recoveryKeyModel{
		Id: types.StringValue("reckey_1"), Device: types.StringValue("dev_1"), PrivateKey: types.StringValue("R_secret_R"),
		PublicKey: types.StringValue("pub"), Expires: types.Int64Value(0), CreatedAt: types.StringValue(testTime),
	}
	read, kept, diags := runRead(t, r, state)
	if diags.HasError() || !kept || read.Id.ValueString() != "reckey_1" || read.PrivateKey.ValueString() != "R_secret_R" {
		t.Errorf("read: kept %v, %+v, %v", kept, read, diags)
	}

	core.refused = true
	if _, kept, diags := runRead(t, r, state); !kept || !errorsContain(diags, "Needs device:read") {
		t.Errorf("refused listing: kept %v, %v", kept, diags)
	}
	core.refused = false

	core.keys = core.keys[:1]
	if _, kept, diags := runRead(t, r, state); kept || diags.HasError() {
		t.Errorf("deleted key: kept %v, %v", kept, diags)
	}
	core.gone = true
	if _, kept, diags := runRead(t, r, state); kept || diags.HasError() {
		t.Errorf("deleted device: kept %v, %v", kept, diags)
	}
}

// TestRecoveryKeyImport checks the import id names the device and the
// key (Cicada lists recovery keys by device), any letter case of the
// key's id finding it, and that the imported key, whose private key
// nobody holds anymore, plans no change with its natural configuration.
func TestRecoveryKeyImport(t *testing.T) {
	ctx := context.Background()
	r := &recoveryKeyResource{}
	s := resourceSchemaOf(t, r)
	imported := func(id string) (recoveryKeyModel, bool) {
		res := resource.ImportStateResponse{State: tfsdk.State{Schema: s, Raw: tftypes.NewValue(s.Type().TerraformType(ctx), nil)}}
		r.ImportState(ctx, resource.ImportStateRequest{ID: id}, &res)
		var model recoveryKeyModel
		if res.Diagnostics.HasError() {
			return model, false
		}
		if diags := res.State.Get(ctx, &model); diags.HasError() {
			t.Fatal(diags)
		}
		return model, true
	}
	for _, id := range []string{"", "reckey_1", "dev_1/", "/reckey_1", "dev_1/reckey_1/more"} {
		if _, ok := imported(id); ok {
			t.Errorf("import id %q accepted", id)
		}
	}
	state, ok := imported("dev_1/RECKEY_1")
	if !ok || state.Device.ValueString() != "dev_1" || state.Id.ValueString() != "RECKEY_1" {
		t.Fatalf("import: %v, %+v", ok, state)
	}

	core := &recoveryKeyCore{keys: []client.RecoveryKey{{
		Id: "reckey_1", Device: "dev_1", PublicKey: "pub", ExpiresAt: ptr("2027-01-01T00:00:00Z"),
		CreatedAt: testTime, UpdatedAt: testTime,
	}}}
	refreshed, diags := refreshThroughServer(t, "cicada_recovery_key", r, state, core.handlers())
	failOnErrors(t, "import: refresh", diags)
	if refreshed == nil || refreshed.Id.ValueString() != "reckey_1" || !refreshed.PrivateKey.IsNull() ||
		refreshed.Expires.ValueInt64() != 1798761600000 {
		t.Fatalf("imported: %+v", refreshed)
	}
	plan := planResourceChange(t, "cicada_recovery_key", r, refreshed, recoveryKeyConfig("dev_1", -1))
	if changes := changedAttributes(*refreshed, plan.model); out(plan) != "" || changes != "" || len(plan.replace) > 0 {
		t.Errorf("imported: errors %q, the plan changes %q, replaces for %v", out(plan), changes, plan.replace)
	}
}

// TestRecoveryKeyDelete checks the destroy deletes the key by its id,
// one already gone (used up and removed, or deleted with its device)
// being no error. A delete Core refuses (the key's device outside the
// provider's `device:credential` groups) fails the destroy: the key
// still recovers its device, so it must not leave the state as gone.
func TestRecoveryKeyDelete(t *testing.T) {
	core := &recoveryKeyCore{keys: []client.RecoveryKey{{Id: "reckey_1", Device: "dev_1", CreatedAt: testTime, UpdatedAt: testTime}}}
	fake, c := newFakeCore(t, core.handlers())
	r := &recoveryKeyResource{baseResource{client: c}}
	state := stateOf(t, resourceSchemaOf(t, r), recoveryKeyModel{Id: types.StringValue("reckey_1"), Device: types.StringValue("dev_1")})
	core.outside = true
	refused := resource.DeleteResponse{State: state}
	r.Delete(context.Background(), resource.DeleteRequest{State: state}, &refused)
	if !errorsContain(refused.Diagnostics, "outside your managed groups") || len(core.keys) != 1 {
		t.Errorf("refused delete: %v, left %v", refused.Diagnostics, core.keys)
	}
	core.outside = false
	for _, step := range []string{"delete", "already gone"} {
		res := resource.DeleteResponse{State: state}
		r.Delete(context.Background(), resource.DeleteRequest{State: state}, &res)
		if res.Diagnostics.HasError() {
			t.Errorf("%s: %v", step, res.Diagnostics)
		}
	}
	if sent := fake.sent("/write/DeleteRecoveryKey"); sent["id"] != "reckey_1" || len(core.keys) != 0 {
		t.Errorf("deleted %v, left %v", sent, core.keys)
	}
}
