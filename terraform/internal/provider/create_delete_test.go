package provider

import (
	"context"
	"net/http"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

// TestOnboardingKeyCreate checks the create of an onboarding key whose
// private key Cicada generates: the body leaves `private_key` and
// `expires` (both omitted, planned unknown) to Core, and the generated
// key — returned this once — lands in state with the known expiry.
// TestOnboardingKeyBoundCreate checks a key bound to a trusted issuer
// rule is created without a key pair: the ids go, `private_key` does
// not, and the empty key Core answers lands in state.
func TestOnboardingKeyBoundCreate(t *testing.T) {
	fake, c := newFakeCore(t, map[string]fakeHandler{
		"/write/CreateOnboardingKey": respond(map[string]any{
			"private_key": "",
			"created": map[string]any{
				"id": "onbkey_2", "name": "pods", "public_key": "", "issuer_id": "k8s", "rule_id": "periphery", "enabled": true,
				"groups": []string{"app-servers"}, "cidr_whitelist": []string{}, "device_key_max_age_secs": 0,
				"device_delete_after_disconnect_secs": 900, "created_at": testTime, "updated_at": testTime,
			},
		}),
	})
	planned := onboardingKeyModel{
		Id: types.StringUnknown(), Name: types.StringValue("pods"), PrivateKey: types.StringUnknown(),
		PublicKey: types.StringUnknown(), Enabled: types.BoolValue(true), Expires: types.Int64Unknown(),
		ExpiresAt: types.StringUnknown(), Groups: mustSet(t, "app-servers"), CidrWhitelist: mustSet(t),
		DeviceKeyMaxAgeSecs: types.Int64Value(0), DeviceDeleteAfterDisconnectSecs: types.Int64Value(900),
		IssuerId: types.StringValue("k8s"), RuleId: types.StringValue("periphery"),
		CreatedAt: types.StringUnknown(), UpdatedAt: types.StringUnknown(),
	}
	out, stored, diags := runCreate(t, &onboardingKeyResource{baseResource{client: c}}, planned)
	if diags.HasError() || !stored {
		t.Fatalf("create: stored=%v diags=%v", stored, diags)
	}
	body := fake.sent("/write/CreateOnboardingKey")
	if keys := keysOf(body); keys != "cidr_whitelist,device_delete_after_disconnect_secs,device_key_max_age_secs,enabled,expires,groups,issuer_id,name,rule_id" {
		t.Errorf("body keys %s", keys)
	}
	if body["issuer_id"] != "k8s" || body["rule_id"] != "periphery" || body["device_delete_after_disconnect_secs"] != float64(900) {
		t.Errorf("body %v", body)
	}
	if out.PrivateKey.ValueString() != "" || out.PublicKey.ValueString() != "" || out.IssuerId.ValueString() != "k8s" ||
		out.RuleId.ValueString() != "periphery" || out.DeviceDeleteAfterDisconnectSecs.ValueInt64() != 900 {
		t.Errorf("state %+v", out)
	}
}

func TestOnboardingKeyCreate(t *testing.T) {
	fake, c := newFakeCore(t, map[string]fakeHandler{
		"/write/CreateOnboardingKey": respond(map[string]any{
			"private_key": "O_generated_O",
			"created": map[string]any{
				"id": "onbkey_1", "name": "app", "public_key": "pub", "enabled": true, "groups": []string{"app-servers"},
				"cidr_whitelist": []string{}, "device_key_max_age_secs": 0, "created_at": testTime, "updated_at": testTime,
			},
		}),
	})
	planned := onboardingKeyModel{
		Id: types.StringUnknown(), Name: types.StringValue("app"), PrivateKey: types.StringUnknown(),
		PublicKey: types.StringUnknown(), Enabled: types.BoolValue(true), Expires: types.Int64Unknown(),
		ExpiresAt: types.StringUnknown(), Groups: mustSet(t, "app-servers"), CidrWhitelist: mustSet(t),
		DeviceKeyMaxAgeSecs: types.Int64Value(0), CreatedAt: types.StringUnknown(), UpdatedAt: types.StringUnknown(),
	}
	out, stored, diags := runCreate(t, &onboardingKeyResource{baseResource{client: c}}, planned)
	if diags.HasError() || !stored {
		t.Fatalf("create: stored=%v diags=%v", stored, diags)
	}
	body := fake.sent("/write/CreateOnboardingKey")
	if keys := keysOf(body); keys != "cidr_whitelist,device_delete_after_disconnect_secs,device_key_max_age_secs,enabled,expires,groups,name,private_key" {
		t.Errorf("body keys %s", keys)
	}
	if body["private_key"] != nil || body["expires"] != float64(0) {
		t.Errorf("private_key %v, expires %v: want Core's defaults", body["private_key"], body["expires"])
	}
	if out.PrivateKey.ValueString() != "O_generated_O" || out.Expires.IsUnknown() || out.Expires.ValueInt64() != 0 ||
		!out.ExpiresAt.IsNull() || out.Id.ValueString() != "onbkey_1" {
		t.Errorf("state %+v", out)
	}
}

// TestDeleteHelpers checks the shared deletes: a record already gone
// (404) is no error, any other failure is reported.
func TestDeleteHelpers(t *testing.T) {
	status := http.StatusNotFound
	answer := func(map[string]any) (int, any) {
		if status == http.StatusOK {
			return status, nil
		}
		return status, map[string]any{"error": "nope"}
	}
	_, c := newFakeCore(t, map[string]fakeHandler{
		"/write/DeletePolicy":              answer,
		"/auth/manage/DeleteTrustedIssuer": answer,
	})
	ctx := context.Background()
	for _, c2 := range []struct {
		status int
		fails  bool
	}{{http.StatusOK, false}, {http.StatusNotFound, false}, {http.StatusConflict, true}, {http.StatusInternalServerError, true}} {
		status = c2.status
		var diags diag.Diagnostics
		deleteEntity(ctx, c, "DeletePolicy", "policy_1", "policy", &diags)
		if diags.HasError() != c2.fails || (c2.fails && !errorsContain(diags, "Failed to delete policy")) {
			t.Errorf("deleteEntity %d: %v", c2.status, diags)
		}
		diags = nil
		deleteManaged(ctx, c, "DeleteTrustedIssuer", "aaaa", "trusted issuer", &diags)
		if diags.HasError() != c2.fails || (c2.fails && !errorsContain(diags, "Failed to delete trusted issuer")) {
			t.Errorf("deleteManaged %d: %v", c2.status, diags)
		}
	}
}
