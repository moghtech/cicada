package provider

import (
	"net/http"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	"github.com/moghtech/terraform-provider-cicada/internal/client"
)

// onboardingKeyCore is a fake Core holding one onboarding key:
// CreateOnboardingKey generates it enrolled for post-quantum
// signatures (Core derives the fingerprint from the private key it
// makes), GetOnboardingKey answers it, and UpdateOnboardingKey stores
// its settings, never its keys.
type onboardingKeyCore struct {
	key client.OnboardingKey
}

func (c *onboardingKeyCore) handlers() map[string]fakeHandler {
	settings := func(params map[string]any) {
		c.key.Name, _ = params["name"].(string)
		c.key.Enabled, _ = params["enabled"].(bool)
		c.key.Groups = sentStrings(params["groups"])
		c.key.CidrWhitelist = sentStrings(params["cidr_whitelist"])
	}
	return map[string]fakeHandler{
		"/write/CreateOnboardingKey": func(params map[string]any) (int, any) {
			c.key = client.OnboardingKey{
				Id: "onbkey_1", PublicKey: keyA, PostQuantum: ptr(fpA), CreatedAt: testTime, UpdatedAt: testTime,
			}
			settings(params)
			return http.StatusOK, client.CreateOnboardingKeyResponse{PrivateKey: "O_generated_O", Created: c.key}
		},
		"/read/GetOnboardingKey": func(map[string]any) (int, any) { return http.StatusOK, c.key },
		"/write/UpdateOnboardingKey": func(params map[string]any) (int, any) {
			settings(params)
			return http.StatusOK, c.key
		},
	}
}

// TestOnboardingKeyPostQuantum runs an onboarding key through
// Terraform's own checks (applyThroughServer): `post_quantum` is the
// fingerprint Core enrolled the key with at creation, which no refresh
// or plan changes. A key from before post-quantum signatures is not
// enrolled (null) until its first onboarding request signed with both
// keys: an update which meets that enrollment keeps the planned null,
// which the next refresh replaces without planning a change. The data
// source reports the same.
func TestOnboardingKeyPostQuantum(t *testing.T) {
	core := &onboardingKeyCore{}
	handlers := core.handlers()
	r := &onboardingKeyResource{}
	config := map[string]tftypes.Value{"name": tfString("app")}
	applied := applyThroughServer[onboardingKeyModel](t, "cicada_onboarding_key", r, nil, config, handlers)
	if applied.PublicKey.ValueString() != keyA || applied.PostQuantum.ValueString() != fpA {
		t.Fatalf("created: public_key %v, post_quantum %v", applied.PublicKey, applied.PostQuantum)
	}

	// A key created before Core took post-quantum signatures.
	core.key.PostQuantum = nil
	refreshed, diags := refreshThroughServer(t, "cicada_onboarding_key", r, applied, handlers)
	failOnErrors(t, "not enrolled: refresh", diags)
	if refreshed == nil || !refreshed.PostQuantum.IsNull() {
		t.Fatalf("not enrolled: %+v", refreshed)
	}
	// Its first request signed with both keys enrolls it, between the
	// refresh and an apply renaming it: the applied state is the plan's.
	core.key.PostQuantum = ptr(fpA)
	config["name"] = tfString("renamed")
	applied = applyThroughServer(t, "cicada_onboarding_key", r, refreshed, config, handlers)
	if applied.Name.ValueString() != "renamed" || !applied.PostQuantum.IsNull() {
		t.Errorf("renamed: name %v, post_quantum %v", applied.Name, applied.PostQuantum)
	}
	refreshed, diags = refreshThroughServer(t, "cicada_onboarding_key", r, applied, handlers)
	failOnErrors(t, "enrolled: refresh", diags)
	if refreshed == nil || refreshed.PostQuantum.ValueString() != fpA || refreshed.PrivateKey.ValueString() != "O_generated_O" {
		t.Fatalf("enrolled: %+v", refreshed)
	}
	plan := planResourceChange(t, "cicada_onboarding_key", r, refreshed, config)
	if changes := changedAttributes(*refreshed, plan.model); out(plan) != "" || changes != "" {
		t.Errorf("enrolled: errors %q, the plan changes %q", out(plan), changes)
	}

	_, c := newFakeCore(t, handlers)
	state, dsDiags := runDataSource(t, &onboardingKeyDataSource{baseDataSource{client: c}},
		map[string]tftypes.Value{"id": tfString("onbkey_1")})
	if dsDiags.HasError() {
		t.Fatal(dsDiags)
	}
	var postQuantum types.String
	attributeAt(t, state, "post_quantum", &postQuantum)
	if postQuantum.ValueString() != fpA {
		t.Errorf("data source: post_quantum %v", postQuantum)
	}
	core.key.PostQuantum = nil
	state, dsDiags = runDataSource(t, &onboardingKeyDataSource{baseDataSource{client: c}},
		map[string]tftypes.Value{"id": tfString("onbkey_1")})
	if dsDiags.HasError() {
		t.Fatal(dsDiags)
	}
	attributeAt(t, state, "post_quantum", &postQuantum)
	if !postQuantum.IsNull() {
		t.Errorf("data source, not enrolled: post_quantum %v", postQuantum)
	}
}
