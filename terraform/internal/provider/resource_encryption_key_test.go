package provider

import (
	"context"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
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
