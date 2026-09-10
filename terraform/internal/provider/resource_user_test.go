package provider

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/moghtech/terraform-provider-cicada/internal/client"
)

// userSchema is the cicada_user schema, for building plan / state values.
func userSchema(ctx context.Context, t *testing.T) schema.Schema {
	t.Helper()
	var res resource.SchemaResponse
	newUserResource().Schema(ctx, resource.SchemaRequest{}, &res)
	if res.Diagnostics.HasError() {
		t.Fatal(res.Diagnostics)
	}
	return res.Schema
}

// userValue fills a model an update can be planned from.
func userValue(ctx context.Context, t *testing.T, username string, admin, superAdmin bool) userModel {
	t.Helper()
	var diags diag.Diagnostics
	m := userModel{
		Id:            types.StringValue("user_1"),
		Username:      types.StringValue(username),
		Password:      types.StringNull(),
		Avatar:        types.StringValue(""),
		Enabled:       types.BoolValue(true),
		Groups:        stringSetValue(ctx, []string{"ops"}, &diags),
		Admin:         types.BoolValue(admin),
		SuperAdmin:    types.BoolValue(superAdmin),
		CidrWhitelist: stringSetValue(ctx, []string{"10.0.0.0/8"}, &diags),
		CreatedAt:     types.StringValue("2026-01-01T00:00:00Z"),
		UpdatedAt:     types.StringValue("2026-01-01T00:00:00Z"),
	}
	if diags.HasError() {
		t.Fatal(diags)
	}
	return m
}

// TestUserUpdateElevation checks that Update only sends the
// super-admin-only `admin` / `super_admin` fields when the elevation
// actually changes: Core 403s a caller that is not a super admin when
// either is present, even carrying the value the user already has.
func TestUserUpdateElevation(t *testing.T) {
	ctx := context.Background()
	s := userSchema(ctx, t)

	// The fake Core keeps the user's elevation, so a body that omits
	// `admin` reads back as the unchanged value.
	stored := client.User{
		Id: "user_1", Username: "alice", Enabled: true,
		Groups: []string{"ops"}, Admin: true, SuperAdmin: false,
		CidrWhitelist: []string{"10.0.0.0/8"},
		CreatedAt:     "2026-01-01T00:00:00Z", UpdatedAt: "2026-01-02T00:00:00Z",
	}
	var body map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/write/UpdateUser" {
			t.Errorf("unexpected request path %s", r.URL.Path)
		}
		body = nil
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
		}
		if name, ok := body["username"].(string); ok {
			stored.Username = name
		}
		if admin, ok := body["admin"].(bool); ok {
			stored.Admin = admin
		}
		if superAdmin, ok := body["super_admin"].(bool); ok {
			stored.SuperAdmin = superAdmin
		}
		_ = json.NewEncoder(w).Encode(stored)
	}))
	defer srv.Close()

	c, err := client.New(client.Config{Address: srv.URL, ApiKey: "key", ApiSecret: "secret"})
	if err != nil {
		t.Fatal(err)
	}
	r := &userResource{baseResource{client: c}}

	update := func(t *testing.T, prior, planned userModel) userModel {
		t.Helper()
		state := tfsdk.State{Schema: s}
		if diags := state.Set(ctx, &prior); diags.HasError() {
			t.Fatal(diags)
		}
		plan := tfsdk.Plan{Schema: s}
		if diags := plan.Set(ctx, &planned); diags.HasError() {
			t.Fatal(diags)
		}
		res := resource.UpdateResponse{State: tfsdk.State{Schema: s}}
		r.Update(ctx, resource.UpdateRequest{Plan: plan, State: state}, &res)
		if res.Diagnostics.HasError() {
			t.Fatal(res.Diagnostics)
		}
		var out userModel
		if diags := res.State.Get(ctx, &out); diags.HasError() {
			t.Fatal(diags)
		}
		return out
	}

	// A rename leaves both flags out: an admin (non super admin) api
	// key must be able to run it.
	prior := userValue(ctx, t, "alice", true, false)
	out := update(t, prior, userValue(ctx, t, "alice2", true, false))
	if _, ok := body["admin"]; ok {
		t.Errorf("unchanged admin was sent: %v", body)
	}
	if _, ok := body["super_admin"]; ok {
		t.Errorf("unchanged super_admin was sent: %v", body)
	}
	if body["username"] != "alice2" {
		t.Errorf("username not sent: %v", body)
	}
	if !out.Admin.ValueBool() || out.SuperAdmin.ValueBool() {
		t.Errorf("elevation lost: admin=%v super_admin=%v", out.Admin, out.SuperAdmin)
	}

	// A real elevation change sends only the flag that changed.
	prior = userValue(ctx, t, "alice2", true, false)
	out = update(t, prior, userValue(ctx, t, "alice2", true, true))
	if _, ok := body["admin"]; ok {
		t.Errorf("unchanged admin was sent: %v", body)
	}
	if body["super_admin"] != true {
		t.Errorf("changed super_admin not sent: %v", body)
	}
	if !out.SuperAdmin.ValueBool() {
		t.Errorf("super_admin not applied: %v", out.SuperAdmin)
	}

	// A demotion sends `false`, not an omission.
	prior = userValue(ctx, t, "alice2", true, true)
	out = update(t, prior, userValue(ctx, t, "alice2", false, true))
	if body["admin"] != false {
		t.Errorf("demotion not sent: %v", body)
	}
	if _, ok := body["super_admin"]; ok {
		t.Errorf("unchanged super_admin was sent: %v", body)
	}
	if out.Admin.ValueBool() {
		t.Errorf("demotion not applied: %v", out.Admin)
	}
}

// TestUserCreateElevation checks that Create still sends both flags:
// creating an admin needs a super-admin caller anyway, and the server
// defaults them when they are absent.
func TestUserCreateElevation(t *testing.T) {
	ctx := context.Background()
	s := userSchema(ctx, t)

	var body map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&body)
		_ = json.NewEncoder(w).Encode(client.User{
			Id: "user_1", Username: "alice", Enabled: true, Admin: true,
			Groups: []string{"ops"}, CidrWhitelist: []string{"10.0.0.0/8"},
			CreatedAt: "2026-01-01T00:00:00Z", UpdatedAt: "2026-01-01T00:00:00Z",
		})
	}))
	defer srv.Close()

	c, err := client.New(client.Config{Address: srv.URL, ApiKey: "key", ApiSecret: "secret"})
	if err != nil {
		t.Fatal(err)
	}
	r := &userResource{baseResource{client: c}}

	planned := userValue(ctx, t, "alice", true, false)
	planned.Id = types.StringUnknown()
	plan := tfsdk.Plan{Schema: s}
	if diags := plan.Set(ctx, &planned); diags.HasError() {
		t.Fatal(diags)
	}
	res := resource.CreateResponse{State: tfsdk.State{Schema: s}}
	r.Create(ctx, resource.CreateRequest{Plan: plan}, &res)
	if res.Diagnostics.HasError() {
		t.Fatal(res.Diagnostics)
	}
	if body["admin"] != true || body["super_admin"] != false {
		t.Errorf("create must send both elevation flags: %v", body)
	}
}
