package provider

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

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

// TestUserCreateElevation checks that Create sends both flags, `false`
// (their default) included: Core refuses only a granted flag from a
// caller who is not a super admin, so an admin key still creates
// plain users.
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

// TestUserPasswordPlan checks the password rule of the auth api
// (8 characters up to 72 bytes, the byte limit new with
// mogh_auth_server 5) is applied at plan time whenever the apply
// sends CreateUser, a replacement included (it would delete the user
// before failing), and never to a user the plan keeps: a password
// stored before the limit still logs in.
func TestUserPasswordPlan(t *testing.T) {
	ctx := context.Background()
	s := userSchema(ctx, t)
	long := strings.Repeat("a", 73)
	cjk := strings.Repeat("密", 25) // 25 characters, 75 bytes

	existing := userValue(ctx, t, "alice", false, false)
	withPassword := func(m userModel, password types.String) userModel {
		m.Password = password
		return m
	}
	creating := func(password types.String) userModel {
		m := withPassword(existing, password)
		m.Id, m.CreatedAt, m.UpdatedAt = types.StringUnknown(), types.StringUnknown(), types.StringUnknown()
		return m
	}
	nullState := tfsdk.State{Schema: s, Raw: tftypes.NewValue(s.Type().TerraformType(ctx), nil)}

	cases := []struct {
		name  string
		state tfsdk.State
		plan  tfsdk.Plan
		ok    bool
	}{
		{"create, 72 bytes", nullState, planOf(t, s, creating(types.StringValue(strings.Repeat("a", 72)))), true},
		{"create, 73 bytes", nullState, planOf(t, s, creating(types.StringValue(long))), false},
		{"create, 25 characters of 3 bytes", nullState, planOf(t, s, creating(types.StringValue(cjk))), false},
		{"create, 7 characters", nullState, planOf(t, s, creating(types.StringValue("short12"))), false},
		{"create, trailing newline", nullState, planOf(t, s, creating(types.StringValue("abcdefgh\n"))), false},
		{"create, tab inside", nullState, planOf(t, s, creating(types.StringValue("abc\tdefgh"))), false},
		{"create, no password", nullState, planOf(t, s, creating(types.StringNull())), true},
		{"create, empty password (none)", nullState, planOf(t, s, creating(types.StringValue(""))), true},
		{"create, unknown password", nullState, planOf(t, s, creating(types.StringUnknown())), true},
		{"kept user, long password stored before the limit", stateOf(t, s, withPassword(existing, types.StringValue(long))),
			planOf(t, s, withPassword(existing, types.StringValue(long))), true},
		{"kept user, long password removed from the config", stateOf(t, s, withPassword(existing, types.StringValue(long))),
			planOf(t, s, existing), true},
		{"password replaced by a long one", stateOf(t, s, withPassword(existing, types.StringValue("deployerpass123"))),
			planOf(t, s, withPassword(existing, types.StringValue(long))), false},
		{"avatar replaces a user with a long password", stateOf(t, s, withPassword(existing, types.StringValue(long))),
			planOf(t, s, func() userModel {
				m := withPassword(existing, types.StringValue(long))
				m.Avatar = types.StringValue("https://example.com/a.png")
				return m
			}()), false},
		{"imported user (no password in state), long password configured", stateOf(t, s, existing),
			planOf(t, s, withPassword(existing, types.StringValue(long))), false},
		{"destroy", stateOf(t, s, withPassword(existing, types.StringValue(long))),
			tfsdk.Plan{Schema: s, Raw: tftypes.NewValue(s.Type().TerraformType(ctx), nil)}, true},
	}
	for _, c := range cases {
		res := resource.ModifyPlanResponse{Plan: c.plan}
		(&userResource{}).ModifyPlan(ctx, resource.ModifyPlanRequest{State: c.state, Plan: c.plan}, &res)
		if res.Diagnostics.HasError() == c.ok {
			t.Errorf("%s: diagnostics = %v, want ok = %v", c.name, res.Diagnostics, c.ok)
		}
	}
}

// TestUserReplaceAttributes keeps userCreatePlanned in step with the
// schema: `password` and `avatar` are the attributes whose configured
// change replaces the user, and `password_wo_version` the one whose move
// from one version to another does (passwordVersionReplaces). None may
// use RequiresReplace, which also replaces (so deletes) the user when
// the attribute is removed from the configuration.
func TestUserReplaceAttributes(t *testing.T) {
	ctx := context.Background()
	ifConfigured := stringplanmodifier.RequiresReplaceIfConfigured().Description(ctx)
	unconditional := stringplanmodifier.RequiresReplace().Description(ctx)
	var found []string
	for name, attribute := range userSchema(ctx, t).Attributes {
		var descriptions []string
		switch a := attribute.(type) {
		case schema.StringAttribute:
			for _, m := range a.PlanModifiers {
				descriptions = append(descriptions, m.Description(ctx))
			}
		case schema.Int64Attribute:
			for _, m := range a.PlanModifiers {
				descriptions = append(descriptions, m.Description(ctx))
			}
		case schema.BoolAttribute:
			for _, m := range a.PlanModifiers {
				descriptions = append(descriptions, m.Description(ctx))
			}
		case schema.SetAttribute:
			for _, m := range a.PlanModifiers {
				descriptions = append(descriptions, m.Description(ctx))
			}
		default:
			t.Fatalf("attribute %s: add its type here", name)
		}
		for _, d := range descriptions {
			switch d {
			case ifConfigured, passwordVersionReplacesDescription:
				found = append(found, name)
			case unconditional:
				t.Errorf("attribute %s: RequiresReplace replaces the user when the attribute is removed from the "+
					"config; use RequiresReplaceIfConfigured", name)
			}
		}
	}
	sort.Strings(found)
	if strings.Join(found, ",") != "avatar,password,password_wo_version" {
		t.Fatalf("attributes replacing a user: %v; update userCreatePlanned", found)
	}
}

// TestUserImportRefusesWorkloadUsers checks the user of a workload
// identity rule can't be imported: its groups, admin flag and enabled
// state follow the rule (Core refuses edits of them on the user), and
// the rule creates and deletes it. Other users, and ids the lookup
// doesn't find, import as before (the refresh reports a missing one).
func TestUserImportRefusesWorkloadUsers(t *testing.T) {
	ctx := context.Background()
	users := map[string]client.User{
		"user_local": {Id: "user_local", Username: "alice", Enabled: true},
		"user_ci": {Id: "user_ci", Username: "workload-deploy", Enabled: true,
			Workload: &client.UserWorkload{IssuerId: "abc", RuleId: "rule_deploy"}},
	}
	_, c := newFakeCore(t, map[string]fakeHandler{
		"/read/GetUser": func(params map[string]any) (int, any) {
			if user, ok := users[params["id"].(string)]; ok {
				return http.StatusOK, user
			}
			return http.StatusNotFound, map[string]any{"error": "not found"}
		},
	})
	r := &userResource{baseResource{client: c}}
	s := resourceSchemaOf(t, r)
	importID := func(id string) (types.String, diag.Diagnostics) {
		t.Helper()
		res := resource.ImportStateResponse{State: tfsdk.State{Schema: s, Raw: tftypes.NewValue(s.Type().TerraformType(ctx), nil)}}
		r.ImportState(ctx, resource.ImportStateRequest{ID: id}, &res)
		var imported types.String
		if !res.State.Raw.IsNull() {
			if diags := res.State.GetAttribute(ctx, path.Root("id"), &imported); diags.HasError() {
				t.Fatal(diags)
			}
		}
		return imported, res.Diagnostics
	}

	imported, diags := importID("user_ci")
	if !errorsContain(diags, "Cannot import a workload user") || !errorsContain(diags, "rule_deploy") || !imported.IsNull() {
		t.Fatalf("workload user: imported %v, %v", imported, diags)
	}
	for _, id := range []string{"user_local", "user_gone"} {
		imported, diags = importID(id)
		if diags.HasError() || imported.ValueString() != id {
			t.Fatalf("%s: imported %v, %v", id, imported, diags)
		}
	}
}

// TestImportedUserAvatarPlan checks an imported user (whose `avatar`
// an external sign up recorded) plans no replacement with the natural
// config, which leaves out the attribute it cannot change: an omitted
// `avatar` keeps the stored one, and only a configured different value
// replaces the user.
func TestImportedUserAvatarPlan(t *testing.T) {
	imported := withNullCollections(userModel{
		Id: types.StringValue("user_1"), Username: types.StringValue("octo"), Avatar: types.StringValue("https://a"),
		Enabled: types.BoolValue(true), Groups: mustSet(t), Admin: types.BoolValue(false), SuperAdmin: types.BoolValue(false),
		CidrWhitelist: mustSet(t), CreatedAt: types.StringValue(testTime), UpdatedAt: types.StringValue(testTime),
	})
	for _, c := range []struct {
		name    string
		set     map[string]tftypes.Value
		replace string
	}{
		{"avatar omitted", map[string]tftypes.Value{"username": tfString("octo")}, ""},
		{"avatar omitted, renamed", map[string]tftypes.Value{"username": tfString("octocat")}, ""},
		{"same avatar", map[string]tftypes.Value{"username": tfString("octo"), "avatar": tfString("https://a")}, ""},
		{"another avatar", map[string]tftypes.Value{"username": tfString("octo"), "avatar": tfString("https://b")}, "avatar"},
	} {
		out := planResourceChange(t, "cicada_user", &userResource{}, &imported, c.set)
		if errs := out.errors(); len(errs) > 0 {
			t.Errorf("%s: %v", c.name, errs)
			continue
		}
		if replace := strings.Join(out.replace, ","); replace != c.replace {
			t.Errorf("%s: replaced for %q, want %q", c.name, replace, c.replace)
		}
		if c.replace == "" && out.model.Avatar.ValueString() != "https://a" {
			t.Errorf("%s: planned avatar %v", c.name, out.model.Avatar)
		}
	}
	// A new user without one plans none (the record says "").
	out := planResourceChange[userModel](t, "cicada_user", &userResource{}, nil, map[string]tftypes.Value{"username": tfString("new")})
	if errs := out.errors(); len(errs) > 0 {
		t.Errorf("create: %v", errs)
	}
}

// TestUserSelfUpdateFlags checks a change to the provider's own user's
// `enabled` / `admin` / `super_admin`, which Core drops from a user's
// update of itself (the rest applies), fails with an error saying so,
// recording what Core stored, instead of Terraform's "inconsistent
// result after apply".
func TestUserSelfUpdateFlags(t *testing.T) {
	self := client.User{
		Id: "user_1", Username: "terraform", Enabled: true, Admin: true, SuperAdmin: true,
		CreatedAt: testTime, UpdatedAt: testTime,
	}
	fake, c := newFakeCore(t, map[string]fakeHandler{
		// Core: the flags dropped, the rest applied.
		"/write/UpdateUser": func(params map[string]any) (int, any) {
			stored := self
			if name, ok := params["username"].(string); ok {
				stored.Username = name
			}
			return http.StatusOK, stored
		},
	})
	r := &userResource{baseResource{client: c}}
	prior := withNullCollections(userModel{
		Id: types.StringValue("user_1"), Username: types.StringValue("terraform"), Avatar: types.StringValue(""),
		Enabled: types.BoolValue(true), Groups: mustSet(t), Admin: types.BoolValue(true), SuperAdmin: types.BoolValue(true),
		CidrWhitelist: mustSet(t), CreatedAt: types.StringValue(testTime), UpdatedAt: types.StringValue(testTime),
	})
	for _, c := range []struct {
		name   string
		change func(*userModel)
		says   string
	}{
		{"disable", func(m *userModel) { m.Enabled = types.BoolValue(false) }, "`enabled`"},
		{"demote", func(m *userModel) { m.Admin = types.BoolValue(false) }, "`admin`"},
		{"drop super admin", func(m *userModel) { m.SuperAdmin = types.BoolValue(false) }, "`super_admin`"},
	} {
		fake.reset()
		planned := prior
		planned.Username = types.StringValue("terraform-2")
		c.change(&planned)
		out, diags := runUpdate(t, r, prior, planned)
		if !errorsContain(diags, "its own") || !errorsContain(diags, c.says) {
			t.Errorf("%s: diagnostics %v", c.name, diags)
		}
		// State records what Core stored: the rename, not the flag.
		if out.Username.ValueString() != "terraform-2" || !out.Enabled.ValueBool() || !out.Admin.ValueBool() || !out.SuperAdmin.ValueBool() {
			t.Errorf("%s: state %+v", c.name, out)
		}
	}
	// Another user's flags apply as sent: no error.
	fake.reset()
	planned := prior
	planned.Username = types.StringValue("terraform")
	if _, diags := runUpdate(t, r, prior, planned); diags.HasError() {
		t.Errorf("unchanged flags: %v", diags)
	}
}

// TestUserElevationDefaultsToFalse checks `admin` / `super_admin`
// default to false: removed from the configuration they plan a
// demotion (`admin: true → false`), an imported admin user's included
// (the import reads the stored flags back), while a user holding
// neither plans no change and a configured `true` keeps the flag.
func TestUserElevationDefaultsToFalse(t *testing.T) {
	str := types.StringValue
	user := func(admin, superAdmin bool) userModel {
		return withNullCollections(userModel{
			Id: str("user_1"), Username: str("alice"), Avatar: str(""), Enabled: types.BoolValue(true), Groups: mustSet(t),
			Admin: types.BoolValue(admin), SuperAdmin: types.BoolValue(superAdmin), CidrWhitelist: mustSet(t),
			CreatedAt: str(testTime), UpdatedAt: str(testTime),
		})
	}
	for _, c := range []struct {
		name              string
		prior             userModel
		set               map[string]tftypes.Value
		admin, superAdmin bool
		changes           bool
	}{
		{"admin removed", user(true, false), map[string]tftypes.Value{"username": tfString("alice")}, false, false, true},
		{"imported super admin, flags omitted", user(true, true), map[string]tftypes.Value{"username": tfString("alice")}, false, false, true},
		{"super_admin removed", user(true, true), map[string]tftypes.Value{"username": tfString("alice"), "admin": tfBool(true)}, true, false, true},
		{"admin kept", user(true, false), map[string]tftypes.Value{"username": tfString("alice"), "admin": tfBool(true)}, true, false, false},
		{"plain user, flags omitted", user(false, false), map[string]tftypes.Value{"username": tfString("alice")}, false, false, false},
	} {
		prior := c.prior
		out := planResourceChange(t, "cicada_user", &userResource{}, &prior, c.set)
		if errs := out.errors(); len(errs) > 0 {
			t.Errorf("%s: %v", c.name, errs)
			continue
		}
		if len(out.replace) > 0 {
			t.Errorf("%s: replaced for %v", c.name, out.replace)
		}
		if out.model.Admin.IsUnknown() || out.model.Admin.ValueBool() != c.admin ||
			out.model.SuperAdmin.IsUnknown() || out.model.SuperAdmin.ValueBool() != c.superAdmin {
			t.Errorf("%s: planned admin=%v super_admin=%v, want %v / %v", c.name, out.model.Admin, out.model.SuperAdmin,
				c.admin, c.superAdmin)
		}
		// An update bumps `updated_at`: unknown exactly when the
		// plan changes the user.
		if out.model.UpdatedAt.IsUnknown() != c.changes {
			t.Errorf("%s: planned updated_at %v, want a change = %v", c.name, out.model.UpdatedAt, c.changes)
		}
	}
	// A new user without the flags plans both false, known.
	out := planResourceChange[userModel](t, "cicada_user", &userResource{}, nil, map[string]tftypes.Value{"username": tfString("new")})
	if errs := out.errors(); len(errs) > 0 {
		t.Fatalf("create: %v", errs)
	}
	if out.model.Admin != types.BoolValue(false) || out.model.SuperAdmin != types.BoolValue(false) {
		t.Errorf("create: planned admin=%v super_admin=%v, want false / false", out.model.Admin, out.model.SuperAdmin)
	}
}

// TestUserPasswordRemovalKeepsTheUser checks dropping `password` from
// the configuration (eg. once people set their own, or to keep it out
// of state) never replaces the user: a replacement deletes the account
// with its api keys, signing keys, tokens, 2FA enrollment and external
// logins. It plans an in-place update which drops the password from
// state and sends none (UpdateUser takes no password: the stored one
// stays), while a configured different password still replaces the
// user.
func TestUserPasswordRemovalKeepsTheUser(t *testing.T) {
	str := types.StringValue
	prior := withNullCollections(userModel{
		Id: str("user_1"), Username: str("alice"), Password: str("initial-password"), Avatar: str(""),
		Enabled: types.BoolValue(true), Groups: mustSet(t), Admin: types.BoolValue(false), SuperAdmin: types.BoolValue(false),
		CidrWhitelist: mustSet(t), CreatedAt: str(testTime), UpdatedAt: str(testTime),
	})
	for _, c := range []struct {
		name     string
		set      map[string]tftypes.Value
		replace  string
		password types.String
		changes  bool
	}{
		{"password kept", map[string]tftypes.Value{"username": tfString("alice"), "password": tfString("initial-password")},
			"", str("initial-password"), false},
		{"password removed", map[string]tftypes.Value{"username": tfString("alice")}, "", types.StringNull(), true},
		{"password changed", map[string]tftypes.Value{"username": tfString("alice"), "password": tfString("another-password")},
			"password", str("another-password"), true},
	} {
		out := planResourceChange(t, "cicada_user", &userResource{}, &prior, c.set)
		if errs := out.errors(); len(errs) > 0 {
			t.Errorf("%s: %v", c.name, errs)
			continue
		}
		if replace := strings.Join(out.replace, ","); replace != c.replace {
			t.Errorf("%s: replaced for %q, want %q", c.name, replace, c.replace)
		}
		if !out.model.Password.Equal(c.password) {
			t.Errorf("%s: planned password %v, want %v", c.name, out.model.Password, c.password)
		}
		if out.model.UpdatedAt.IsUnknown() != c.changes {
			t.Errorf("%s: planned updated_at %v, want a change = %v", c.name, out.model.UpdatedAt, c.changes)
		}
	}

	// Applying the removal: the update sends no password and state no
	// longer holds it.
	fake, c := newFakeCore(t, map[string]fakeHandler{
		"/write/UpdateUser": respond(client.User{
			Id: "user_1", Username: "alice", Enabled: true, CreatedAt: testTime, UpdatedAt: testTime,
		}),
	})
	planned := prior
	planned.Password, planned.UpdatedAt = types.StringNull(), types.StringUnknown()
	out, diags := runUpdate(t, &userResource{baseResource{client: c}}, prior, planned)
	if diags.HasError() {
		t.Fatal(diags)
	}
	if keys := keysOf(fake.sent("/write/UpdateUser")); keys != "cidr_whitelist,enabled,groups,id,username" {
		t.Errorf("update body keys %s", keys)
	}
	if !out.Password.IsNull() || out.Id.ValueString() != "user_1" {
		t.Errorf("state after the removal: password=%v id=%v", out.Password, out.Id)
	}
}
