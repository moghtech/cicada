package provider

import (
	"context"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/providerserver"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	"github.com/moghtech/terraform-provider-cicada/internal/client"
)

// noRole is Core's 404 for a role reference it does not resolve (an
// unknown id, or a name no built-in role has).
func noRole() (int, any) {
	return http.StatusNotFound, map[string]any{"error": "No role found with given id or built-in name"}
}

// TestRolePlanTimeChecks runs the framework's config validation of
// cicada_role and cicada_builtin_role: capabilities known to the
// catalog, none needing a scope (a role holds none: the policies
// granting it do), and names Core keeps as given.
func TestRolePlanTimeChecks(t *testing.T) {
	caps := tfStringSet
	role := func(set map[string]tftypes.Value) map[string]tftypes.Value {
		return merge(map[string]tftypes.Value{"name": tfString("release-manager")}, set)
	}
	builtin := func(set map[string]tftypes.Value) map[string]tftypes.Value {
		return merge(map[string]tftypes.Value{"name": tfString("reader")}, set)
	}
	cases := []struct {
		name     string
		typeName string
		r        resource.Resource
		set      map[string]tftypes.Value
		// want is "" for an accepted config, else a text the errors
		// must hold.
		want string
	}{
		{"role", "cicada_role", &roleResource{}, role(nil), ""},
		{"role with a description", "cicada_role", &roleResource{}, role(map[string]tftypes.Value{"description": tfString("Ship releases")}), ""},
		{"role capabilities of every scope kind", "cicada_role", &roleResource{}, role(map[string]tftypes.Value{
			"capabilities": caps("secret:purge", "file:move", "checkpoint:update", "encryption_key:wrap", "provider:attach",
				"user:create", "policy:read", "environment:create"),
		}), ""},
		{"role capabilities not known yet", "cicada_role", &roleResource{}, role(map[string]tftypes.Value{"capabilities": tfUnknownSet()}), ""},
		{"role capability not known yet", "cicada_role", &roleResource{}, role(map[string]tftypes.Value{"capabilities": tfSetOf(tfUnknownString())}), ""},
		{"role unknown capability", "cicada_role", &roleResource{}, role(map[string]tftypes.Value{"capabilities": caps("secret:write")}), "`secret:update`"},
		{"role unknown area", "cicada_role", &roleResource{}, role(map[string]tftypes.Value{"capabilities": caps("secrets:read")}), "the areas being"},
		{"role holding a role", "cicada_role", &roleResource{}, role(map[string]tftypes.Value{"capabilities": caps("writer")}), "Unknown capability"},
		{"role padded capability", "cicada_role", &roleResource{}, role(map[string]tftypes.Value{"capabilities": caps("secret:read ")}), "Unknown capability"},
		{"role padded name", "cicada_role", &roleResource{}, map[string]tftypes.Value{"name": tfString("release ")}, "whitespace"},
		{"role name over 255 bytes", "cicada_role", &roleResource{}, map[string]tftypes.Value{"name": tfString(strings.Repeat("r", 256))}, "255"},
		{"built-in role", "cicada_builtin_role", &builtinRoleResource{}, builtin(nil), ""},
		{"built-in role description", "cicada_builtin_role", &builtinRoleResource{}, builtin(map[string]tftypes.Value{"description": tfString("Read values.")}), ""},
		{"built-in role capabilities", "cicada_builtin_role", &builtinRoleResource{}, builtin(map[string]tftypes.Value{"capabilities": caps("secret:read", "secret:list", "file:read")}), ""},
		{"built-in role no capabilities", "cicada_builtin_role", &builtinRoleResource{}, builtin(map[string]tftypes.Value{"capabilities": caps()}), ""},
		{"built-in role capability not known yet", "cicada_builtin_role", &builtinRoleResource{}, builtin(map[string]tftypes.Value{"capabilities": tfSetOf(tfUnknownString())}), ""},
		{"built-in role unknown capability", "cicada_builtin_role", &builtinRoleResource{}, builtin(map[string]tftypes.Value{"capabilities": caps("file:write")}), "`file:update`"},
		{"built-in role padded name", "cicada_builtin_role", &builtinRoleResource{}, map[string]tftypes.Value{"name": tfString(" reader")}, "whitespace"},
	}
	for _, c := range cases {
		errs := validateConfig(t, c.typeName, c.r, c.set)
		switch {
		case c.want == "" && len(errs) > 0:
			t.Errorf("%s: %v", c.name, errs)
		case c.want != "" && len(errs) == 0:
			t.Errorf("%s: accepted, Core refuses it", c.name)
		case c.want != "" && !strings.Contains(strings.Join(errs, "\n"), c.want):
			t.Errorf("%s: errors %v, want one holding %q", c.name, errs, c.want)
		}
	}
}

// TestRoleLifecycle checks cicada_role against Core's role api: a
// create sends the name, description and capabilities and records the
// role Core answers; an update sends every attribute with the id, the
// policies granting the role (derived) taken from the answer, and a
// 403 says the change reaches those policies; a refresh of a role gone
// removes it, of a built-in one (an import naming it) is an error
// pointing at cicada_builtin_role; a destroy deletes the role, a 409
// (policies still grant it) fails it saying what to do and keeps the
// state, a 404 is no error.
func TestRoleLifecycle(t *testing.T) {
	ctx := context.Background()
	stored := client.Role{
		Id: "role_1", Name: "release-manager", Description: "Ship releases",
		Capabilities: []string{"secret:purge", "checkpoint:update"}, Includes: []string{}, Policies: []string{},
		CreatedAt: testTime, UpdatedAt: testTime,
	}
	writer := client.Role{
		Id: "role_writer", Name: "writer", Builtin: true, AutoUpdate: true, Includes: []string{"editor"},
		Capabilities: []string{"secret:read", "secret:create"}, Policies: []string{}, CreatedAt: testTime, UpdatedAt: testTime,
	}
	updateStatus, deleteStatus := http.StatusOK, http.StatusOK
	fake, c := newFakeCore(t, map[string]fakeHandler{
		"/write/CreateRole": respond(stored),
		"/read/GetRole": func(params map[string]any) (int, any) {
			switch params["id"] {
			case stored.Id:
				return http.StatusOK, stored
			case writer.Id, writer.Name:
				return http.StatusOK, writer
			}
			return noRole()
		},
		// Answers the role as written, a policy granting it meanwhile.
		"/write/UpdateRole": func(params map[string]any) (int, any) {
			if updateStatus != http.StatusOK {
				return updateStatus, map[string]any{"error": "Not allowed to grant secret:read on the policy release"}
			}
			updated := stored
			updated.Description, _ = params["description"].(string)
			updated.Policies = []string{"policy_1"}
			updated.UpdatedAt = "2026-01-02T00:00:00Z"
			return http.StatusOK, updated
		},
		"/write/DeleteRole": func(map[string]any) (int, any) {
			switch deleteStatus {
			case http.StatusOK:
				return http.StatusOK, stored
			case http.StatusConflict:
				return deleteStatus, map[string]any{"error": "Role 'release-manager' is still granted by the policies: " +
					"release, ui-made. Remove it from them first"}
			}
			return deleteStatus, map[string]any{"error": "No role found with given id"}
		},
	})
	r := &roleResource{baseResource{client: c}}

	planned := roleModel{
		Id: types.StringUnknown(), Name: types.StringValue("release-manager"), Description: types.StringValue("Ship releases"),
		Capabilities: mustSet(t, "secret:purge", "checkpoint:update"), Policies: types.SetUnknown(types.StringType),
		CreatedAt: types.StringUnknown(), UpdatedAt: types.StringUnknown(),
	}
	out, kept, diags := runCreate(t, r, planned)
	if diags.HasError() || !kept {
		t.Fatalf("create: %v", diags)
	}
	body := fake.sent("/write/CreateRole")
	if keys := keysOf(body); keys != "capabilities,description,name" {
		t.Errorf("create body keys %s", keys)
	}
	if body["name"] != "release-manager" || body["description"] != "Ship releases" {
		t.Errorf("create body %v", body)
	}
	if got, _ := body["capabilities"].([]any); len(got) != 2 {
		t.Errorf("create capabilities %v", body["capabilities"])
	}
	if out.Id.ValueString() != "role_1" || !out.Policies.Equal(mustSet(t)) || out.CreatedAt.ValueString() != testTime {
		t.Errorf("create state %+v", out)
	}

	prior := out
	planned = out
	planned.Description = types.StringValue("Ship releases, purge what they archive")
	planned.Policies = types.SetUnknown(types.StringType)
	planned.UpdatedAt = types.StringUnknown()
	updated, diags := runUpdate(t, r, prior, planned)
	if diags.HasError() {
		t.Fatal(diags)
	}
	body = fake.sent("/write/UpdateRole")
	if keys := keysOf(body); keys != "capabilities,description,id,name" {
		t.Errorf("update body keys %s", keys)
	}
	if body["id"] != "role_1" || body["name"] != "release-manager" || body["description"] != "Ship releases, purge what they archive" {
		t.Errorf("update body %v", body)
	}
	if !updated.Policies.Equal(mustSet(t, "policy_1")) || updated.UpdatedAt.ValueString() != "2026-01-02T00:00:00Z" {
		t.Errorf("update state %+v", updated)
	}
	updateStatus = http.StatusForbidden
	if _, diags = runUpdate(t, r, prior, planned); !errorsContain(diags, "Failed to update role") ||
		!errorsContain(diags, "status 403") || !errorsContain(diags, "reaches every policy granting it") {
		t.Errorf("update refused: %v", diags)
	}

	read, kept, diags := runRead(t, r, out)
	if diags.HasError() || !kept || read.Id.ValueString() != "role_1" || read.Name.ValueString() != "release-manager" {
		t.Errorf("read: kept=%v %+v %v", kept, read, diags)
	}
	gone := out
	gone.Id = types.StringValue("role_gone")
	if _, kept, diags = runRead(t, r, gone); kept || diags.HasError() {
		t.Errorf("read of a deleted role: kept=%v %v", kept, diags)
	}
	// An import passes the id through: a built-in role, by id or name,
	// is refused on the refresh which follows.
	for _, id := range []string{"role_writer", "writer"} {
		imported := withNullCollections(roleModel{Id: types.StringValue(id)})
		_, _, diags = runRead(t, r, imported)
		if !errorsContain(diags, "Built-in role") || !errorsContain(diags, "cicada_builtin_role") || !errorsContain(diags, "`writer`") {
			t.Errorf("import of the built-in role by %s: %v", id, diags)
		}
	}

	s := resourceSchemaOf(t, r)
	state := stateOf(t, s, out)
	for _, c := range []struct {
		status int
		says   []string
	}{
		{http.StatusOK, nil},
		{http.StatusNotFound, nil},
		{http.StatusConflict, []string{"Failed to delete role", "status 409", "still granted by the policies: release, ui-made",
			"remove the role from the `roles`", "cicada_role.<name>.id"}},
	} {
		deleteStatus = c.status
		res := resource.DeleteResponse{State: state}
		r.Delete(ctx, resource.DeleteRequest{State: state}, &res)
		if sent := fake.sent("/write/DeleteRole"); keysOf(sent) != "id" || sent["id"] != "role_1" {
			t.Errorf("delete %d: sent %v", c.status, sent)
		}
		if res.Diagnostics.HasError() != (len(c.says) > 0) {
			t.Errorf("delete %d: %v", c.status, res.Diagnostics)
		}
		for _, text := range c.says {
			if !errorsContain(res.Diagnostics, text) {
				t.Errorf("delete %d: the error does not say %q: %v", c.status, text, res.Diagnostics)
			}
		}
		if res.State.Raw.IsNull() {
			t.Errorf("delete %d: state dropped by the resource", c.status)
		}
	}
}

// TestRolePlan checks a role read back as configured plans no change,
// an update leaves the derived `policies` and `updated_at` unknown
// (Core answers them), a rename is in place (policies grant the role by
// id), and capabilities left out plan the default `[]`.
func TestRolePlan(t *testing.T) {
	str := types.StringValue
	prior := roleModel{
		Id: str("role_1"), Name: str("release-manager"), Description: str("Ship releases"),
		Capabilities: mustSet(t, "secret:purge"), Policies: mustSet(t, "policy_1"), CreatedAt: str(testTime), UpdatedAt: str(testTime),
	}
	same := map[string]tftypes.Value{
		"name": tfString("release-manager"), "description": tfString("Ship releases"), "capabilities": tfStringSet("secret:purge"),
	}
	out := planResourceChange(t, "cicada_role", &roleResource{}, &prior, same)
	failOn(t, out.errors())
	if changed := changedAttributes(prior, out.model); changed != "" {
		t.Errorf("no-op plan changes %s", changed)
	}

	out = planResourceChange(t, "cicada_role", &roleResource{}, &prior, merge(same, map[string]tftypes.Value{"name": tfString("releaser")}))
	failOn(t, out.errors())
	if len(out.replace) > 0 {
		t.Errorf("a rename replaces %v", out.replace)
	}
	if unknown := unknownAttributes(out.model); unknown != "policies,updated_at" {
		t.Errorf("update: unknown %s, want policies,updated_at", unknown)
	}
	if out.model.Id.ValueString() != "role_1" || out.model.CreatedAt.ValueString() != testTime {
		t.Errorf("update: id %v, created_at %v", out.model.Id, out.model.CreatedAt)
	}

	out = planResourceChange(t, "cicada_role", &roleResource{}, &prior, map[string]tftypes.Value{"name": tfString("release-manager")})
	failOn(t, out.errors())
	if !out.model.Capabilities.Equal(mustSet(t)) || out.model.Description.ValueString() != "" {
		t.Errorf("left out: capabilities %v, description %v, want the defaults", out.model.Capabilities, out.model.Description)
	}
}

// readerRole is the built-in role `reader` as Core answers it, kept at
// its definition.
func readerRole() client.Role {
	return client.Role{
		Id: "role_reader", Name: "reader", Description: "Read secret values and file contents.", Builtin: true,
		AutoUpdate: true, Includes: []string{}, Capabilities: []string{"secret:read", "file:read"},
		Policies: []string{"policy_1"}, CreatedAt: testTime, UpdatedAt: testTime,
	}
}

// TestBuiltinRoleLifecycle checks cicada_builtin_role against Core's
// role api: a create looks the role up by name and sends UpdateRole
// with the configured attributes alone (which turns `auto_update`
// off), refusing a name no built-in role has (listing the ones Core
// has), a custom role's id or a built-in role's id; a refresh resolves
// what an import named (a name or an id) and refuses a custom role; an
// update sends the planned attributes; a destroy resets the role, a
// 403 saying the reset reaches the policies granting it.
func TestBuiltinRoleLifecycle(t *testing.T) {
	ctx := context.Background()
	current := readerRole()
	custom := client.Role{
		Id: "role_custom", Name: "release-manager", Includes: []string{}, Capabilities: []string{"secret:purge"},
		Policies: []string{}, CreatedAt: testTime, UpdatedAt: testTime,
	}
	resetStatus := http.StatusOK
	fake, c := newFakeCore(t, map[string]fakeHandler{
		"/read/GetRole": func(params map[string]any) (int, any) {
			switch params["id"] {
			case "reader", "role_reader":
				return http.StatusOK, current
			case "role_custom":
				return http.StatusOK, custom
			}
			return noRole()
		},
		"/read/ListRoles": respond([]client.Role{readerRole(), {Id: "role_writer", Name: "writer", Builtin: true}, custom}),
		// Core's update_role_checked: the fields sent replace the
		// stored ones, and a built-in role is no longer kept at its
		// definition.
		"/write/UpdateRole": func(params map[string]any) (int, any) {
			if description, ok := params["description"].(string); ok {
				current.Description = description
			}
			if capabilities, ok := params["capabilities"].([]any); ok {
				current.Capabilities = nil
				for _, capability := range capabilities {
					current.Capabilities = append(current.Capabilities, capability.(string))
				}
			}
			current.AutoUpdate = false
			current.UpdatedAt = "2026-01-02T00:00:00Z"
			return http.StatusOK, current
		},
		"/write/ResetRole": func(map[string]any) (int, any) {
			if resetStatus != http.StatusOK {
				return resetStatus, map[string]any{"error": "Not allowed to grant file:read on the policy readers"}
			}
			current = readerRole()
			return http.StatusOK, current
		},
	})
	r := &builtinRoleResource{baseResource{client: c}}
	create := func(set func(*builtinRoleModel)) (builtinRoleModel, bool, string, map[string]any) {
		t.Helper()
		current = readerRole()
		fake.reset()
		planned := builtinRoleModel{
			Id: types.StringUnknown(), Name: types.StringValue("reader"), Description: types.StringUnknown(),
			Capabilities: types.SetUnknown(types.StringType), AutoUpdate: types.BoolValue(false),
			CreatedAt: types.StringUnknown(), UpdatedAt: types.StringUnknown(),
		}
		set(&planned)
		out, kept, diags := runCreate(t, r, planned)
		var errs []string
		for _, d := range diags.Errors() {
			errs = append(errs, d.Summary()+": "+d.Detail())
		}
		return out, kept, strings.Join(errs, "\n"), fake.sent("/write/UpdateRole")
	}

	out, kept, errs, sent := create(func(m *builtinRoleModel) { m.Capabilities = mustSet(t, "secret:read", "secret:list", "file:read") })
	if errs != "" || !kept {
		t.Fatalf("create: %s", errs)
	}
	if paths := strings.Join(fake.paths(), ","); paths != "/read/GetRole,/write/UpdateRole" {
		t.Errorf("create requests %s", paths)
	}
	if keysOf(sent) != "capabilities,id" || sent["id"] != "role_reader" {
		t.Errorf("create sent %v", sent)
	}
	if out.Id.ValueString() != "role_reader" || out.AutoUpdate.ValueBool() || out.AutoUpdate.IsNull() ||
		out.Description.ValueString() != "Read secret values and file contents." ||
		!out.Capabilities.Equal(mustSet(t, "secret:read", "secret:list", "file:read")) {
		t.Errorf("create state %+v", out)
	}
	// What is left out is not sent: Core keeps it, and the update alone
	// stops it keeping the role at its definition.
	if _, _, errs, sent = create(func(*builtinRoleModel) {}); errs != "" || keysOf(sent) != "id" {
		t.Errorf("create with the name alone: sent %v, %s", sent, errs)
	}
	if _, _, errs, sent = create(func(m *builtinRoleModel) { m.Description = types.StringValue("Read values.") }); errs != "" ||
		keysOf(sent) != "description,id" || sent["description"] != "Read values." {
		t.Errorf("create with a description: sent %v, %s", sent, errs)
	}
	for name, want := range map[string][]string{
		"readers":     {"Unknown built-in role", `no built-in role named "readers"`, "`reader`, `writer`."},
		"role_custom": {"Not a built-in role", "custom role \"release-manager\"", "cicada_role"},
		"role_reader": {"Built-in role named by its id", "set `name = \"reader\"`"},
	} {
		_, kept, errs, sent = create(func(m *builtinRoleModel) { m.Name = types.StringValue(name) })
		if kept || sent != nil {
			t.Errorf("%s: kept=%v, sent %v", name, kept, sent)
		}
		for _, text := range want {
			if !strings.Contains(errs, text) {
				t.Errorf("%s: the error does not say %q: %s", name, text, errs)
			}
		}
	}

	// An import passes what it names through, which the refresh
	// resolves to the role, and its id.
	current = readerRole()
	for _, id := range []string{"reader", "role_reader"} {
		read, kept, diags := runRead(t, r, withNullCollections(builtinRoleModel{Id: types.StringValue(id)}))
		if diags.HasError() || !kept || read.Id.ValueString() != "role_reader" || read.Name.ValueString() != "reader" ||
			!read.AutoUpdate.ValueBool() || !read.Capabilities.Equal(mustSet(t, "secret:read", "file:read")) {
			t.Errorf("import by %s: kept=%v %+v %v", id, kept, read, diags)
		}
	}
	_, _, diags := runRead(t, r, withNullCollections(builtinRoleModel{Id: types.StringValue("role_custom")}))
	if !errorsContain(diags, "Not a built-in role") || !errorsContain(diags, "`cicada_role`") {
		t.Errorf("import of a custom role: %v", diags)
	}
	if _, kept, diags := runRead(t, r, withNullCollections(builtinRoleModel{Id: types.StringValue("nope")})); kept || diags.HasError() {
		t.Errorf("read of an unknown role: kept=%v %v", kept, diags)
	}

	prior := out
	planned := out
	planned.Description = types.StringValue("Read values, list names.")
	planned.UpdatedAt = types.StringUnknown()
	fake.reset()
	updated, diags := runUpdate(t, r, prior, planned)
	if diags.HasError() {
		t.Fatal(diags)
	}
	sent = fake.sent("/write/UpdateRole")
	if keysOf(sent) != "capabilities,description,id" || sent["id"] != "role_reader" || sent["description"] != "Read values, list names." {
		t.Errorf("update sent %v", sent)
	}
	if got, _ := sent["capabilities"].([]any); len(got) != 3 {
		t.Errorf("update capabilities %v", sent["capabilities"])
	}
	if updated.Description.ValueString() != "Read values, list names." || updated.AutoUpdate.ValueBool() {
		t.Errorf("update state %+v", updated)
	}

	s := resourceSchemaOf(t, r)
	for _, c := range []struct {
		status int
		says   []string
	}{
		{http.StatusOK, nil},
		{http.StatusNotFound, nil},
		{http.StatusForbidden, []string{"Failed to reset built-in role", "status 403", "a reset to Cicada's definition included"}},
	} {
		resetStatus = c.status
		fake.reset()
		var res resource.DeleteResponse
		r.Delete(ctx, resource.DeleteRequest{State: stateOf(t, s, updated)}, &res)
		if sent := fake.sent("/write/ResetRole"); keysOf(sent) != "id" || sent["id"] != "role_reader" {
			t.Errorf("reset %d: sent %v", c.status, sent)
		}
		if res.Diagnostics.HasError() != (len(c.says) > 0) {
			t.Errorf("reset %d: %v", c.status, res.Diagnostics)
		}
		for _, text := range c.says {
			if !errorsContain(res.Diagnostics, text) {
				t.Errorf("reset %d: the error does not say %q: %v", c.status, text, res.Diagnostics)
			}
		}
	}
	if !current.AutoUpdate || !reflect.DeepEqual(current.Capabilities, []string{"secret:read", "file:read"}) {
		t.Errorf("after the reset: %+v", current)
	}
}

// TestBuiltinRolePlan checks a create plans `auto_update` false and
// leaves what the configuration leaves out to Core (unknown); an
// override read back as configured plans no change, an attribute left
// out keeping its state; a reset outside Terraform (`auto_update` on
// again) plans the override anew; and another `name` replaces the
// resource (the old role reset, the new one overridden).
func TestBuiltinRolePlan(t *testing.T) {
	str := types.StringValue
	created := planResourceChange(t, "cicada_builtin_role", &builtinRoleResource{}, (*builtinRoleModel)(nil), map[string]tftypes.Value{
		"name": tfString("reader"),
	})
	failOn(t, created.errors())
	if unknown := unknownAttributes(created.model); unknown != "capabilities,created_at,description,id,updated_at" {
		t.Errorf("create: unknown %s", unknown)
	}
	if created.model.AutoUpdate.IsUnknown() || created.model.AutoUpdate.ValueBool() {
		t.Errorf("create: auto_update %v, want false", created.model.AutoUpdate)
	}
	created = planResourceChange(t, "cicada_builtin_role", &builtinRoleResource{}, (*builtinRoleModel)(nil), map[string]tftypes.Value{
		"name": tfString("reader"), "capabilities": tfStringSet("secret:read"),
	})
	failOn(t, created.errors())
	if !created.model.Capabilities.Equal(mustSet(t, "secret:read")) || !created.model.Description.IsUnknown() {
		t.Errorf("create with capabilities: %+v", created.model)
	}

	prior := builtinRoleModel{
		Id: str("role_reader"), Name: str("reader"), Description: str("Read secret values and file contents."),
		Capabilities: mustSet(t, "secret:read", "secret:list", "file:read"), AutoUpdate: types.BoolValue(false),
		CreatedAt: str(testTime), UpdatedAt: str(testTime),
	}
	same := map[string]tftypes.Value{"name": tfString("reader"), "capabilities": tfStringSet("secret:read", "secret:list", "file:read")}
	out := planResourceChange(t, "cicada_builtin_role", &builtinRoleResource{}, &prior, same)
	failOn(t, out.errors())
	if changed := changedAttributes(prior, out.model); changed != "" {
		t.Errorf("no-op plan changes %s", changed)
	}
	out = planResourceChange(t, "cicada_builtin_role", &builtinRoleResource{}, &prior, map[string]tftypes.Value{"name": tfString("reader")})
	failOn(t, out.errors())
	if changed := changedAttributes(prior, out.model); changed != "" {
		t.Errorf("attributes left out: plan changes %s", changed)
	}

	reset := prior
	reset.AutoUpdate = types.BoolValue(true)
	reset.Capabilities = mustSet(t, "secret:read", "file:read")
	out = planResourceChange(t, "cicada_builtin_role", &builtinRoleResource{}, &reset, same)
	failOn(t, out.errors())
	if changed := changedAttributes(reset, out.model); changed != "auto_update,capabilities,updated_at" {
		t.Errorf("after a reset: plan changes %s", changed)
	}
	if out.model.AutoUpdate.ValueBool() || out.model.Description.ValueString() != "Read secret values and file contents." || len(out.replace) > 0 {
		t.Errorf("after a reset: %+v, replace %v", out.model, out.replace)
	}
	out = planResourceChange(t, "cicada_builtin_role", &builtinRoleResource{}, &reset, map[string]tftypes.Value{"name": tfString("reader")})
	failOn(t, out.errors())
	if changed := changedAttributes(reset, out.model); changed != "auto_update,updated_at" {
		t.Errorf("after a reset, attributes left out: plan changes %s", changed)
	}

	out = planResourceChange(t, "cicada_builtin_role", &builtinRoleResource{}, &prior, merge(same, map[string]tftypes.Value{"name": tfString("auditor")}))
	failOn(t, out.errors())
	if !reflect.DeepEqual(out.replace, []string{"name"}) {
		t.Errorf("another name replaces %v, want [name]", out.replace)
	}
}

// validateDataSourceConfig runs the framework's config validation of
// the data source typeName with the configured attributes, returning
// its error diagnostics.
func validateDataSourceConfig(t *testing.T, typeName string, d datasource.DataSource, set map[string]tftypes.Value) []string {
	t.Helper()
	ctx := context.Background()
	typ := dataSourceSchemaOf(t, d).Type().TerraformType(ctx)
	config, err := tfprotov6.NewDynamicValue(typ, rawObject(t, typ, set))
	if err != nil {
		t.Fatal(err)
	}
	res, err := providerserver.NewProtocol6(New("test")())().ValidateDataResourceConfig(ctx, &tfprotov6.ValidateDataResourceConfigRequest{
		TypeName: typeName, Config: &config,
	})
	if err != nil {
		t.Fatal(err)
	}
	var errors []string
	for _, d := range res.Diagnostics {
		if d.Severity == tfprotov6.DiagnosticSeverityError {
			errors = append(errors, d.Summary+": "+d.Detail)
		}
	}
	return errors
}

// TestRoleDataSourceLookup checks the role data source finds a role by
// its exact name among every role (a built-in one as a custom one: the
// names are unique among both), or by id, exposing whether it is built
// in and kept at its definition, and what it includes; `id` takes a
// role id alone (a built-in role is looked up by name).
func TestRoleDataSourceLookup(t *testing.T) {
	writer := client.Role{
		Id: "role_writer", Name: "writer", Description: "Read, create, update, rename, move, archive, and restore secrets and files.",
		Builtin: true, AutoUpdate: true, Includes: []string{"editor"}, Capabilities: []string{"secret:read", "secret:create"},
		Policies: []string{"policy_1", "policy_2"}, CreatedAt: testTime, UpdatedAt: testTime,
	}
	custom := client.Role{
		Id: "role_custom", Name: "release-manager", Description: "Ship releases", Includes: []string{},
		Capabilities: []string{"secret:purge"}, Policies: []string{}, CreatedAt: testTime, UpdatedAt: testTime,
	}
	writerLike := custom
	writerLike.Id, writerLike.Name = "role_other", "writer-2"
	fake, c := newFakeCore(t, map[string]fakeHandler{
		"/read/ListRoles": respond([]client.Role{writer, writerLike, custom}),
		// Spelled as Core spells a RoleEntity.
		"/read/GetRole": func(params map[string]any) (int, any) {
			if params["id"] == custom.Id {
				return http.StatusOK, map[string]any{
					"id": "role_custom", "name": "release-manager", "description": "Ship releases", "builtin": false,
					"auto_update": false, "includes": []string{}, "capabilities": []string{"secret:purge"},
					"policies": []string{"policy_3"}, "created_at": testTime, "updated_at": "2026-01-02T00:00:00Z",
				}
			}
			return noRole()
		},
	})
	d := &roleDataSource{baseDataSource{client: c}}

	state, diags := runDataSource(t, d, map[string]tftypes.Value{"name": tfString("writer")})
	if diags.HasError() {
		t.Fatal(diags)
	}
	var builtin, autoUpdate types.Bool
	var includes, policies types.Set
	attributeAt(t, state, "builtin", &builtin)
	attributeAt(t, state, "auto_update", &autoUpdate)
	attributeAt(t, state, "includes", &includes)
	attributeAt(t, state, "policies", &policies)
	if stringAt(t, state, "id").ValueString() != "role_writer" || !builtin.ValueBool() || !autoUpdate.ValueBool() ||
		!includes.Equal(mustSet(t, "editor")) || !policies.Equal(mustSet(t, "policy_1", "policy_2")) {
		t.Errorf("built-in by name: id %v, builtin %v, auto_update %v, includes %v, policies %v",
			stringAt(t, state, "id"), builtin, autoUpdate, includes, policies)
	}
	if sent := fake.sent("/read/ListRoles"); len(sent) != 0 {
		t.Errorf("ListRoles params %v, it takes none", sent)
	}

	state, diags = runDataSource(t, d, map[string]tftypes.Value{"name": tfString("release-manager")})
	if diags.HasError() {
		t.Fatal(diags)
	}
	attributeAt(t, state, "builtin", &builtin)
	if stringAt(t, state, "id").ValueString() != "role_custom" || builtin.ValueBool() {
		t.Errorf("custom by name: id %v, builtin %v", stringAt(t, state, "id"), builtin)
	}

	if _, diags = runDataSource(t, d, map[string]tftypes.Value{"name": tfString("write")}); !errorsContain(diags, "Role not found") ||
		!errorsContain(diags, `No role named "write"`) {
		t.Errorf("unknown name: %v", diags)
	}

	state, diags = runDataSource(t, d, map[string]tftypes.Value{"id": tfString("role_custom")})
	if diags.HasError() {
		t.Fatal(diags)
	}
	var capabilities types.Set
	attributeAt(t, state, "capabilities", &capabilities)
	attributeAt(t, state, "builtin", &builtin)
	attributeAt(t, state, "auto_update", &autoUpdate)
	attributeAt(t, state, "includes", &includes)
	attributeAt(t, state, "policies", &policies)
	if stringAt(t, state, "name").ValueString() != "release-manager" || stringAt(t, state, "description").ValueString() != "Ship releases" ||
		!capabilities.Equal(mustSet(t, "secret:purge")) || builtin.IsNull() || builtin.ValueBool() || autoUpdate.IsNull() ||
		autoUpdate.ValueBool() || !includes.Equal(mustSet(t)) || !policies.Equal(mustSet(t, "policy_3")) ||
		stringAt(t, state, "created_at").ValueString() != testTime ||
		stringAt(t, state, "updated_at").ValueString() != "2026-01-02T00:00:00Z" || fake.sent("/read/GetRole")["id"] != "role_custom" {
		t.Errorf("by id: name %v, capabilities %v, builtin %v, auto_update %v, includes %v, policies %v",
			stringAt(t, state, "name"), capabilities, builtin, autoUpdate, includes, policies)
	}
	if _, diags = runDataSource(t, d, map[string]tftypes.Value{"id": tfString("role_gone")}); !errorsContain(diags, "Failed to read role") {
		t.Errorf("unknown id: %v", diags)
	}

	for _, c := range []struct {
		name string
		set  map[string]tftypes.Value
		want string
	}{
		{"id", map[string]tftypes.Value{"id": tfString("role_custom")}, ""},
		{"id not known yet", map[string]tftypes.Value{"id": tfUnknownString()}, ""},
		{"name", map[string]tftypes.Value{"name": tfString("writer")}, ""},
		{"a built-in name as the id", map[string]tftypes.Value{"id": tfString("writer")}, "look a built-in role up by `name`"},
		{"both", map[string]tftypes.Value{"id": tfString("role_custom"), "name": tfString("writer")}, "id"},
		{"neither", map[string]tftypes.Value{}, "id"},
	} {
		errs := validateDataSourceConfig(t, "cicada_role", d, c.set)
		switch {
		case c.want == "" && len(errs) > 0:
			t.Errorf("%s: %v", c.name, errs)
		case c.want != "" && !strings.Contains(strings.Join(errs, "\n"), c.want):
			t.Errorf("%s: errors %v, want one holding %q", c.name, errs, c.want)
		}
	}
}
