package provider

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/moghtech/terraform-provider-cicada/internal/client"
)

// environmentSchema is the cicada_environment schema, for building
// plan / state values.
func environmentSchema(ctx context.Context, t *testing.T) schema.Schema {
	t.Helper()
	var res resource.SchemaResponse
	newEnvironmentResource().Schema(ctx, resource.SchemaRequest{}, &res)
	if res.Diagnostics.HasError() {
		t.Fatal(res.Diagnostics)
	}
	return res.Schema
}

// environmentValue fills a model a plan / state can be built from. A
// nil parent is a root environment (`parent` null in state).
func environmentValue(name string, parent *string, path string) environmentResourceModel {
	return environmentResourceModel{
		Id:               types.StringValue("env_1"),
		Name:             types.StringValue(name),
		Parent:           types.StringPointerValue(parent),
		Path:             types.StringValue(path),
		Description:      types.StringValue(""),
		EncryptionKey:    types.StringValue("enckey_1"),
		UnrotatedSecrets: types.Int64Value(0),
		CreatedAt:        types.StringValue("2026-01-01T00:00:00Z"),
		UpdatedAt:        types.StringValue("2026-01-01T00:00:00Z"),
	}
}

// storedEnvironment is the fake Core's record of env_1: a root named
// `name`, or a child of env_app (named app) when parent is set.
func storedEnvironment(name string, parent *string) client.Environment {
	key := "enckey_1"
	e := client.Environment{
		Id: "env_1", Name: name, Parent: parent, Path: name, EncryptionKey: &key,
		CreatedAt: "2026-01-01T00:00:00Z", UpdatedAt: "2026-01-02T00:00:00Z",
	}
	if parent != nil {
		e.Path = "app/" + name
	}
	return e
}

// fakeEnvironmentCore is an httptest Core holding one environment.
// The last request's path and decoded body are kept for assertions.
type fakeEnvironmentCore struct {
	t      *testing.T
	stored client.Environment
	path   string
	body   map[string]any
	// status, when nonzero, is answered to every request as an api
	// error carrying message.
	status  int
	message string
}

func (f *fakeEnvironmentCore) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.path = r.URL.Path
	f.body = nil
	if err := json.NewDecoder(r.Body).Decode(&f.body); err != nil {
		f.t.Error(err)
	}
	if f.status != 0 {
		w.WriteHeader(f.status)
		_ = json.NewEncoder(w).Encode(map[string]any{"error": f.message})
		return
	}
	switch f.path {
	case "/write/CreateEnvironment", "/write/UpdateEnvironment":
		if name, ok := f.body["name"].(string); ok {
			f.stored.Name = name
		}
		if parent, ok := f.body["parent"].(string); ok {
			// "" clears the parent: the environment becomes a root.
			if parent == "" {
				f.stored.Parent = nil
			} else {
				f.stored.Parent = &parent
			}
		}
		key := f.stored.EncryptionKey
		if rotated, ok := f.body["encryption_key"].(string); ok {
			key = &rotated
		}
		// Rebuild so the path follows the name / parent, as Core's does.
		f.stored = storedEnvironment(f.stored.Name, f.stored.Parent)
		f.stored.EncryptionKey = key
		_ = json.NewEncoder(w).Encode(f.stored)
	case "/read/GetEnvironment", "/write/DeleteEnvironment":
		_ = json.NewEncoder(w).Encode(f.stored)
	default:
		f.t.Errorf("unexpected request path %s", f.path)
		w.WriteHeader(http.StatusNotFound)
	}
}

// newEnvironmentResourceTest serves the fake Core for the test's
// lifetime and wires a resource to it.
func newEnvironmentResourceTest(t *testing.T, fake *fakeEnvironmentCore) *environmentResource {
	t.Helper()
	fake.t = t
	srv := httptest.NewServer(fake)
	t.Cleanup(srv.Close)
	c, err := client.New(client.Config{Address: srv.URL, ApiKey: "key", ApiSecret: "secret"})
	if err != nil {
		t.Fatal(err)
	}
	return &environmentResource{baseResource{client: c}}
}

// bodyKeys lists a request body's keys, sorted, for exact "only
// these fields were sent" checks.
func bodyKeys(body map[string]any) string {
	keys := make([]string, 0, len(body))
	for k := range body {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return strings.Join(keys, ",")
}

// TestEnvironmentCreateSendsParent checks that Create carries
// `parent` for a child and leaves it null / absent for a root (never
// "", which Core would try to resolve as a path).
func TestEnvironmentCreateSendsParent(t *testing.T) {
	ctx := context.Background()
	s := environmentSchema(ctx, t)
	fake := &fakeEnvironmentCore{stored: storedEnvironment("prod", nil)}
	r := newEnvironmentResourceTest(t, fake)

	create := func(t *testing.T, planned environmentResourceModel) environmentResourceModel {
		t.Helper()
		// What a create plan looks like: every computed value unknown.
		planned.Id = types.StringUnknown()
		planned.Path = types.StringUnknown()
		planned.UnrotatedSecrets = types.Int64Unknown()
		planned.CreatedAt = types.StringUnknown()
		planned.UpdatedAt = types.StringUnknown()
		plan := tfsdk.Plan{Schema: s}
		if diags := plan.Set(ctx, &planned); diags.HasError() {
			t.Fatal(diags)
		}
		res := resource.CreateResponse{State: tfsdk.State{Schema: s}}
		r.Create(ctx, resource.CreateRequest{Plan: plan}, &res)
		if res.Diagnostics.HasError() {
			t.Fatal(res.Diagnostics)
		}
		if fake.path != "/write/CreateEnvironment" {
			t.Errorf("unexpected request path %s", fake.path)
		}
		var out environmentResourceModel
		if diags := res.State.Get(ctx, &out); diags.HasError() {
			t.Fatal(diags)
		}
		return out
	}

	// A root: no parent in the config, none (or null) in the body.
	out := create(t, environmentValue("prod", nil, ""))
	if v, ok := fake.body["parent"]; ok && v != nil {
		t.Errorf("root create sent a parent: %v", fake.body)
	}
	if !out.Parent.IsNull() || out.Path.ValueString() != "prod" {
		t.Errorf("root state: parent=%v path=%v", out.Parent, out.Path)
	}

	// A child carries the parent id, and reads back the API's path.
	parent := "env_app"
	out = create(t, environmentValue("prod", &parent, ""))
	if fake.body["parent"] != "env_app" {
		t.Errorf("parent not sent: %v", fake.body)
	}
	if out.Parent.ValueString() != "env_app" || out.Path.ValueString() != "app/prod" {
		t.Errorf("child state: parent=%v path=%v", out.Parent, out.Path)
	}
}

// TestEnvironmentUpdateSendsOnlyChanges checks that Update sends the
// changed fields alone: a reparent is `parent` only, a parent dropped
// from the config goes as "" (move to the root), a rename is `name`
// only, and `encryption_key` — whose resend re-runs a rotation — only
// travels when it changes.
func TestEnvironmentUpdateSendsOnlyChanges(t *testing.T) {
	ctx := context.Background()
	s := environmentSchema(ctx, t)
	fake := &fakeEnvironmentCore{}
	r := newEnvironmentResourceTest(t, fake)

	update := func(t *testing.T, prior, planned environmentResourceModel) environmentResourceModel {
		t.Helper()
		fake.stored = storedEnvironment(prior.Name.ValueString(), optString(prior.Parent))
		// A plan whose name / parent changes has `path` unknown
		// (useStateUnlessChanged); `updated_at` always is.
		planned.Path = types.StringUnknown()
		planned.UpdatedAt = types.StringUnknown()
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
		if fake.path != "/write/UpdateEnvironment" {
			t.Errorf("unexpected request path %s", fake.path)
		}
		var out environmentResourceModel
		if diags := res.State.Get(ctx, &out); diags.HasError() {
			t.Fatal(diags)
		}
		return out
	}
	app := "env_app"

	// Reparent: only `parent` travels; the path comes back rewritten.
	out := update(t, environmentValue("prod", nil, "prod"), environmentValue("prod", &app, ""))
	if keys := bodyKeys(fake.body); keys != "id,parent" || fake.body["parent"] != "env_app" {
		t.Errorf("reparent body: %v", fake.body)
	}
	if out.Parent.ValueString() != "env_app" || out.Path.ValueString() != "app/prod" {
		t.Errorf("reparent state: parent=%v path=%v", out.Parent, out.Path)
	}

	// Clear: the parent removed from the config is sent as "".
	out = update(t, environmentValue("prod", &app, "app/prod"), environmentValue("prod", nil, ""))
	if keys := bodyKeys(fake.body); keys != "id,parent" || fake.body["parent"] != "" {
		t.Errorf("clear body: %v", fake.body)
	}
	if !out.Parent.IsNull() || out.Path.ValueString() != "prod" {
		t.Errorf("clear state: parent=%v path=%v", out.Parent, out.Path)
	}

	// Rename: only `name`; the (unchanged, null) parent stays out.
	out = update(t, environmentValue("prod", nil, "prod"), environmentValue("staging", nil, ""))
	if keys := bodyKeys(fake.body); keys != "id,name" || fake.body["name"] != "staging" {
		t.Errorf("rename body: %v", fake.body)
	}
	if out.Path.ValueString() != "staging" {
		t.Errorf("rename state: path=%v", out.Path)
	}

	// A key rotation is the one time `encryption_key` is sent.
	planned := environmentValue("prod", &app, "")
	planned.EncryptionKey = types.StringValue("enckey_2")
	out = update(t, environmentValue("prod", &app, "app/prod"), planned)
	if keys := bodyKeys(fake.body); keys != "encryption_key,id" || fake.body["encryption_key"] != "enckey_2" {
		t.Errorf("rotation body: %v", fake.body)
	}
	if out.EncryptionKey.ValueString() != "enckey_2" {
		t.Errorf("rotation state: encryption_key=%v", out.EncryptionKey)
	}
}

// TestEnvironmentReadFillsPath checks that a refresh fills `parent`
// and `path` from the API: state written by a provider version
// without the attributes holds them as null (no schema version bump),
// and the next Read completes it.
func TestEnvironmentReadFillsPath(t *testing.T) {
	ctx := context.Background()
	s := environmentSchema(ctx, t)
	app := "env_app"
	fake := &fakeEnvironmentCore{stored: storedEnvironment("prod", &app)}
	r := newEnvironmentResourceTest(t, fake)

	prior := environmentValue("prod", nil, "")
	prior.Parent = types.StringNull()
	prior.Path = types.StringNull()
	state := tfsdk.State{Schema: s}
	if diags := state.Set(ctx, &prior); diags.HasError() {
		t.Fatal(diags)
	}
	res := resource.ReadResponse{State: state}
	r.Read(ctx, resource.ReadRequest{State: state}, &res)
	if res.Diagnostics.HasError() {
		t.Fatal(res.Diagnostics)
	}
	if fake.path != "/read/GetEnvironment" || fake.body["environment"] != "env_1" {
		t.Errorf("read request: %s %v", fake.path, fake.body)
	}
	var out environmentResourceModel
	if diags := res.State.Get(ctx, &out); diags.HasError() {
		t.Fatal(diags)
	}
	if out.Parent.ValueString() != "env_app" || out.Path.ValueString() != "app/prod" {
		t.Errorf("read state: parent=%v path=%v", out.Parent, out.Path)
	}
	if out.Name.ValueString() != "prod" || out.Id.ValueString() != "env_1" {
		t.Errorf("read state lost fields: %+v", out)
	}
}

// TestEnvironmentDeleteWithChildrenIsAnError checks that Core's 409
// (children remain) fails the destroy with the reason, and that the
// resource is kept: the framework only drops a resource from state
// when Delete reports no error, so the response state must stay put.
// An already gone (404) environment keeps not being an error.
func TestEnvironmentDeleteWithChildrenIsAnError(t *testing.T) {
	ctx := context.Background()
	s := environmentSchema(ctx, t)
	fake := &fakeEnvironmentCore{
		stored:  storedEnvironment("app", nil),
		status:  http.StatusConflict,
		message: "environment app still has 2 active children",
	}
	r := newEnvironmentResourceTest(t, fake)

	prior := environmentValue("app", nil, "app")
	state := tfsdk.State{Schema: s}
	if diags := state.Set(ctx, &prior); diags.HasError() {
		t.Fatal(diags)
	}
	res := resource.DeleteResponse{State: state}
	r.Delete(ctx, resource.DeleteRequest{State: state}, &res)
	if fake.path != "/write/DeleteEnvironment" || fake.body["id"] != "env_1" {
		t.Errorf("delete request: %s %v", fake.path, fake.body)
	}
	if !res.Diagnostics.HasError() {
		t.Fatal("a 409 must fail the destroy")
	}
	named := false
	for _, d := range res.Diagnostics.Errors() {
		if strings.Contains(d.Detail(), "409") && strings.Contains(d.Detail(), "active children") {
			named = true
		}
	}
	if !named {
		t.Errorf("the error does not name the reason: %v", res.Diagnostics)
	}
	if res.State.Raw.IsNull() {
		t.Fatal("the resource was removed from state despite the error")
	}
	var out environmentResourceModel
	if diags := res.State.Get(ctx, &out); diags.HasError() {
		t.Fatal(diags)
	}
	if out.Id.ValueString() != "env_1" || out.Path.ValueString() != "app" {
		t.Errorf("state changed on a failed delete: %+v", out)
	}

	fake.status, fake.message = http.StatusNotFound, "environment not found"
	res = resource.DeleteResponse{State: state}
	r.Delete(ctx, resource.DeleteRequest{State: state}, &res)
	if res.Diagnostics.HasError() {
		t.Errorf("an already deleted environment must not fail the destroy: %v", res.Diagnostics)
	}
}
