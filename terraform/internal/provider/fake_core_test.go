package provider

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	dschema "github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	rschema "github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	"github.com/moghtech/terraform-provider-cicada/internal/client"
)

// fakeRequest is one request the fake Core received.
type fakeRequest struct {
	// path is the request path, eg. `/write/UpdateSecret`.
	path   string
	params map[string]any
}

// fakeHandler answers a request's decoded params with a status and a
// JSON body (an api error body for a non-2xx status, see apiError).
type fakeHandler func(params map[string]any) (int, any)

// fakeCore is an httptest Core: each `/read/X`, `/write/X` or
// `/auth/manage/X` request is answered by the handler registered for
// its path and recorded in order. A request without a handler fails
// the test.
type fakeCore struct {
	t        *testing.T
	mu       sync.Mutex
	handlers map[string]fakeHandler
	requests []fakeRequest
}

// newFakeCore serves handlers for the test's lifetime and returns a
// client pointed at them.
func newFakeCore(t *testing.T, handlers map[string]fakeHandler) (*fakeCore, *client.Client) {
	t.Helper()
	f := &fakeCore{t: t, handlers: handlers}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	c, err := client.New(client.Config{Address: srv.URL, ApiKey: "key", ApiSecret: "secret"})
	if err != nil {
		t.Fatal(err)
	}
	return f, c
}

func (f *fakeCore) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var params map[string]any
	if err := json.NewDecoder(r.Body).Decode(&params); err != nil {
		f.t.Errorf("%s: undecodable body: %v", r.URL.Path, err)
	}
	f.mu.Lock()
	f.requests = append(f.requests, fakeRequest{path: r.URL.Path, params: params})
	handler, ok := f.handlers[r.URL.Path]
	f.mu.Unlock()
	if !ok {
		f.t.Errorf("unexpected request %s %v", r.URL.Path, params)
		w.WriteHeader(http.StatusNotImplemented)
		return
	}
	status, body := handler(params)
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

// paths lists the request paths received so far, in order.
func (f *fakeCore) paths() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	paths := make([]string, len(f.requests))
	for i, r := range f.requests {
		paths[i] = r.path
	}
	return paths
}

// sent is the params of the last request to path, nil when none was
// sent.
func (f *fakeCore) sent(path string) map[string]any {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i := len(f.requests) - 1; i >= 0; i-- {
		if f.requests[i].path == path {
			return f.requests[i].params
		}
	}
	return nil
}

// reset forgets the requests received so far.
func (f *fakeCore) reset() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.requests = nil
}

// respond answers every request with body.
func respond(body any) fakeHandler {
	return func(map[string]any) (int, any) { return http.StatusOK, body }
}

// apiError answers every request with an api error.
func apiError(status int, message string) fakeHandler {
	return func(map[string]any) (int, any) { return status, map[string]any{"error": message} }
}

// keysOf lists a request body's keys, sorted, for exact "only these
// fields were sent" checks.
func keysOf(body map[string]any) string {
	keys := make([]string, 0, len(body))
	for k := range body {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return strings.Join(keys, ",")
}

// resourceSchemaOf is r's schema.
func resourceSchemaOf(t *testing.T, r resource.Resource) rschema.Schema {
	t.Helper()
	var res resource.SchemaResponse
	r.Schema(context.Background(), resource.SchemaRequest{}, &res)
	if res.Diagnostics.HasError() {
		t.Fatal(res.Diagnostics)
	}
	return res.Schema
}

// dataSourceSchemaOf is d's schema.
func dataSourceSchemaOf(t *testing.T, d datasource.DataSource) dschema.Schema {
	t.Helper()
	var res datasource.SchemaResponse
	d.Schema(context.Background(), datasource.SchemaRequest{}, &res)
	if res.Diagnostics.HasError() {
		t.Fatal(res.Diagnostics)
	}
	return res.Schema
}

// configOf builds a resource configuration the way Terraform hands it
// to ValidateConfig: every attribute not in set is null — an omitted
// attribute, before any schema default applies.
func configOf(t *testing.T, s rschema.Schema, set map[string]tftypes.Value) tfsdk.Config {
	t.Helper()
	return tfsdk.Config{Schema: s, Raw: rawObject(t, s.Type().TerraformType(context.Background()), set)}
}

// dataSourceConfigOf is configOf for a data source.
func dataSourceConfigOf(t *testing.T, s dschema.Schema, set map[string]tftypes.Value) tfsdk.Config {
	t.Helper()
	return tfsdk.Config{Schema: s, Raw: rawObject(t, s.Type().TerraformType(context.Background()), set)}
}

// rawObject is an object of typ with the attributes in set, every
// other one null.
func rawObject(t *testing.T, typ tftypes.Type, set map[string]tftypes.Value) tftypes.Value {
	t.Helper()
	obj, ok := typ.(tftypes.Object)
	if !ok {
		t.Fatalf("schema type %v is not an object", typ)
	}
	values := make(map[string]tftypes.Value, len(obj.AttributeTypes))
	for name, at := range obj.AttributeTypes {
		if v, ok := set[name]; ok {
			values[name] = v
		} else {
			values[name] = tftypes.NewValue(at, nil)
		}
	}
	for name := range set {
		if _, ok := obj.AttributeTypes[name]; !ok {
			t.Fatalf("no attribute %q in the schema", name)
		}
	}
	return tftypes.NewValue(obj, values)
}

// Raw configuration values.
func tfString(s string) tftypes.Value { return tftypes.NewValue(tftypes.String, s) }
func tfBool(b bool) tftypes.Value     { return tftypes.NewValue(tftypes.Bool, b) }
func tfUnknownString() tftypes.Value  { return tftypes.NewValue(tftypes.String, tftypes.UnknownValue) }
func tfStringSet(items ...string) tftypes.Value {
	values := make([]tftypes.Value, len(items))
	for i, item := range items {
		values[i] = tfString(item)
	}
	return tftypes.NewValue(tftypes.Set{ElementType: tftypes.String}, values)
}
func tfStringList(items ...string) tftypes.Value {
	values := make([]tftypes.Value, len(items))
	for i, item := range items {
		values[i] = tfString(item)
	}
	return tftypes.NewValue(tftypes.List{ElementType: tftypes.String}, values)
}

// withNullCollections returns model with every zero-value string set
// / list (whose element type the framework cannot infer) made a typed
// null, so tests only spell the attributes they care about.
func withNullCollections[M any](model M) M {
	fillNullCollections(reflect.ValueOf(&model).Elem())
	return model
}

func fillNullCollections(v reflect.Value) {
	setType := reflect.TypeOf(types.Set{})
	listType := reflect.TypeOf(types.List{})
	mapType := reflect.TypeOf(types.Map{})
	for i := 0; i < v.NumField(); i++ {
		field := v.Field(i)
		switch {
		case field.Type() == setType:
			if field.Interface().(types.Set).ElementType(context.Background()) == nil {
				field.Set(reflect.ValueOf(types.SetNull(types.StringType)))
			}
		case field.Type() == listType:
			if field.Interface().(types.List).ElementType(context.Background()) == nil {
				field.Set(reflect.ValueOf(types.ListNull(types.StringType)))
			}
		case field.Type() == mapType:
			if field.Interface().(types.Map).ElementType(context.Background()) == nil {
				field.Set(reflect.ValueOf(types.MapNull(types.StringType)))
			}
		case field.Kind() == reflect.Struct && v.Type().Field(i).Anonymous:
			fillNullCollections(field)
		}
	}
}

// stateOf / planOf build a resource's state / plan from a model.
func stateOf[M any](t *testing.T, s rschema.Schema, model M) tfsdk.State {
	t.Helper()
	model = withNullCollections(model)
	state := tfsdk.State{Schema: s}
	if diags := state.Set(context.Background(), &model); diags.HasError() {
		t.Fatal(diags)
	}
	return state
}

func planOf[M any](t *testing.T, s rschema.Schema, model M) tfsdk.Plan {
	t.Helper()
	model = withNullCollections(model)
	plan := tfsdk.Plan{Schema: s}
	if diags := plan.Set(context.Background(), &model); diags.HasError() {
		t.Fatal(diags)
	}
	return plan
}

// runUpdate applies r's Update from prior to planned, returning the
// state it set (when it set one) and its diagnostics.
func runUpdate[M any](t *testing.T, r resource.Resource, prior, planned M) (M, diag.Diagnostics) {
	t.Helper()
	ctx := context.Background()
	s := resourceSchemaOf(t, r)
	res := resource.UpdateResponse{State: tfsdk.State{Schema: s}}
	r.Update(ctx, resource.UpdateRequest{Plan: planOf(t, s, planned), State: stateOf(t, s, prior)}, &res)
	var out M
	if !res.State.Raw.IsNull() {
		if diags := res.State.Get(ctx, &out); diags.HasError() {
			t.Fatal(diags)
		}
	}
	return out, res.Diagnostics
}

// runCreate applies r's Create for planned, returning the state it set
// (when it set one) and its diagnostics.
func runCreate[M any](t *testing.T, r resource.Resource, planned M) (M, bool, diag.Diagnostics) {
	t.Helper()
	ctx := context.Background()
	s := resourceSchemaOf(t, r)
	res := resource.CreateResponse{State: tfsdk.State{Schema: s, Raw: tftypes.NewValue(s.Type().TerraformType(ctx), nil)}}
	r.Create(ctx, resource.CreateRequest{Plan: planOf(t, s, planned)}, &res)
	var out M
	stored := !res.State.Raw.IsNull()
	if stored {
		if diags := res.State.Get(ctx, &out); diags.HasError() {
			t.Fatal(diags)
		}
	}
	return out, stored, res.Diagnostics
}

// runRead refreshes r from prior, returning whether the resource is
// still in state, and the diagnostics.
func runRead[M any](t *testing.T, r resource.Resource, prior M) (M, bool, diag.Diagnostics) {
	t.Helper()
	ctx := context.Background()
	s := resourceSchemaOf(t, r)
	state := stateOf(t, s, prior)
	res := resource.ReadResponse{State: state}
	r.Read(ctx, resource.ReadRequest{State: state}, &res)
	var out M
	kept := !res.State.Raw.IsNull()
	if kept && !res.Diagnostics.HasError() {
		if diags := res.State.Get(ctx, &out); diags.HasError() {
			t.Fatal(diags)
		}
	}
	return out, kept, res.Diagnostics
}

// runDataSource reads d with the configured attributes (every other
// one null), returning the state it set and its diagnostics.
func runDataSource(t *testing.T, d datasource.DataSource, set map[string]tftypes.Value) (tfsdk.State, diag.Diagnostics) {
	t.Helper()
	ctx := context.Background()
	s := dataSourceSchemaOf(t, d)
	res := datasource.ReadResponse{State: tfsdk.State{Schema: s, Raw: tftypes.NewValue(s.Type().TerraformType(ctx), nil)}}
	d.Read(ctx, datasource.ReadRequest{Config: dataSourceConfigOf(t, s, set)}, &res)
	return res.State, res.Diagnostics
}

// stringAt reads a string attribute of a data source's state.
func stringAt(t *testing.T, state tfsdk.State, name string) types.String {
	t.Helper()
	var v types.String
	if diags := state.GetAttribute(context.Background(), path.Root(name), &v); diags.HasError() {
		t.Fatal(diags)
	}
	return v
}

// errorsContain reports whether some error diagnostic's summary or
// detail contains text.
func errorsContain(diags diag.Diagnostics, text string) bool {
	for _, d := range diags.Errors() {
		if strings.Contains(d.Summary(), text) || strings.Contains(d.Detail(), text) {
			return true
		}
	}
	return false
}
