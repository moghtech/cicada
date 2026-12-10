package provider

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	dschema "github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/providerserver"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	rschema "github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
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
// the test. It serves behind Core's signature checks (signedOnly): the
// client signs every request with testSigningKey, with both keys, as
// the provider does, and each is verified as Core verifies it.
type fakeCore struct {
	t        *testing.T
	mu       sync.Mutex
	handlers map[string]fakeHandler
	requests []fakeRequest
	// signed checks the signatures, and keeps the signing key's
	// enrollment.
	signed *signedOnly
}

// newFakeCore serves handlers for the test's lifetime and returns a
// client pointed at them.
func newFakeCore(t *testing.T, handlers map[string]fakeHandler) (*fakeCore, *client.Client) {
	t.Helper()
	f := &fakeCore{t: t, handlers: handlers}
	_, signed, c := newSignedServer(t, f)
	f.signed = signed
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

// stateOf / planOf build a resource's state / plan from a model. Like
// Terraform's, they never hold a write-only attribute's value (see
// withoutWriteOnly): a model's `<attr>_wo` reaches the provider through
// configOfModel only.
func stateOf[M any](t *testing.T, s rschema.Schema, model M) tfsdk.State {
	t.Helper()
	model = withNullCollections(model)
	state := tfsdk.State{Schema: s}
	if diags := state.Set(context.Background(), &model); diags.HasError() {
		t.Fatal(diags)
	}
	state.Raw = withoutWriteOnly(t, s, state.Raw)
	return state
}

func planOf[M any](t *testing.T, s rschema.Schema, model M) tfsdk.Plan {
	t.Helper()
	plan := tfsdk.Plan{Schema: s, Raw: withoutWriteOnly(t, s, configOfModel(t, s, model).Raw)}
	return plan
}

// configOfModel is the configuration a planned model stands for, as
// Create / Update receive it: every value as the model holds it, the
// write-only attributes' included (Terraform hands those to the
// provider in the configuration only). The computed values are there
// too, which Create / Update never read from the configuration.
func configOfModel[M any](t *testing.T, s rschema.Schema, model M) tfsdk.Config {
	t.Helper()
	model = withNullCollections(model)
	plan := tfsdk.Plan{Schema: s}
	if diags := plan.Set(context.Background(), &model); diags.HasError() {
		t.Fatal(diags)
	}
	return tfsdk.Config{Schema: s, Raw: plan.Raw}
}

// withoutWriteOnly is raw with every write-only attribute of s null,
// as Terraform keeps their values out of plans and states (the
// framework nulls them in what a provider returns, too).
func withoutWriteOnly(t *testing.T, s rschema.Schema, raw tftypes.Value) tftypes.Value {
	t.Helper()
	out, err := tftypes.Transform(raw, func(p *tftypes.AttributePath, v tftypes.Value) (tftypes.Value, error) {
		if steps := p.Steps(); len(steps) == 1 {
			if name, ok := steps[0].(tftypes.AttributeName); ok {
				if a, ok := s.Attributes[string(name)]; ok && a.IsWriteOnly() {
					return tftypes.NewValue(v.Type(), nil), nil
				}
			}
		}
		return v, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// runUpdate applies r's Update from prior to planned, returning the
// state it set (when it set one) and its diagnostics. The planned
// model's write-only values travel in the configuration, as they do
// from Terraform.
func runUpdate[M any](t *testing.T, r resource.Resource, prior, planned M) (M, diag.Diagnostics) {
	t.Helper()
	ctx := context.Background()
	s := resourceSchemaOf(t, r)
	res := resource.UpdateResponse{State: tfsdk.State{Schema: s}}
	r.Update(ctx, resource.UpdateRequest{
		Config: configOfModel(t, s, planned), Plan: planOf(t, s, planned), State: stateOf(t, s, prior),
	}, &res)
	var out M
	if !res.State.Raw.IsNull() {
		if diags := res.State.Get(ctx, &out); diags.HasError() {
			t.Fatal(diags)
		}
	}
	return out, res.Diagnostics
}

// runCreate applies r's Create for planned, returning the state it set
// (when it set one) and its diagnostics; the write-only values travel
// in the configuration, as for runUpdate.
func runCreate[M any](t *testing.T, r resource.Resource, planned M) (M, bool, diag.Diagnostics) {
	t.Helper()
	ctx := context.Background()
	s := resourceSchemaOf(t, r)
	res := resource.CreateResponse{State: tfsdk.State{Schema: s, Raw: tftypes.NewValue(s.Type().TerraformType(ctx), nil)}}
	r.Create(ctx, resource.CreateRequest{Config: configOfModel(t, s, planned), Plan: planOf(t, s, planned)}, &res)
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

// plannedChange is what planResourceChange planned: the planned state
// (zero for a refused plan), the diagnostics, and the attributes the
// plan replaces the resource for.
type plannedChange[M any] struct {
	model   M
	diags   []*tfprotov6.Diagnostic
	replace []string
}

// refused reports whether some error diagnostic of the plan is on
// attribute and contains text.
func (p plannedChange[M]) refused(attribute, text string) bool {
	for _, d := range p.diags {
		if d.Severity == tfprotov6.DiagnosticSeverityError && attributeName(d.Attribute) == attribute &&
			(strings.Contains(d.Summary, text) || strings.Contains(d.Detail, text)) {
			return true
		}
	}
	return false
}

// errors are the plan's error diagnostics, spelled for a test failure.
func (p plannedChange[M]) errors() []string {
	var out []string
	for _, d := range p.diags {
		if d.Severity == tfprotov6.DiagnosticSeverityError {
			out = append(out, attributeName(d.Attribute)+": "+d.Summary+": "+d.Detail)
		}
	}
	return out
}

// attributeName is the top level attribute an attribute path starts
// at, "" for none.
func attributeName(p *tftypes.AttributePath) string {
	if p == nil || len(p.Steps()) == 0 {
		return ""
	}
	if name, ok := p.Steps()[0].(tftypes.AttributeName); ok {
		return string(name)
	}
	return ""
}

// planResourceChange plans the resource typeName (r) through the
// provider server, as Terraform does: prior is the state (nil plans a
// create, as Terraform also does for the create half of a
// replacement), set the configured attributes (every other one null).
// The proposed new state is Terraform's: the configuration, with the
// prior values of the computed attributes it leaves null.
func planResourceChange[M any](t *testing.T, typeName string, r resource.Resource, prior *M, set map[string]tftypes.Value) plannedChange[M] {
	t.Helper()
	ctx := context.Background()
	s := resourceSchemaOf(t, r)
	typ := s.Type().TerraformType(ctx)
	priorRaw := tftypes.NewValue(typ, nil)
	if prior != nil {
		priorRaw = stateOf(t, s, *prior).Raw
	}
	server := providerserver.NewProtocol6(New("test")())()
	res := planThrough(t, server, typeName, s, priorRaw, rawObject(t, typ, set))
	out := plannedChange[M]{diags: res.Diagnostics}
	for _, p := range res.RequiresReplace {
		out.replace = append(out.replace, attributeName(p))
	}
	sort.Strings(out.replace)
	if res.PlannedState == nil {
		return out
	}
	if raw := unmarshalDynamic(t, typ, res.PlannedState); !raw.IsNull() {
		if diags := (tfsdk.Plan{Schema: s, Raw: raw}).Get(ctx, &out.model); diags.HasError() {
			t.Fatal(diags)
		}
	}
	return out
}

// planThrough sends server the PlanResourceChange Terraform sends for
// the resource typeName (schema s): the prior state (a null one plans
// a create), the configuration, and the proposed new state built from
// the two.
func planThrough(t *testing.T, server tfprotov6.ProviderServer, typeName string, s rschema.Schema, prior, config tftypes.Value) *tfprotov6.PlanResourceChangeResponse {
	t.Helper()
	typ := s.Type().TerraformType(context.Background())
	res, err := server.PlanResourceChange(context.Background(), &tfprotov6.PlanResourceChangeRequest{
		TypeName:         typeName,
		PriorState:       dynamicValue(t, typ, prior),
		ProposedNewState: dynamicValue(t, typ, proposedNewState(t, s, prior, config)),
		Config:           dynamicValue(t, typ, config),
	})
	if err != nil {
		t.Fatal(err)
	}
	return res
}

// dynamicValue is v as the protocol carries it.
func dynamicValue(t *testing.T, typ tftypes.Type, v tftypes.Value) *tfprotov6.DynamicValue {
	t.Helper()
	dv, err := tfprotov6.NewDynamicValue(typ, v)
	if err != nil {
		t.Fatal(err)
	}
	return &dv
}

// unmarshalDynamic is the value the protocol carries in dv, null for
// none.
func unmarshalDynamic(t *testing.T, typ tftypes.Type, dv *tfprotov6.DynamicValue) tftypes.Value {
	t.Helper()
	if dv == nil {
		return tftypes.NewValue(typ, nil)
	}
	raw, err := dv.Unmarshal(typ)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// failOnErrors fails the test with the error diagnostics of the
// protocol call named step.
func failOnErrors(t *testing.T, step string, diags []*tfprotov6.Diagnostic) {
	t.Helper()
	for _, d := range diags {
		if d.Severity == tfprotov6.DiagnosticSeverityError {
			t.Fatalf("%s: %s: %s: %s", step, attributeName(d.Attribute), d.Summary, d.Detail)
		}
	}
}

// applyThroughServer runs one `terraform apply` of the resource
// typeName (r) through the provider server, configured for a fake Core
// answering handlers: it validates and plans the configured attributes
// set from prior (nil: a create), applies the plan, and checks the new state
// against the plan as Terraform does after every apply. A value the
// plan knew must come back exactly as planned, or Terraform fails the
// apply ("Provider produced inconsistent result after apply") although
// Core made the change. The next run is checked too: a refresh, then a
// plan of the same configuration, which must change nothing.
//
// The unit tests that call Create / Update directly never meet that
// check, and a handler echoing what the test sent never meets what
// Core normalizes. So the handlers given here should store and answer
// what Core would (trimmed, in its canonical case, with the state the
// write leaves behind). Any error diagnostic fails the test. It
// returns the applied state.
func applyThroughServer[M any](t *testing.T, typeName string, r resource.Resource, prior *M, set map[string]tftypes.Value, handlers map[string]fakeHandler) M {
	t.Helper()
	ctx := context.Background()
	s := resourceSchemaOf(t, r)
	typ := s.Type().TerraformType(ctx)
	server := configuredServer(t, handlers)
	config := rawObject(t, typ, set)
	priorRaw := tftypes.NewValue(typ, nil)
	if prior != nil {
		priorRaw = stateOf(t, s, *prior).Raw
	}

	// Terraform validates the configuration before it plans.
	validated, err := server.ValidateResourceConfig(ctx, &tfprotov6.ValidateResourceConfigRequest{
		TypeName: typeName, Config: dynamicValue(t, typ, config),
		ClientCapabilities: &tfprotov6.ValidateResourceConfigClientCapabilities{WriteOnlyAttributesAllowed: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	failOnErrors(t, "validate", validated.Diagnostics)
	planned := planThrough(t, server, typeName, s, priorRaw, config)
	failOnErrors(t, "plan", planned.Diagnostics)
	plannedRaw := unmarshalDynamic(t, typ, planned.PlannedState)
	if plannedRaw.Equal(priorRaw) {
		t.Fatalf("plan: no change to apply")
	}
	applied, err := server.ApplyResourceChange(ctx, &tfprotov6.ApplyResourceChangeRequest{
		TypeName:       typeName,
		PriorState:     dynamicValue(t, typ, priorRaw),
		PlannedState:   planned.PlannedState,
		Config:         dynamicValue(t, typ, config),
		PlannedPrivate: planned.PlannedPrivate,
	})
	if err != nil {
		t.Fatal(err)
	}
	failOnErrors(t, "apply", applied.Diagnostics)
	newRaw := unmarshalDynamic(t, typ, applied.NewState)
	for _, problem := range inconsistencies("", plannedRaw, newRaw) {
		t.Errorf("Provider produced inconsistent result after apply: %s", problem)
	}

	// The next plan: Terraform refreshes the state first.
	read, err := server.ReadResource(ctx, &tfprotov6.ReadResourceRequest{
		TypeName: typeName, CurrentState: applied.NewState, Private: applied.Private,
	})
	if err != nil {
		t.Fatal(err)
	}
	failOnErrors(t, "refresh", read.Diagnostics)
	refreshed := unmarshalDynamic(t, typ, read.NewState)
	if refreshed.IsNull() {
		t.Fatalf("refresh: the applied resource is gone")
	}
	again := planThrough(t, server, typeName, s, refreshed, config)
	failOnErrors(t, "plan after the apply", again.Diagnostics)
	if againRaw := unmarshalDynamic(t, typ, again.PlannedState); !againRaw.Equal(refreshed) {
		t.Errorf("the plan after the apply changes %v", rawChanges(refreshed, againRaw))
	}

	var out M
	if diags := (tfsdk.State{Schema: s, Raw: newRaw}).Get(ctx, &out); diags.HasError() {
		t.Fatal(diags)
	}
	return out
}

// inconsistencies lists where an applied value departs from the
// planned one, as Terraform's check after an apply finds it
// (objchange.AssertObjectCompatible): a known planned value must come
// back equal, null staying null, while an unknown one may become any
// value. A set holding unknown values is not compared (Terraform
// cannot pair its elements either). `at` is the attribute path so far.
func inconsistencies(at string, planned, applied tftypes.Value) []string {
	problem := func(now string) []string {
		return []string{fmt.Sprintf("%s: was %s, but now %s", strings.TrimPrefix(at, "."), planned, now)}
	}
	switch {
	case !planned.IsKnown():
		return nil
	case !applied.IsKnown():
		return problem("unknown")
	case planned.IsNull() || applied.IsNull():
		if planned.IsNull() != applied.IsNull() {
			return problem(applied.String())
		}
		return nil
	}
	var out []string
	switch typ := planned.Type().(type) {
	case tftypes.Object:
		var p, a map[string]tftypes.Value
		_, _ = planned.As(&p), applied.As(&a)
		names := make([]string, 0, len(typ.AttributeTypes))
		for name := range typ.AttributeTypes {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			out = append(out, inconsistencies(at+"."+name, p[name], a[name])...)
		}
	case tftypes.List, tftypes.Tuple:
		var p, a []tftypes.Value
		_, _ = planned.As(&p), applied.As(&a)
		if len(p) != len(a) {
			return problem(applied.String())
		}
		for i := range p {
			out = append(out, inconsistencies(fmt.Sprintf("%s[%d]", at, i), p[i], a[i])...)
		}
	case tftypes.Map:
		var p, a map[string]tftypes.Value
		_, _ = planned.As(&p), applied.As(&a)
		if len(p) != len(a) {
			return problem(applied.String())
		}
		for key, v := range p {
			w, ok := a[key]
			if !ok {
				return problem(applied.String())
			}
			out = append(out, inconsistencies(fmt.Sprintf("%s[%q]", at, key), v, w)...)
		}
	case tftypes.Set:
		if planned.IsFullyKnown() && !planned.Equal(applied) {
			return problem(applied.String())
		}
	default:
		if !planned.Equal(applied) {
			return problem(applied.String())
		}
	}
	return out
}

// rawChanges names the top level attributes whose values differ
// between two objects of one type, with the two values.
func rawChanges(before, after tftypes.Value) []string {
	var b, a map[string]tftypes.Value
	_, _ = before.As(&b), after.As(&a)
	var changed []string
	for name, v := range b {
		if !v.Equal(a[name]) {
			changed = append(changed, fmt.Sprintf("%s (%s to %s)", name, v, a[name]))
		}
	}
	sort.Strings(changed)
	return changed
}

// proposedNewState is Terraform's proposed new state (objchange's
// ProposedNew), for the top level attributes: the configured value, or
// for a computed attribute left null, the prior one (null at creation).
func proposedNewState(t *testing.T, s rschema.Schema, prior, config tftypes.Value) tftypes.Value {
	t.Helper()
	var configured, priorValues map[string]tftypes.Value
	if err := config.As(&configured); err != nil {
		t.Fatal(err)
	}
	if !prior.IsNull() {
		if err := prior.As(&priorValues); err != nil {
			t.Fatal(err)
		}
	}
	values := make(map[string]tftypes.Value, len(configured))
	for name, v := range configured {
		values[name] = v
		if p, ok := priorValues[name]; ok && v.IsNull() && s.Attributes[name].IsComputed() {
			values[name] = p
		}
	}
	return tftypes.NewValue(config.Type(), values)
}

// refreshThroughServer refreshes the resource typeName (r) from prior
// through the provider server, as Terraform's refresh does, with the
// provider configured for the fake Core answering handlers
// (configuredServer): the refreshed state (nil when the resource is
// gone), and the diagnostics. Unlike runRead, it carries Terraform's private state,
// which a Read may write.
func refreshThroughServer[M any](t *testing.T, typeName string, r resource.Resource, prior M, handlers map[string]fakeHandler) (*M, []*tfprotov6.Diagnostic) {
	t.Helper()
	ctx := context.Background()
	server := configuredServer(t, handlers)
	s := resourceSchemaOf(t, r)
	typ := s.Type().TerraformType(ctx)
	current, err := tfprotov6.NewDynamicValue(typ, stateOf(t, s, prior).Raw)
	if err != nil {
		t.Fatal(err)
	}
	res, err := server.ReadResource(ctx, &tfprotov6.ReadResourceRequest{TypeName: typeName, CurrentState: &current})
	if err != nil {
		t.Fatal(err)
	}
	if res.NewState == nil {
		return nil, res.Diagnostics
	}
	raw, err := res.NewState.Unmarshal(typ)
	if err != nil {
		t.Fatal(err)
	}
	if raw.IsNull() {
		return nil, res.Diagnostics
	}
	var out M
	if diags := (tfsdk.State{Schema: s, Raw: raw}).Get(ctx, &out); diags.HasError() {
		t.Fatal(diags)
	}
	return &out, res.Diagnostics
}

// configuredServer is the provider server, configured as Terraform
// configures it, for a fake Core answering handlers. The provider
// logs in with the signing key and `token_login` on (the default is
// off, which the signing key tests here and the client's cover): its
// first request makes an api token, which the guard of the fake Core
// (signedOnly) makes and then takes in place of a signature.
func configuredServer(t *testing.T, handlers map[string]fakeHandler) tfprotov6.ProviderServer {
	t.Helper()
	ctx := context.Background()
	srv, guard, _ := newSignedServer(t, &fakeCore{t: t, handlers: handlers})
	t.Cleanup(func() {
		if minted, _ := guard.tokens.counts(); minted != 1 {
			t.Errorf("the provider made %d api tokens, want 1", minted)
		}
	})

	server := providerserver.NewProtocol6(New("test")())()
	schemas, err := server.GetProviderSchema(ctx, &tfprotov6.GetProviderSchemaRequest{})
	if err != nil {
		t.Fatal(err)
	}
	providerType := schemas.Provider.ValueType()
	config, err := tfprotov6.NewDynamicValue(providerType, rawObject(t, providerType, map[string]tftypes.Value{
		"address": tfString(srv.URL), "signing_key": tfString(testSigningKey), "token_login": tfBool(true),
	}))
	if err != nil {
		t.Fatal(err)
	}
	configured, err := server.ConfigureProvider(ctx, &tfprotov6.ConfigureProviderRequest{Config: &config})
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range configured.Diagnostics {
		if d.Severity == tfprotov6.DiagnosticSeverityError {
			t.Fatalf("configure: %s: %s", d.Summary, d.Detail)
		}
	}
	return server
}
