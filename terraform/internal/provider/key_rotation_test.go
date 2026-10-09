package provider

import (
	"fmt"
	"net/http"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	"github.com/moghtech/terraform-provider-cicada/internal/client"
)

// attributeValues maps a model's attributes by name, including those
// of an embedded model (eg. the record model a resource shares with
// its data source, which is unexported: reflect refuses to hand out
// the embedded value itself, but not its exported fields).
func attributeValues(model any) map[string]attr.Value {
	out := map[string]attr.Value{}
	var walk func(v reflect.Value)
	walk = func(v reflect.Value) {
		for i := 0; i < v.NumField(); i++ {
			field := v.Type().Field(i)
			switch {
			case field.Anonymous && field.Type.Kind() == reflect.Struct:
				walk(v.Field(i))
			case field.IsExported():
				if value, ok := v.Field(i).Interface().(attr.Value); ok {
					out[field.Tag.Get("tfsdk")] = value
				}
			}
		}
	}
	walk(reflect.ValueOf(model))
	return out
}

// sortedNames lists the names of values matching keep, sorted and
// comma separated.
func sortedNames(values map[string]attr.Value, keep func(string, attr.Value) bool) string {
	var names []string
	for name, value := range values {
		if keep(name, value) {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	return strings.Join(names, ",")
}

// unknownAttributes lists the attributes a planned model holds as
// unknown, by name, sorted and comma separated.
func unknownAttributes(model any) string {
	return sortedNames(attributeValues(model), func(_ string, value attr.Value) bool { return value.IsUnknown() })
}

// changedAttributes lists the attributes a planned model changes from
// the prior state, by name, sorted and comma separated: "" is a plan
// Terraform shows as "No changes".
func changedAttributes(prior, planned any) string {
	before := attributeValues(prior)
	return sortedNames(attributeValues(planned), func(name string, value attr.Value) bool {
		return !value.Equal(before[name])
	})
}

// conformsToPlan fails the test for every attribute the plan knew
// which the applied state contradicts: what Terraform reports as
// "Provider produced inconsistent result after apply".
func conformsToPlan(t *testing.T, name string, planned, applied any) {
	t.Helper()
	after := attributeValues(applied)
	contradicted := sortedNames(attributeValues(planned), func(attribute string, value attr.Value) bool {
		return !value.IsUnknown() && !value.Equal(after[attribute])
	})
	for _, attribute := range strings.Split(contradicted, ",") {
		if attribute != "" {
			t.Errorf("%s: %s planned %v, applied %v", name, attribute, attributeValues(planned)[attribute], after[attribute])
		}
	}
}

// warnings are the plan's warning diagnostics, spelled for a test
// failure.
func (p plannedChange[M]) warnings() []string {
	var out []string
	for _, d := range p.diags {
		if d.Severity == tfprotov6.DiagnosticSeverityWarning {
			out = append(out, attributeName(d.Attribute)+": "+d.Summary+": "+d.Detail)
		}
	}
	return out
}

// partialRotationError is Cicada Core's answer to a filesystem /
// environment key rotation failing part way, after it moved the key
// column.
func partialRotationError(noun, container string) map[string]any {
	return map[string]any{"error": "Rotated 1 of 3 " + noun + "s; the rest keep their previous key. Fix the cause " +
		"and save the " + container + "'s encryption key again to rotate the remainder: Failed to rotate " + noun +
		" 'DB': The encryption key awaits initialization"}
}

// TestUnfinishedRotationPlansAnUpdate checks an environment / a
// filesystem whose last key rotation failed part way (Core moved the
// key column, and the record counts what kept a previous key) plans an
// update, whether the configuration names `encryption_key` or leaves it
// to state: the count unknown, along with exactly the attributes an
// ordinary update plans unknown (so the update's answer contradicts no
// planned value), and a warning saying why the resource updates. A
// finished rotation plans no change.
func TestUnfinishedRotationPlansAnUpdate(t *testing.T) {
	str := types.StringValue
	environment := func(unrotated int64) environmentResourceModel {
		return environmentResourceModel{
			Id: str("env_1"), Name: str("prod"), Parent: types.StringNull(), Path: str("prod"), Description: str(""),
			EncryptionKey: str("enckey_2"), UnrotatedSecrets: types.Int64Value(unrotated),
			CreatedAt: str(testTime), UpdatedAt: str(testTime),
		}
	}
	filesystem := func(unrotated int64) filesystemModel {
		m := filesystemValue()
		m.EncryptionKey, m.UnrotatedNodes = str("enckey_2"), types.Int64Value(unrotated)
		m = withNullCollections(m)
		m.SourceEnvironments = mustList(t)
		return m
	}
	environmentConfig := map[string]tftypes.Value{"name": tfString("prod")}
	filesystemConfig := map[string]tftypes.Value{
		"name": tfString("app"), "filesystem_provider": tfString("fsprov_1"), "repo": tfString("org/configs"),
		"checkpointing": tfString("Enabled"), "interpolation": tfString("Brackets"),
	}
	withKey := func(config map[string]tftypes.Value) map[string]tftypes.Value {
		return merge(config, map[string]tftypes.Value{"encryption_key": tfString("enckey_2")})
	}

	// plan plans a resource from a prior state with the configured
	// attributes: its unknown attributes, warnings, and whether it
	// plans the prior state as it is.
	type planned struct {
		unknown   string
		warnings  []string
		unchanged bool
	}
	planEnvironment := func(t *testing.T, unrotated int64, config map[string]tftypes.Value) planned {
		prior := environment(unrotated)
		out := planResourceChange(t, "cicada_environment", &environmentResource{}, &prior, config)
		failOn(t, out.errors())
		if len(out.replace) > 0 {
			t.Fatalf("replaced for %v", out.replace)
		}
		return planned{unknownAttributes(out.model), out.warnings(), out.model == prior}
	}
	planFilesystem := func(t *testing.T, unrotated int64, config map[string]tftypes.Value) planned {
		prior := filesystem(unrotated)
		out := planResourceChange(t, "cicada_filesystem", &filesystemResource{}, &prior, config)
		failOn(t, out.errors())
		if len(out.replace) > 0 {
			t.Fatalf("replaced for %v", out.replace)
		}
		return planned{unknownAttributes(out.model), out.warnings(), reflect.DeepEqual(out.model, prior)}
	}

	for _, c := range []struct {
		name  string
		count string
		plan  func(*testing.T, int64, map[string]tftypes.Value) planned
		// config is the configuration matching the prior state, and
		// change an unrelated change to it.
		config, change map[string]tftypes.Value
		says           string
	}{
		{"cicada_environment", "unrotated_secrets", planEnvironment, environmentConfig,
			map[string]tftypes.Value{"description": tfString("x")}, "2 secret(s) in environment env_1"},
		{"cicada_filesystem", "unrotated_nodes", planFilesystem, filesystemConfig,
			map[string]tftypes.Value{"checkpointing": tfString("Disabled")}, "2 node(s) on filesystem fs_1"},
	} {
		for _, config := range []map[string]tftypes.Value{c.config, withKey(c.config)} {
			// What an ordinary update plans unknown (the count is
			// planned from state there: the key stays), with the count.
			update := c.plan(t, 0, merge(config, c.change))
			if strings.Contains(update.unknown, c.count) {
				t.Errorf("%s: an ordinary update plans the count unknown: %q", c.name, update.unknown)
			}
			names := append(strings.Split(update.unknown, ","), c.count)
			sort.Strings(names)
			want := strings.Join(names, ",")
			if len(names) < 2 {
				t.Fatalf("%s: an ordinary update plans unknown %q", c.name, update.unknown)
			}
			pending := c.plan(t, 2, config)
			if pending.unknown != want {
				t.Errorf("%s: an unfinished rotation plans unknown %q, want %q", c.name, pending.unknown, want)
			}
			if len(pending.warnings) != 1 || !strings.Contains(pending.warnings[0], c.count+": Unfinished encryption key rotation") ||
				!strings.Contains(pending.warnings[0], c.says) || !strings.Contains(pending.warnings[0], "saves the") {
				t.Errorf("%s: warnings %v", c.name, pending.warnings)
			}
			// The pending rotation rides along with other changes too.
			if alongside := c.plan(t, 2, merge(config, c.change)); alongside.unknown != want {
				t.Errorf("%s: an update alongside plans unknown %q, want %q", c.name, alongside.unknown, want)
			}
			if finished := c.plan(t, 0, config); !finished.unchanged || len(finished.warnings) > 0 {
				t.Errorf("%s: a finished rotation plans unknown %q, warnings %v", c.name, finished.unknown, finished.warnings)
			}
		}
	}
}

// TestUnrotatedCountPlannedFromStateUnlessTheKeyChanges checks an
// environment's / a filesystem's count of rows under another key is
// planned from state by an update which keeps the key, whether the
// configuration names `encryption_key` or leaves it out (planned from
// state by its UseStateForUnknown, which the count's modifier only sees
// as the framework's unknown), and unknown when the key changes or is
// not known yet: that update rotates, and Core answers the count anew.
func TestUnrotatedCountPlannedFromStateUnlessTheKeyChanges(t *testing.T) {
	str := types.StringValue
	environment := environmentResourceModel{
		Id: str("env_1"), Name: str("prod"), Parent: types.StringNull(), Path: str("prod"), Description: str(""),
		EncryptionKey: str("enckey_2"), UnrotatedSecrets: types.Int64Value(0), CreatedAt: str(testTime), UpdatedAt: str(testTime),
	}
	filesystem := filesystemValue()
	filesystem.EncryptionKey = str("enckey_2")
	filesystem = withNullCollections(filesystem)
	filesystem.SourceEnvironments = mustList(t)
	for _, r := range []struct {
		name string
		// update is an unrelated change, the key left out.
		update map[string]tftypes.Value
		count  func(set map[string]tftypes.Value) types.Int64
	}{
		{"cicada_environment", map[string]tftypes.Value{"name": tfString("prod"), "description": tfString("x")},
			func(set map[string]tftypes.Value) types.Int64 {
				out := planResourceChange(t, "cicada_environment", &environmentResource{}, &environment, set)
				failOn(t, out.errors())
				return out.model.UnrotatedSecrets
			}},
		{"cicada_filesystem", map[string]tftypes.Value{
			"name": tfString("app"), "filesystem_provider": tfString("fsprov_1"), "repo": tfString("org/configs"),
			"checkpointing": tfString("Disabled"), "interpolation": tfString("Brackets"),
		}, func(set map[string]tftypes.Value) types.Int64 {
			out := planResourceChange(t, "cicada_filesystem", &filesystemResource{}, &filesystem, set)
			failOn(t, out.errors())
			return out.model.UnrotatedNodes
		}},
	} {
		for _, c := range []struct {
			name string
			key  map[string]tftypes.Value
			want types.Int64
		}{
			{"key left out", nil, types.Int64Value(0)},
			{"key unchanged", map[string]tftypes.Value{"encryption_key": tfString("enckey_2")}, types.Int64Value(0)},
			{"key changed", map[string]tftypes.Value{"encryption_key": tfString("enckey_3")}, types.Int64Unknown()},
			{"key not known yet", map[string]tftypes.Value{"encryption_key": tfUnknownString()}, types.Int64Unknown()},
		} {
			if count := r.count(merge(r.update, c.key)); !count.Equal(c.want) {
				t.Errorf("%s: %s: planned count %v, want %v", r.name, c.name, count, c.want)
			}
		}
	}
}

// TestUnfinishedRotationFinishedByTheNextApply follows a rotation
// failing part way to its end, as Terraform runs it: the update moving
// an environment onto a new key fails (Core moved the key column and
// counts the secrets left behind) and says the next apply finishes it,
// the refresh reads the moved key and the count, the next plan updates
// the environment, and its apply sends the key again, which rotates
// the remainder; then the plan is clean. A filesystem sends its key
// again the same way, and warns when a rotation answered without an
// error still leaves nodes behind (written concurrently).
func TestUnfinishedRotationFinishedByTheNextApply(t *testing.T) {
	str := types.StringValue
	stored := client.Environment{
		Id: "env_1", Name: "prod", Path: "prod", EncryptionKey: ptr("enckey_1"), CreatedAt: testTime, UpdatedAt: testTime,
	}
	failing, updates := true, 0
	fake, c := newFakeCore(t, map[string]fakeHandler{
		"/write/UpdateEnvironment": func(params map[string]any) (int, any) {
			// Every update bumps `updated_at`.
			updates++
			stored.UpdatedAt = fmt.Sprintf("2026-01-%02dT00:00:00Z", 1+updates)
			key, ok := params["encryption_key"].(string)
			if !ok {
				return http.StatusOK, stored
			}
			// The key column moves first, the rotation runs last.
			stored.EncryptionKey = &key
			if failing {
				stored.UnrotatedSecrets = 2
				return http.StatusInternalServerError, partialRotationError("secret", "environment")
			}
			stored.UnrotatedSecrets = 0
			return http.StatusOK, stored
		},
		"/read/GetEnvironment": func(map[string]any) (int, any) { return http.StatusOK, stored },
	})
	r := &environmentResource{baseResource{client: c}}
	prior := environmentResourceModel{
		Id: str("env_1"), Name: str("prod"), Parent: types.StringNull(), Path: str("prod"), Description: str(""),
		EncryptionKey: str("enckey_1"), UnrotatedSecrets: types.Int64Value(0), CreatedAt: str(testTime), UpdatedAt: str(testTime),
	}
	config := map[string]tftypes.Value{"name": tfString("prod"), "encryption_key": tfString("enckey_2")}

	// The rotation onto enckey_2 fails part way. The framework keeps
	// the prior state on an error.
	rotation := planResourceChange(t, "cicada_environment", &environmentResource{}, &prior, config)
	failOn(t, rotation.errors())
	if _, diags := runUpdate(t, r, prior, rotation.model); !errorsContain(diags, "the rest keep their previous key") ||
		!errorsContain(diags, "the next apply saves it again") {
		t.Fatalf("failed rotation: %v", diags)
	}

	// The refresh reads where Core left it.
	refreshed, kept, diags := runRead(t, r, prior)
	if !kept || diags.HasError() || refreshed.EncryptionKey.ValueString() != "enckey_2" || refreshed.UnrotatedSecrets.ValueInt64() != 2 {
		t.Fatalf("refresh: kept=%v %v: %+v", kept, diags, refreshed)
	}

	// The next plan updates the environment, and its apply sends the
	// key again.
	finish := planResourceChange(t, "cicada_environment", &environmentResource{}, &refreshed, config)
	failOn(t, finish.errors())
	if !finish.model.UnrotatedSecrets.IsUnknown() || len(finish.warnings()) != 1 {
		t.Fatalf("plan after the failure: unrotated_secrets %v, warnings %v", finish.model.UnrotatedSecrets, finish.warnings())
	}
	failing = false
	fake.reset()
	out, diags := runUpdate(t, r, refreshed, finish.model)
	if diags.HasError() || len(diags.Warnings()) > 0 {
		t.Fatalf("finishing apply: %v", diags)
	}
	if sent := fake.sent("/write/UpdateEnvironment"); keysOf(sent) != "encryption_key,id" || sent["encryption_key"] != "enckey_2" {
		t.Errorf("finishing apply sent %v", sent)
	}
	conformsToPlan(t, "finishing apply", finish.model, out)
	if out.UnrotatedSecrets.ValueInt64() != 0 || out.EncryptionKey.ValueString() != "enckey_2" {
		t.Errorf("finished state: %+v", out)
	}

	// Then the plan is clean, and an unrelated update leaves the key out.
	if clean := planResourceChange(t, "cicada_environment", &environmentResource{}, &out, config); clean.model != out ||
		len(clean.warnings()) > 0 {
		t.Errorf("plan after the finish: %+v, warnings %v", clean.model, clean.warnings())
	}
	renamed := planResourceChange(t, "cicada_environment", &environmentResource{}, &out,
		merge(config, map[string]tftypes.Value{"name": tfString("production")}))
	fake.reset()
	if _, diags := runUpdate(t, r, out, renamed.model); diags.HasError() {
		t.Fatal(diags)
	}
	if keys := keysOf(fake.sent("/write/UpdateEnvironment")); keys != "id,name" {
		t.Errorf("unrelated update body keys %s", keys)
	}

	// A filesystem: the plan after a failed rotation sends the key
	// again; nodes written during the rotation, left behind without an
	// error, warn that the next plan saves it again.
	unrotated := int64(1)
	fsFake, fsClient := newFakeCore(t, map[string]fakeHandler{
		"/write/UpdateFilesystem": func(map[string]any) (int, any) {
			return http.StatusOK, client.Filesystem{
				Id: "fs_1", Name: "app", Checkpointing: "Enabled", Interpolation: "Brackets", EncryptionKey: ptr("enckey_2"),
				UnrotatedNodes: unrotated, Provider: ptr("fsprov_1"), Repo: ptr("org/configs"),
				Link: ptr("https://github.com/org/configs"), SourceEnvironments: []string{},
				CreatedAt: testTime, UpdatedAt: "2026-01-02T00:00:00Z",
			}
		},
	})
	fs := filesystemValue()
	fs.EncryptionKey, fs.UnrotatedNodes = str("enckey_2"), types.Int64Value(3)
	fs = withNullCollections(fs)
	fs.SourceEnvironments = mustList(t)
	fsPlan := planResourceChange(t, "cicada_filesystem", &filesystemResource{}, &fs, map[string]tftypes.Value{
		"name": tfString("app"), "filesystem_provider": tfString("fsprov_1"), "repo": tfString("org/configs"),
		"checkpointing": tfString("Enabled"), "interpolation": tfString("Brackets"),
	})
	failOn(t, fsPlan.errors())
	fsOut, diags := runUpdate(t, &filesystemResource{baseResource{client: fsClient}}, fs, fsPlan.model)
	if diags.HasError() || !warningsContain(diags, "1 node(s) on filesystem fs_1") || !warningsContain(diags, "The next plan saves") {
		t.Errorf("filesystem finishing apply: %v", diags)
	}
	if sent := fsFake.sent("/write/UpdateFilesystem"); sent["encryption_key"] != "enckey_2" {
		t.Errorf("filesystem finishing apply sent %v", sent)
	}
	conformsToPlan(t, "filesystem finishing apply", fsPlan.model, fsOut)
	if fsOut.UnrotatedNodes.ValueInt64() != 1 {
		t.Errorf("filesystem state: unrotated_nodes %v", fsOut.UnrotatedNodes)
	}
}
