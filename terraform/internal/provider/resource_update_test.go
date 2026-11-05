package provider

import (
	"context"
	"fmt"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/providerserver"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	"github.com/moghtech/terraform-provider-cicada/internal/client"
)

const testTime = "2026-01-01T00:00:00Z"

func ptr[T any](v T) *T { return &v }

// mustSet is stringSetValue for tests.
func mustSet(t *testing.T, items ...string) types.Set {
	t.Helper()
	var diags diag.Diagnostics
	s := stringSetValue(context.Background(), items, &diags)
	if diags.HasError() {
		t.Fatal(diags)
	}
	return s
}

// mustList is stringListValue for tests.
func mustList(t *testing.T, items ...string) types.List {
	t.Helper()
	var diags diag.Diagnostics
	l := stringListValue(context.Background(), items, &diags)
	if diags.HasError() {
		t.Fatal(diags)
	}
	return l
}

// updateCase is one Update run: the prior state and the plan, and the
// exact keys the update body must carry.
type updateCase[M any] struct {
	name           string
	prior, planned M
	keys           string
}

// ---------------------------------------------------------------------------
// cicada_secret_mapping

func secretMappingValue() secretMappingModel {
	return secretMappingModel{
		Id: types.StringValue("secmap_1"), Name: types.StringValue("vault"),
		Environment: types.StringValue("env_1"), EnvironmentName: types.StringValue("app"),
		ProviderId: types.StringValue("prov_1"), Position: types.Int64Value(0),
		Mode: types.StringValue("Path"), Path: types.StringValue("secret/app"), Field: types.StringValue("password"),
		CreatedAt: types.StringValue(testTime), UpdatedAt: types.StringValue(testTime),
	}
}

// TestSecretMappingUpdateSendsOnlyChanges checks every field travels
// only when it changes, and a dropped `field` goes as "" (back to the
// `value` default).
func TestSecretMappingUpdateSendsOnlyChanges(t *testing.T) {
	fake, c := newFakeCore(t, map[string]fakeHandler{
		"/write/UpdateSecretMapping": respond(client.SecretMapping{
			Id: "secmap_1", Name: "vault", Environment: "env_2", EnvironmentName: "app/prod",
			Provider: "prov_1", Mode: "Path", Path: "secret/app", CreatedAt: testTime, UpdatedAt: testTime,
		}),
	})
	r := &secretMappingResource{baseResource{client: c}}
	moved := secretMappingValue()
	moved.Environment = types.StringValue("env_2")
	moved.EnvironmentName = types.StringUnknown()
	moved.Field = types.StringNull()
	_, diags := runUpdate(t, r, secretMappingValue(), moved)
	if diags.HasError() {
		t.Fatal(diags)
	}
	body := fake.sent("/write/UpdateSecretMapping")
	if keys := keysOf(body); keys != "environment,field,id" || body["field"] != "" || body["environment"] != "env_2" {
		t.Errorf("move body: %v", body)
	}
}

// cicadaMappingValue is a mapping on a Cicada provider (Map mode, no
// field) with the given configured path.
func cicadaMappingValue(path string) secretMappingModel {
	m := secretMappingValue()
	m.Mode, m.Path, m.Field = types.StringValue("Map"), types.StringValue(path), types.StringNull()
	return m
}

// storedMapping is the mapping Core returns, with the given stored
// path.
func storedMapping(path string) client.SecretMapping {
	return client.SecretMapping{
		Id: "secmap_1", Name: "vault", Environment: "env_1", EnvironmentName: "app",
		Provider: "prov_1", Mode: "Map", Path: path, CreatedAt: testTime, UpdatedAt: testTime,
	}
}

// TestMappingPath checks which API paths keep the prior spelling: only
// the one Core's trim (surrounding whitespace, then `/`) makes of it.
func TestMappingPath(t *testing.T) {
	for _, tc := range []struct {
		name  string
		prior types.String
		api   string
		want  string
	}{
		{"same", types.StringValue("app/prod"), "app/prod", "app/prod"},
		{"trailing slash trimmed", types.StringValue("app/prod/"), "app/prod", "app/prod/"},
		{"surrounding slashes trimmed", types.StringValue("/app/prod/"), "app/prod", "/app/prod/"},
		{"barbican prefix kept", types.StringValue("app/"), "app/", "app/"},
		{"different path", types.StringValue("app/prod/"), "app/staging", "app/staging"},
		{"api adds a slash", types.StringValue("app/prod"), "app/prod/", "app/prod/"},
		{"inner difference", types.StringValue("/app//prod/"), "app/prod", "app/prod"},
		{"null prior (import)", types.StringNull(), "app/prod", "app/prod"},
		{"unknown prior", types.StringUnknown(), "app/prod", "app/prod"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := mappingPath(tc.api, tc.prior); !got.Equal(types.StringValue(tc.want)) {
				t.Errorf("mappingPath(%q, %v) = %v, want %q", tc.api, tc.prior, got, tc.want)
			}
		})
	}
}

// TestSecretMappingCicadaPathSpelling checks a Cicada mapping's path
// configured with surrounding slashes keeps the configured spelling in
// state through Create, Read and Update (Core stores it trimmed, which
// would otherwise be an inconsistent result / a perpetual diff), while
// a genuinely different path from Core still replaces the state value.
func TestSecretMappingCicadaPathSpelling(t *testing.T) {
	stored := storedMapping("app/prod")
	fake, c := newFakeCore(t, map[string]fakeHandler{
		"/write/CreateSecretMapping": func(map[string]any) (int, any) { return http.StatusOK, stored },
		"/read/GetSecretMapping":     func(map[string]any) (int, any) { return http.StatusOK, stored },
		"/write/UpdateSecretMapping": func(map[string]any) (int, any) { return http.StatusOK, stored },
	})
	r := &secretMappingResource{baseResource{client: c}}

	planned := cicadaMappingValue("app/prod/")
	planned.Id, planned.EnvironmentName = types.StringUnknown(), types.StringUnknown()
	planned.CreatedAt, planned.UpdatedAt = types.StringUnknown(), types.StringUnknown()
	out, _, diags := runCreate(t, r, planned)
	if diags.HasError() {
		t.Fatal(diags)
	}
	if got := fake.sent("/write/CreateSecretMapping")["path"]; got != "app/prod/" {
		t.Errorf("create sent path %v", got)
	}
	if out.Path.ValueString() != "app/prod/" || out.Id.ValueString() != "secmap_1" {
		t.Errorf("create state: %+v", out)
	}

	// A refresh keeps the configured spelling: no diff on the next plan.
	out, kept, diags := runRead(t, r, cicadaMappingValue("app/prod/"))
	if !kept || diags.HasError() {
		t.Fatal(kept, diags)
	}
	if out.Path.ValueString() != "app/prod/" {
		t.Errorf("read state path %v", out.Path)
	}

	// Drift: the remote now names another environment.
	stored = storedMapping("app/staging")
	out, _, diags = runRead(t, r, cicadaMappingValue("app/prod/"))
	if diags.HasError() {
		t.Fatal(diags)
	}
	if out.Path.ValueString() != "app/staging" {
		t.Errorf("drifted read state path %v", out.Path)
	}

	// An update to a slashed spelling is sent as configured and kept.
	stored = storedMapping("app/prod")
	out, diags = runUpdate(t, r, cicadaMappingValue("app/staging"), cicadaMappingValue("/app/prod/"))
	if diags.HasError() {
		t.Fatal(diags)
	}
	if body := fake.sent("/write/UpdateSecretMapping"); keysOf(body) != "id,path" || body["path"] != "/app/prod/" {
		t.Errorf("update body: %v", body)
	}
	if out.Path.ValueString() != "/app/prod/" {
		t.Errorf("update state path %v", out.Path)
	}
}

// TestSecretMappingMoveResendsSlashedPath checks a provider move
// resends an unchanged path only when state may hold a spelling Core
// stored trimmed, so the new provider gets the configured path.
func TestSecretMappingMoveResendsSlashedPath(t *testing.T) {
	fake, c := newFakeCore(t, map[string]fakeHandler{
		"/write/UpdateSecretMapping": respond(storedMapping("app/prod")),
	})
	r := &secretMappingResource{baseResource{client: c}}
	for _, tc := range []struct {
		path, keys string
	}{
		{"app/prod", "id,provider"},
		{"app/prod/", "id,path,provider"},
		{"/app/prod", "id,path,provider"},
	} {
		prior, moved := cicadaMappingValue(tc.path), cicadaMappingValue(tc.path)
		moved.ProviderId = types.StringValue("prov_2")
		if _, diags := runUpdate(t, r, prior, moved); diags.HasError() {
			t.Fatal(diags)
		}
		body := fake.sent("/write/UpdateSecretMapping")
		if keys := keysOf(body); keys != tc.keys || (body["path"] != nil && body["path"] != tc.path) {
			t.Errorf("move with path %q: body %v", tc.path, body)
		}
	}
}

// ---------------------------------------------------------------------------
// cicada_filesystem

func filesystemValue() filesystemModel {
	return filesystemModel{
		Id: types.StringValue("fs_1"), Name: types.StringValue("app"),
		Checkpointing: types.StringValue("Enabled"), Interpolation: types.StringValue("Brackets"),
		EncryptionKey: types.StringValue("enckey_1"), UnrotatedNodes: types.Int64Value(0),
		ProviderId: types.StringValue("prov_1"), Repo: types.StringValue("org/configs"),
		Link: types.StringValue("https://github.com/org/configs"), Subpath: types.StringValue(""),
		CreatedAt: types.StringValue(testTime), UpdatedAt: types.StringValue(testTime),
	}
}

// TestFilesystemUpdateBody checks a field only travels when it changes
// (a rename alone takes `filesystem:rename`, the rotation-triggering
// `encryption_key` and the verification-triggering source fields
// more), and a dropped source goes as clear_source.
func TestFilesystemUpdateBody(t *testing.T) {
	fake, c := newFakeCore(t, map[string]fakeHandler{
		"/write/UpdateFilesystem": respond(client.Filesystem{
			Id: "fs_1", Name: "app", Checkpointing: "Enabled", Interpolation: "Brackets",
			EncryptionKey: ptr("enckey_1"), CreatedAt: testTime, UpdatedAt: testTime,
		}),
	})
	r := &filesystemResource{baseResource{client: c}}
	renamed := filesystemValue()
	renamed.Name = types.StringValue("app2")
	configured := filesystemValue()
	configured.Checkpointing, configured.Interpolation = types.StringValue("Disabled"), types.StringValue("Disabled")
	rotated := filesystemValue()
	rotated.EncryptionKey = types.StringValue("enckey_2")
	branch := filesystemValue()
	branch.GitRef = types.StringValue("main")
	released := filesystemValue()
	released.ProviderId, released.Repo = types.StringNull(), types.StringNull()
	raw := filesystemValue()
	raw.SourceEnvironments = mustList(t)
	rendered := filesystemValue()
	rendered.SourceEnvironments = mustList(t, "env_1", "app/prod")
	reordered := filesystemValue()
	reordered.SourceEnvironments = mustList(t, "app/prod", "env_1")
	// moved is m on another provider, the other fields kept.
	moved := func(m filesystemModel) filesystemModel {
		m.ProviderId = types.StringValue("prov_2")
		return m
	}
	cases := []updateCase[filesystemModel]{
		{"rename", filesystemValue(), renamed, "id,name"},
		{"settings", filesystemValue(), configured, "checkpointing,id,interpolation"},
		{"rotation", filesystemValue(), rotated, "encryption_key,id"},
		{"git ref", filesystemValue(), branch, "git_ref,id"},
		{"source dropped", filesystemValue(), released, "clear_source,id"},
		{"raw", raw, raw, "id"},
		{"rendered", rendered, rendered, "id"},
		{"environments", raw, rendered, "id,source_environments"},
		{"environments reordered", rendered, reordered, "id,source_environments"},
		{"environments cleared", rendered, raw, "id,source_environments"},
		// A new provider carries a kept git_ref / list along, so Core
		// refuses one the new kind does not take instead of dropping
		// it.
		{"provider moved", filesystemValue(), moved(filesystemValue()), "id,provider"},
		{"provider moved, raw", raw, moved(raw), "id,provider"},
		{"provider moved, git ref kept", branch, moved(branch), "git_ref,id,provider"},
		{"provider moved, environments kept", rendered, moved(rendered), "id,provider,source_environments"},
	}
	for _, uc := range cases {
		fake.reset()
		_, _ = runUpdate(t, r, uc.prior, uc.planned)
		body := fake.sent("/write/UpdateFilesystem")
		if keys := keysOf(body); keys != uc.keys {
			t.Errorf("%s: body keys %s, want %s", uc.name, keys, uc.keys)
		}
		// The list travels whole, in order; a cleared one as [] (a
		// null would keep the current list).
		if v, sent := body["source_environments"]; sent {
			var want []any
			for _, e := range uc.planned.SourceEnvironments.Elements() {
				want = append(want, e.(types.String).ValueString())
			}
			if got, ok := v.([]any); !ok || fmt.Sprint(got) != fmt.Sprint(want) {
				t.Errorf("%s: source_environments %#v, want %v", uc.name, v, want)
			}
		}
	}
}

// TestFilesystemCreateSourceEnvironments checks the create body
// carries `source_environments` only for a rendered source, and the
// state takes the list Core stored.
func TestFilesystemCreateSourceEnvironments(t *testing.T) {
	stored := client.Filesystem{
		Id: "fs_1", Name: "app", Checkpointing: "Enabled", Interpolation: "Brackets",
		EncryptionKey: ptr("enckey_1"), Provider: ptr("prov_1"), Repo: ptr("fs_remote"),
		CreatedAt: testTime, UpdatedAt: testTime,
	}
	fake, c := newFakeCore(t, map[string]fakeHandler{
		"/write/CreateFilesystem": func(map[string]any) (int, any) { return http.StatusOK, stored },
	})
	r := &filesystemResource{baseResource{client: c}}
	planned := filesystemValue()
	planned.Id, planned.Link = types.StringUnknown(), types.StringUnknown()
	planned.Repo, planned.SourceEnvironments = types.StringValue("fs_remote"), mustList(t)
	out, _, diags := runCreate(t, r, planned)
	if diags.HasError() {
		t.Fatal(diags)
	}
	if _, sent := fake.sent("/write/CreateFilesystem")["source_environments"]; sent {
		t.Errorf("a raw source sent source_environments: %v", fake.sent("/write/CreateFilesystem"))
	}
	if !out.SourceEnvironments.Equal(mustList(t)) {
		t.Errorf("raw state: %v", out.SourceEnvironments)
	}

	stored.SourceEnvironments = []string{"env_1", "app/prod"}
	planned.SourceEnvironments = mustList(t, "env_1", "app/prod")
	out, _, diags = runCreate(t, r, planned)
	if diags.HasError() {
		t.Fatal(diags)
	}
	if got := fake.sent("/write/CreateFilesystem")["source_environments"]; fmt.Sprint(got) != "[env_1 app/prod]" {
		t.Errorf("rendered source sent %v", got)
	}
	if !out.SourceEnvironments.Equal(planned.SourceEnvironments) {
		t.Errorf("rendered state: %v", out.SourceEnvironments)
	}
}

// ---------------------------------------------------------------------------
// cicada_node

func nodeValue(data *string) nodeModel {
	return nodeModel{
		Id: types.StringValue("node_1"), Filesystem: types.StringValue("fs_1"), Parent: types.Int64Value(1),
		Name: types.StringValue("app.env"), Kind: types.StringValue("File"), Perm: types.StringValue("0644"),
		Checkpointing: types.StringValue("Inherit"), Interpolation: types.StringValue("Inherit"),
		Data: types.StringPointerValue(data), EncryptionKey: types.StringValue("enckey_1"),
		Inode: types.Int64Value(2), CreatedAt: types.StringValue(testTime), UpdatedAt: types.StringValue(testTime),
	}
}

// TestNodeUpdateWritesDataSeparately checks the contents only go out
// (as their own UpdateNodeData write) when they change, and that an
// unchanged value stays as planned in state; UpdateNode only goes out
// with the metadata fields that changed (a sent `parent` takes the
// filesystem's tree lock), so a data-only change is one write, and
// dropping `data` from the config (unmanaged) writes nothing.
func TestNodeUpdateWritesDataSeparately(t *testing.T) {
	stored := client.Node{
		Id: "node_1", Filesystem: "fs_1", Inode: 2, Parent: 1, Name: "app.env", Perm: ptr[uint16](0o644),
		Kind: "File", Checkpointing: "Inherit", Interpolation: "Inherit", EncryptionKey: ptr("enckey_1"),
		Data: ptr("drifted"), CreatedAt: testTime, UpdatedAt: testTime,
	}
	written := stored
	written.Data = ptr("B=2")
	fake, c := newFakeCore(t, map[string]fakeHandler{
		"/write/UpdateNode":     respond(stored),
		"/write/UpdateNodeData": respond(written),
	})
	r := &nodeResource{baseResource{client: c}}

	renamed := nodeValue(ptr("A=1"))
	renamed.Name = types.StringValue("app.env")
	renamed.Perm = types.StringValue("0600")
	out, diags := runUpdate(t, r, nodeValue(ptr("A=1")), renamed)
	if diags.HasError() {
		t.Fatal(diags)
	}
	if paths := strings.Join(fake.paths(), " "); paths != "/write/UpdateNode" {
		t.Errorf("unchanged data was written: %s", paths)
	}
	if keys := keysOf(fake.sent("/write/UpdateNode")); keys != "id,perm" {
		t.Errorf("metadata body keys %s, want only the changed perm", keys)
	}
	if out.Data.ValueString() != "A=1" {
		t.Errorf("state data %q, want the planned value", out.Data.ValueString())
	}

	fake.reset()
	out, diags = runUpdate(t, r, nodeValue(ptr("A=1")), nodeValue(ptr("B=2")))
	if diags.HasError() {
		t.Fatal(diags)
	}
	if paths := strings.Join(fake.paths(), " "); paths != "/write/UpdateNodeData" {
		t.Errorf("data change requests: %s", paths)
	}
	if body := fake.sent("/write/UpdateNodeData"); body["data"] != "B=2" || body["id"] != "node_1" {
		t.Errorf("data body: %v", body)
	}
	if out.Data.ValueString() != "B=2" || out.EncryptionKey.ValueString() != "enckey_1" || out.Perm.ValueString() != "0644" {
		t.Errorf("state %+v", out)
	}

	// `data` dropped from the config: unmanaged, nothing is written.
	fake.reset()
	unmanaged := nodeValue(nil)
	unmanaged.EncryptionKey, unmanaged.UpdatedAt = types.StringUnknown(), types.StringUnknown()
	out, diags = runUpdate(t, r, nodeValue(ptr("A=1")), unmanaged)
	if diags.HasError() {
		t.Fatal(diags)
	}
	if paths := fake.paths(); len(paths) != 0 {
		t.Errorf("unmanaged data: sent %v", paths)
	}
	if !out.Data.IsNull() || out.EncryptionKey.ValueString() != "enckey_1" || out.UpdatedAt.ValueString() != testTime {
		t.Errorf("unmanaged data: state %+v", out)
	}
}

// ---------------------------------------------------------------------------
// cicada_secret

func secretValue(env string, data *string) secretModel {
	return secretModel{
		Id: types.StringValue("secret_1"), Name: types.StringValue("DB_PASSWORD"),
		Environment: types.StringValue(env), EnvironmentName: types.StringValue("app"),
		Description: types.StringValue(""), Data: types.StringPointerValue(data),
		EncryptionKey: types.StringValue("enckey_1"), CreatedAt: types.StringValue(testTime), UpdatedAt: types.StringValue(testTime),
	}
}

// TestSecretUpdateBody checks `environment` only travels on a move
// (the server resolves and permission-checks a sent one) and the value
// only when it changes.
func TestSecretUpdateBody(t *testing.T) {
	fake, c := newFakeCore(t, map[string]fakeHandler{
		"/write/UpdateSecret": respond(client.Secret{
			Id: "secret_1", Name: "DB_PASSWORD", Environment: "env_2", EnvironmentName: "app/prod",
			EncryptionKey: ptr("enckey_1"), Data: ptr("x"), CreatedAt: testTime, UpdatedAt: testTime,
		}),
		"/write/UpdateSecretData": respond(client.Secret{
			Id: "secret_1", Name: "DB_PASSWORD", Environment: "env_2",
			EncryptionKey: ptr("enckey_1"), Data: ptr("new"), CreatedAt: testTime, UpdatedAt: testTime,
		}),
	})
	r := &secretResource{baseResource{client: c}}
	described := secretValue("env_1", ptr("x"))
	described.Description = types.StringValue("db")
	_, _ = runUpdate(t, r, secretValue("env_1", ptr("x")), described)
	if keys := keysOf(fake.sent("/write/UpdateSecret")); keys != "description,id" {
		t.Errorf("describe body: %s", keys)
	}
	if fake.sent("/write/UpdateSecretData") != nil {
		t.Error("unchanged data was written")
	}

	fake.reset()
	moved := secretValue("env_2", ptr("new"))
	moved.EnvironmentName = types.StringUnknown()
	out, diags := runUpdate(t, r, secretValue("env_1", ptr("x")), moved)
	if diags.HasError() {
		t.Fatal(diags)
	}
	if body := fake.sent("/write/UpdateSecret"); keysOf(body) != "environment,id" || body["environment"] != "env_2" {
		t.Errorf("move body: %v", body)
	}
	if body := fake.sent("/write/UpdateSecretData"); body["data"] != "new" {
		t.Errorf("data body: %v", body)
	}
	// UpdateSecretData skips the environment name lookup: carried over.
	if out.EnvironmentName.ValueString() != "app/prod" {
		t.Errorf("environment_name %q", out.EnvironmentName.ValueString())
	}

	// A data-only change is one UpdateSecretData; the environment's
	// path, which it does not look up, stays the state's.
	fake.reset()
	rewritten := secretValue("env_1", ptr("new"))
	rewritten.EnvironmentName, rewritten.EncryptionKey = types.StringUnknown(), types.StringUnknown()
	out, diags = runUpdate(t, r, secretValue("env_1", ptr("x")), rewritten)
	if diags.HasError() {
		t.Fatal(diags)
	}
	if paths := strings.Join(fake.paths(), " "); paths != "/write/UpdateSecretData" {
		t.Errorf("data-only change requests: %s", paths)
	}
	if out.EnvironmentName.ValueString() != "app" || out.EncryptionKey.ValueString() != "enckey_1" {
		t.Errorf("data-only change state: %+v", out)
	}

	// `data` dropped from the config: unmanaged, nothing is written.
	fake.reset()
	unmanaged := secretValue("env_1", nil)
	unmanaged.EnvironmentName, unmanaged.EncryptionKey = types.StringUnknown(), types.StringUnknown()
	out, diags = runUpdate(t, r, secretValue("env_1", ptr("x")), unmanaged)
	if diags.HasError() {
		t.Fatal(diags)
	}
	if paths := fake.paths(); len(paths) != 0 {
		t.Errorf("unmanaged data: sent %v", paths)
	}
	if !out.Data.IsNull() || out.EnvironmentName.ValueString() != "app" || out.EncryptionKey.ValueString() != "enckey_1" {
		t.Errorf("unmanaged data: state %+v", out)
	}
}

// ---------------------------------------------------------------------------
// cicada_encryption_key

func encryptionKeyValue(kind string) encryptionKeyModel {
	return encryptionKeyModel{
		Id: types.StringValue("enckey_1"), Name: types.StringValue("main"), Kind: types.StringValue(kind),
		Parts:  types.SetNull(types.StringType),
		Cipher: types.StringValue("XChaCha20Poly1305"), Default: types.BoolValue(false), App: types.BoolValue(false),
		Kms: types.BoolValue(false), UnrotatedAppSecrets: types.Int64Value(0), UnconvertedItems: types.Int64Value(0),
		Initialized: types.BoolValue(true), CreatedAt: types.StringValue(testTime), UpdatedAt: types.StringValue(testTime),
	}
}

// TestEncryptionKeyUpdateBody checks a field only goes out when it
// changes (a rename alone takes `encryption_key:rename`): `path` only
// for Disk keys (a Disk key's path dropped from the plan is not sent:
// Core keeps the stored one, as the plan does), `provider` only for
// External ones (a move takes the key's custody), `parts` only for
// Split ones (a re-split takes the key's custody; the same parts in
// another order are no change), `app` / `kms` (changing either needs
// an admin), and `cipher` (a change re-encrypts everything under the
// key).
func TestEncryptionKeyUpdateBody(t *testing.T) {
	fake, c := newFakeCore(t, map[string]fakeHandler{
		"/write/UpdateEncryptionKey": respond(client.EncryptionKey{Id: "enckey_1", Name: "main", Kind: "Database", Cipher: "XChaCha20Poly1305", CreatedAt: testTime, UpdatedAt: testTime}),
		"/read/GetEncryptionKey":     respond(client.EncryptionKey{Id: "enckey_1", Name: "main", Kind: "Database", Cipher: "XChaCha20Poly1305", CreatedAt: testTime, UpdatedAt: testTime}),
	})
	r := &encryptionKeyResource{baseResource{client: c}}
	disk := encryptionKeyValue("Disk")
	disk.Path = types.StringValue("/keys/main.key")
	diskMoved := disk
	diskMoved.Path = types.StringValue("/keys/main-2.key")
	diskPathRemoved := disk
	diskPathRemoved.Path = types.StringNull()
	external := encryptionKeyValue("External")
	external.ProviderId = types.StringValue("prov_1")
	external.Path = types.StringValue("secret/cicada/key")
	externalMoved := external
	externalMoved.ProviderId = types.StringValue("prov_2")
	externalProviderDropped := external
	externalProviderDropped.ProviderId = types.StringNull()
	databaseOnProvider := encryptionKeyValue("Database")
	databaseOnProvider.ProviderId = types.StringValue("prov_1")
	split := encryptionKeyValue("Split")
	split.Parts = mustSet(t, "enckey_a", "enckey_b")
	splitReordered := split
	splitReordered.Parts = mustSet(t, "enckey_b", "enckey_a")
	splitRenamed := split
	splitRenamed.Name = types.StringValue("renamed")
	splitResplit := split
	splitResplit.Parts = mustSet(t, "enckey_c", "enckey_a", "enckey_d")
	splitPartsDropped := split
	splitPartsDropped.Parts = types.SetNull(types.StringType)
	splitOnePart := split
	splitOnePart.Parts = mustSet(t, "enckey_a")
	databaseWithParts := encryptionKeyValue("Database")
	databaseWithParts.Parts = mustSet(t, "enckey_a", "enckey_b")
	appKey := encryptionKeyValue("Database")
	appKey.App = types.BoolValue(true)
	renamedAppKey := appKey
	renamedAppKey.Name = types.StringValue("renamed")
	kmsKey := encryptionKeyValue("Database")
	kmsKey.Kms = types.BoolValue(true)
	renamedKmsKey := kmsKey
	renamedKmsKey.Name = types.StringValue("renamed")
	aesKey := encryptionKeyValue("Database")
	aesKey.Cipher = types.StringValue("Aes256Gcm")
	defaultKey := encryptionKeyValue("Database")
	defaultKey.Default = types.BoolValue(true)
	unconverted := encryptionKeyValue("Database")
	unconverted.UnconvertedItems = types.Int64Value(2)
	cases := []updateCase[encryptionKeyModel]{
		{"database", encryptionKeyValue("Database"), encryptionKeyValue("Database"), "id"},
		{"default set", encryptionKeyValue("Database"), defaultKey, "default,id"},
		{"disk", disk, disk, "id"},
		{"disk file moved", disk, diskMoved, "id,path"},
		{"disk path removed (kept)", disk, diskPathRemoved, "id"},
		{"external", external, external, "id"},
		{"external provider moved", external, externalMoved, "id,provider"},
		{"external provider dropped (refused)", external, externalProviderDropped, ""},
		{"provider on a database key (refused)", encryptionKeyValue("Database"), databaseOnProvider, ""},
		{"split", split, split, "id"},
		{"split parts reordered", split, splitReordered, "id"},
		{"split renamed", split, splitRenamed, "id,name"},
		{"split parts changed", split, splitResplit, "id,parts"},
		{"split parts dropped (refused)", split, splitPartsDropped, ""},
		{"split down to one part (refused)", split, splitOnePart, ""},
		{"parts on a database key (refused)", encryptionKeyValue("Database"), databaseWithParts, ""},
		{"app key renamed", appKey, renamedAppKey, "id,name"},
		{"app set", encryptionKeyValue("Database"), appKey, "app,id"},
		{"app unset", appKey, encryptionKeyValue("Database"), "app,id"},
		{"kms key renamed", kmsKey, renamedKmsKey, "id,name"},
		{"kms set", encryptionKeyValue("Database"), kmsKey, "id,kms"},
		{"kms unset", kmsKey, encryptionKeyValue("Database"), "id,kms"},
		{"cipher changed", encryptionKeyValue("Database"), aesKey, "cipher,id"},
		{"re-encryption unfinished", unconverted, encryptionKeyValue("Database"), "cipher,id"},
	}
	for _, uc := range cases {
		fake.reset()
		_, _ = runUpdate(t, r, uc.prior, uc.planned)
		sent := fake.sent("/write/UpdateEncryptionKey")
		if keys := keysOf(sent); keys != uc.keys {
			t.Errorf("%s: body keys %s, want %s", uc.name, keys, uc.keys)
		}
		if app, ok := sent["app"]; ok && app != uc.planned.App.ValueBool() {
			t.Errorf("%s: app %v", uc.name, app)
		}
		if kms, ok := sent["kms"]; ok && kms != uc.planned.Kms.ValueBool() {
			t.Errorf("%s: kms %v", uc.name, kms)
		}
		if cipher, ok := sent["cipher"]; ok && cipher != uc.planned.Cipher.ValueString() {
			t.Errorf("%s: cipher %v", uc.name, cipher)
		}
		if parts, ok := sent["parts"]; ok {
			want := stringSetToSlice(context.Background(), uc.planned.Parts, &diag.Diagnostics{})
			if got := sentStrings(parts); !slices.Equal(slices.Sorted(slices.Values(got)), slices.Sorted(slices.Values(want))) {
				t.Errorf("%s: parts %v, want %v", uc.name, parts, want)
			}
		}
	}
}

// sentStrings is a request body's list of strings, as the fake Core
// decodes it (nil when it is no such list).
func sentStrings(value any) []string {
	list, ok := value.([]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(list))
	for _, item := range list {
		s, ok := item.(string)
		if !ok {
			return nil
		}
		out = append(out, s)
	}
	return out
}

// TestUnrotatedAppSecretsPlan runs the framework's plan of an app
// key: `unrotated_app_secrets` is unknown in the plan of every update
// (Cicada changes the count without any change to the resource, so a
// planned value could contradict the apply), while a plan without
// changes keeps the state value (no perpetual diff).
func TestUnrotatedAppSecretsPlan(t *testing.T) {
	ctx := context.Background()
	s := resourceSchemaOf(t, &encryptionKeyResource{})
	typ := s.Type().TerraformType(ctx)
	server := providerserver.NewProtocol6(New("test")())()
	dynamic := func(v tftypes.Value) *tfprotov6.DynamicValue {
		t.Helper()
		dv, err := tfprotov6.NewDynamicValue(typ, v)
		if err != nil {
			t.Fatal(err)
		}
		return &dv
	}
	prior := encryptionKeyValue("Database")
	prior.App, prior.UnrotatedAppSecrets = types.BoolValue(true), types.Int64Value(2)
	// plan plans the key with its configuration named name, `app`
	// set as given. The proposed state is Terraform's: the
	// configuration over the prior state's computed values.
	plan := func(name string, app bool) encryptionKeyModel {
		t.Helper()
		proposed := prior
		proposed.Name, proposed.App = types.StringValue(name), types.BoolValue(app)
		config := rawObject(t, typ, map[string]tftypes.Value{
			"name": tfString(name), "kind": tfString("Database"), "app": tfBool(app),
		})
		res, err := server.PlanResourceChange(ctx, &tfprotov6.PlanResourceChangeRequest{
			TypeName:         "cicada_encryption_key",
			PriorState:       dynamic(stateOf(t, s, prior).Raw),
			ProposedNewState: dynamic(stateOf(t, s, proposed).Raw),
			Config:           dynamic(config),
		})
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range res.Diagnostics {
			t.Fatalf("plan %s: %s: %s", name, d.Summary, d.Detail)
		}
		raw, err := res.PlannedState.Unmarshal(typ)
		if err != nil {
			t.Fatal(err)
		}
		var out encryptionKeyModel
		if diags := (tfsdk.Plan{Schema: s, Raw: raw}).Get(ctx, &out); diags.HasError() {
			t.Fatal(diags)
		}
		return out
	}
	if out := plan("main", true); out.UnrotatedAppSecrets.IsUnknown() || out.UnrotatedAppSecrets.ValueInt64() != 2 {
		t.Errorf("no change: planned %v", out.UnrotatedAppSecrets)
	}
	// A rename leaves `app` alone, but the count is not the
	// resource's to keep.
	if out := plan("renamed", true); !out.UnrotatedAppSecrets.IsUnknown() || out.Id.ValueString() != "enckey_1" {
		t.Errorf("rename: planned unrotated=%v id=%v", out.UnrotatedAppSecrets, out.Id)
	}
	if out := plan("main", false); !out.UnrotatedAppSecrets.IsUnknown() {
		t.Errorf("app unset: planned %v", out.UnrotatedAppSecrets)
	}
}

// appKeyEntity is the entity of the key `enckey_1` holding the app
// flag, with unrotated app secrets left.
func appKeyEntity(unrotated int64) client.EncryptionKey {
	key := encryptionKeyEntity()
	key.App, key.UnrotatedAppSecrets = true, unrotated
	return key
}

// encryptionKeyEntity is the entity of the Database key `enckey_1`.
func encryptionKeyEntity() client.EncryptionKey {
	return client.EncryptionKey{
		Id: "enckey_1", Name: "main", Kind: "Database", Cipher: "XChaCha20Poly1305",
		CreatedAt: testTime, UpdatedAt: testTime,
	}
}

// warningsContain reports whether some warning's summary or detail
// contains text.
func warningsContain(diags diag.Diagnostics, text string) bool {
	for _, d := range diags.Warnings() {
		if strings.Contains(d.Summary(), text) || strings.Contains(d.Detail(), text) {
			return true
		}
	}
	return false
}

// TestEncryptionKeyUpdateSetsApp checks setting the app flag: a move
// which leaves app secrets behind without an error warns, and a
// failed move (the flag is kept, but the refresh reads it back so a
// re-apply sends no `app`) says how to finish it.
func TestEncryptionKeyUpdateSetsApp(t *testing.T) {
	unrotated := int64(0)
	updateStatus := http.StatusOK
	_, c := newFakeCore(t, map[string]fakeHandler{
		"/write/UpdateEncryptionKey": func(map[string]any) (int, any) {
			if updateStatus != http.StatusOK {
				return updateStatus, map[string]any{"error": "Moved 1 of 3 app secrets; the rest keep their previous key"}
			}
			return http.StatusOK, appKeyEntity(unrotated)
		},
		"/read/GetEncryptionKey": func(map[string]any) (int, any) { return http.StatusOK, appKeyEntity(unrotated) },
	})
	r := &encryptionKeyResource{baseResource{client: c}}
	prior := encryptionKeyValue("Database")
	planned := prior
	planned.App = types.BoolValue(true)
	planned.UnrotatedAppSecrets, planned.UpdatedAt = types.Int64Unknown(), types.StringUnknown()

	out, diags := runUpdate(t, r, prior, planned)
	if diags.HasError() || len(diags.Warnings()) > 0 {
		t.Fatalf("full move: %v", diags)
	}
	if !out.App.ValueBool() || out.UnrotatedAppSecrets.ValueInt64() != 0 {
		t.Errorf("full move state: app=%v unrotated=%v", out.App, out.UnrotatedAppSecrets)
	}

	unrotated = 2
	out, diags = runUpdate(t, r, prior, planned)
	if diags.HasError() || !warningsContain(diags, "2 app secret(s) still rest") {
		t.Errorf("unfinished move: %v", diags)
	}
	if out.UnrotatedAppSecrets.ValueInt64() != 2 {
		t.Errorf("unfinished move state: unrotated=%v", out.UnrotatedAppSecrets)
	}

	updateStatus = http.StatusServiceUnavailable
	_, diags = runUpdate(t, r, prior, planned)
	if !errorsContain(diags, "Moved 1 of 3") || !errorsContain(diags, "set the app key again") {
		t.Errorf("failed move: %v", diags)
	}
	// Unsetting the flag, or any other change, carries no such hint.
	_, diags = runUpdate(t, r, planned, prior)
	if !diags.HasError() || errorsContain(diags, "set the app key again") {
		t.Errorf("failed unset: %v", diags)
	}
}

// cipherKeyEntity is the entity of the key `enckey_1` using
// AES-256-GCM, with items a re-encryption left on another cipher.
func cipherKeyEntity(unconverted int64) client.EncryptionKey {
	key := encryptionKeyEntity()
	key.Cipher, key.UnconvertedItems = "Aes256Gcm", unconverted
	return key
}

// TestEncryptionKeyUpdateConvertsCipher checks a change of the cipher:
// it goes out in the body, a re-encryption which leaves items behind
// without an error (moved onto the key meanwhile) warns, and one
// failing part way (the cipher is saved) says the next apply finishes
// it. Any other failure carries no such hint.
func TestEncryptionKeyUpdateConvertsCipher(t *testing.T) {
	unconverted := int64(0)
	updateStatus := http.StatusOK
	updateError := "Re-encrypted 3 of 4 items with Aes256Gcm; the rest keep their previous cipher. Fix the " +
		"cause and save the key's cipher again to re-encrypt the remainder"
	fake, c := newFakeCore(t, map[string]fakeHandler{
		"/write/UpdateEncryptionKey": func(map[string]any) (int, any) {
			if updateStatus != http.StatusOK {
				return updateStatus, map[string]any{"error": updateError}
			}
			return http.StatusOK, cipherKeyEntity(unconverted)
		},
		"/read/GetEncryptionKey": func(map[string]any) (int, any) { return http.StatusOK, cipherKeyEntity(unconverted) },
	})
	r := &encryptionKeyResource{baseResource{client: c}}
	prior := encryptionKeyValue("Database")
	planned := prior
	planned.Cipher = types.StringValue("Aes256Gcm")
	planned.UnconvertedItems, planned.UnrotatedAppSecrets = types.Int64Unknown(), types.Int64Unknown()
	planned.UpdatedAt = types.StringUnknown()

	out, diags := runUpdate(t, r, prior, planned)
	if diags.HasError() || len(diags.Warnings()) > 0 {
		t.Fatalf("full re-encryption: %v", diags)
	}
	if sent := fake.sent("/write/UpdateEncryptionKey"); sent["cipher"] != "Aes256Gcm" {
		t.Errorf("sent cipher %v", sent["cipher"])
	}
	if out.Cipher.ValueString() != "Aes256Gcm" || out.UnconvertedItems.ValueInt64() != 0 {
		t.Errorf("full re-encryption state: cipher=%v unconverted=%v", out.Cipher, out.UnconvertedItems)
	}

	unconverted = 2
	out, diags = runUpdate(t, r, prior, planned)
	if diags.HasError() || !warningsContain(diags, "2 item(s) under encryption key enckey_1") {
		t.Errorf("items left behind: %v", diags)
	}
	if out.UnconvertedItems.ValueInt64() != 2 {
		t.Errorf("items left behind state: unconverted=%v", out.UnconvertedItems)
	}

	updateStatus = http.StatusInternalServerError
	_, diags = runUpdate(t, r, prior, planned)
	if !errorsContain(diags, "Re-encrypted 3 of 4") || !errorsContain(diags, "the next apply sends the cipher again") {
		t.Errorf("failed re-encryption: %v", diags)
	}
	// A rename leaves the cipher out, and its failure says nothing
	// about a re-encryption.
	updateError = "upstream unavailable"
	renamed := prior
	renamed.Name = types.StringValue("renamed")
	fake.reset()
	_, diags = runUpdate(t, r, prior, renamed)
	if !diags.HasError() || errorsContain(diags, "the next apply sends the cipher again") {
		t.Errorf("failed rename: %v", diags)
	}
	if cipher, sent := fake.sent("/write/UpdateEncryptionKey")["cipher"]; sent {
		t.Errorf("a rename sent cipher %v", cipher)
	}
}

// TestUnfinishedConversionPlansAnUpdate checks a key whose state counts
// items a re-encryption left on another cipher plans an update (which
// sends the key's cipher even unchanged: Cicada then finishes the
// re-encryption) with a warning, planning unknown what any update of
// the key does, while a key with nothing left plans no change.
func TestUnfinishedConversionPlansAnUpdate(t *testing.T) {
	config := map[string]tftypes.Value{"name": tfString("main"), "kind": tfString("Database")}
	prior := func(unconverted int64) encryptionKeyModel {
		m := encryptionKeyValue("Database")
		m.UnconvertedItems = types.Int64Value(unconverted)
		return m
	}
	plan := func(t *testing.T, unconverted int64, set map[string]tftypes.Value) plannedChange[encryptionKeyModel] {
		t.Helper()
		state := prior(unconverted)
		out := planResourceChange(t, "cicada_encryption_key", &encryptionKeyResource{}, &state, set)
		failOn(t, out.errors())
		if len(out.replace) > 0 {
			t.Fatalf("replaced for %v", out.replace)
		}
		return out
	}
	// What an ordinary update (a rename) plans unknown.
	want := unknownAttributes(plan(t, 0, merge(config, map[string]tftypes.Value{"name": tfString("renamed")})).model)
	if !strings.Contains(want, "unconverted_items") {
		t.Fatalf("an ordinary update plans unknown %q", want)
	}
	pending := plan(t, 2, config)
	if got := unknownAttributes(pending.model); got != want {
		t.Errorf("an unfinished re-encryption plans unknown %q, want %q", got, want)
	}
	if warnings := pending.warnings(); len(warnings) != 1 ||
		!strings.Contains(warnings[0], "unconverted_items: Unfinished cipher change") ||
		!strings.Contains(warnings[0], "2 item(s) under encryption key enckey_1") ||
		!strings.Contains(warnings[0], "sends the key's cipher again") {
		t.Errorf("warnings %v", warnings)
	}
	// The pending re-encryption rides along with other changes too.
	alongside := plan(t, 2, merge(config, map[string]tftypes.Value{"name": tfString("renamed")}))
	if got := unknownAttributes(alongside.model); got != want {
		t.Errorf("an update alongside plans unknown %q, want %q", got, want)
	}
	if finished := plan(t, 0, config); !reflect.DeepEqual(finished.model, prior(0)) || len(finished.warnings()) > 0 {
		t.Errorf("a finished re-encryption plans unknown %q, warnings %v",
			unknownAttributes(finished.model), finished.warnings())
	}
}

// plannedNewKey is a create plan for a Database key, the computed
// attributes unknown.
func plannedNewKey(app bool) encryptionKeyModel {
	planned := encryptionKeyValue("Database")
	planned.App = types.BoolValue(app)
	planned.Id, planned.Cipher, planned.Initialized = types.StringUnknown(), types.StringUnknown(), types.BoolUnknown()
	planned.UnrotatedAppSecrets, planned.UnconvertedItems = types.Int64Unknown(), types.Int64Unknown()
	planned.CreatedAt, planned.UpdatedAt = types.StringUnknown(), types.StringUnknown()
	return planned
}

// TestEncryptionKeyCreateAppKey checks a key created as the app key:
// `app` travels in the create body, and a move of the app secrets
// failing part way, which Cicada only logs (the create answers 200:
// its response is the only copy of a Memory key's material), shows
// as the entity's `unrotated_app_secrets` and warns how to finish it
// (a re-apply does not). A failed create adopts nothing.
func TestEncryptionKeyCreateAppKey(t *testing.T) {
	// The create answers the record: key material, no
	// `unrotated_app_secrets`.
	record := map[string]any{
		"id": "enckey_1", "name": "main", "kind": "Database", "cipher": "XChaCha20Poly1305", "app": true,
		"key": "bWFzdGVyLWtleQ", "created_at": testTime, "updated_at": testTime,
	}
	entity := appKeyEntity(0)
	createStatus := http.StatusOK
	fake, c := newFakeCore(t, map[string]fakeHandler{
		"/write/CreateEncryptionKey": func(map[string]any) (int, any) {
			if createStatus != http.StatusOK {
				return createStatus, map[string]any{"error": "An encryption key named 'main' already exists"}
			}
			return http.StatusOK, record
		},
		"/read/GetEncryptionKey": func(map[string]any) (int, any) { return http.StatusOK, entity },
	})
	r := &encryptionKeyResource{baseResource{client: c}}
	requests := func() string { return strings.Join(fake.paths(), ",") }
	const created = "/write/CreateEncryptionKey,/read/GetEncryptionKey"

	// Every app secret moved.
	out, stored, diags := runCreate(t, r, plannedNewKey(true))
	if diags.HasError() || len(diags.Warnings()) > 0 || !stored {
		t.Fatalf("create: stored=%v diags=%v", stored, diags)
	}
	if !out.App.ValueBool() || out.UnrotatedAppSecrets.ValueInt64() != 0 || out.Id.ValueString() != "enckey_1" {
		t.Errorf("create state: %+v", out)
	}
	if sent := fake.sent("/write/CreateEncryptionKey"); sent["app"] != true {
		t.Errorf("create body: %v", sent)
	}
	if paths := requests(); paths != created {
		t.Errorf("create requests: %s", paths)
	}

	// The move fails part way: still a 200, the entity counts the
	// remainder.
	entity = appKeyEntity(2)
	fake.reset()
	out, stored, diags = runCreate(t, r, plannedNewKey(true))
	if diags.HasError() || !stored {
		t.Fatalf("partial move: stored=%v diags=%v", stored, diags)
	}
	if !warningsContain(diags, "2 app secret(s) still rest") || !warningsContain(diags, "re-apply does not") ||
		!warningsContain(diags, "UpdateEncryptionKey with app: true") {
		t.Errorf("partial move warnings: %v", diags)
	}
	if !out.App.ValueBool() || out.UnrotatedAppSecrets.ValueInt64() != 2 {
		t.Errorf("partial move state: %+v", out)
	}
	if paths := requests(); paths != created {
		t.Errorf("partial move requests: %s", paths)
	}

	// A failed create made no key: nothing is looked up or tracked.
	createStatus = http.StatusConflict
	fake.reset()
	_, stored, diags = runCreate(t, r, plannedNewKey(true))
	if !errorsContain(diags, "already exists") || stored {
		t.Errorf("failed create: stored=%v diags=%v", stored, diags)
	}
	if paths := requests(); paths != "/write/CreateEncryptionKey" {
		t.Errorf("failed create requests: %s", paths)
	}

	// A plain key sends `app: false` and warns about nothing.
	createStatus = http.StatusOK
	record["app"] = false
	entity = encryptionKeyEntity()
	fake.reset()
	out, _, diags = runCreate(t, r, plannedNewKey(false))
	if diags.HasError() || len(diags.Warnings()) > 0 || out.App.ValueBool() {
		t.Fatalf("plain create: state=%+v diags=%v", out, diags)
	}
	if sent := fake.sent("/write/CreateEncryptionKey"); sent["app"] != false {
		t.Errorf("plain create body: %v", sent)
	}
	if paths := requests(); paths != created {
		t.Errorf("plain create requests: %s", paths)
	}
}

// TestEncryptionKeyKmsRoundTrip checks `kms` travels in the create
// body and the entity's flag is read back into state, on create and on
// refresh: a flag changed outside Terraform must show up, so the next
// apply takes it back.
func TestEncryptionKeyKmsRoundTrip(t *testing.T) {
	entity := encryptionKeyEntity()
	entity.Kms = true
	fake, c := newFakeCore(t, map[string]fakeHandler{
		"/write/CreateEncryptionKey": respond(entity),
		"/read/GetEncryptionKey":     func(map[string]any) (int, any) { return http.StatusOK, entity },
	})
	r := &encryptionKeyResource{baseResource{client: c}}
	planned := plannedNewKey(false)
	planned.Kms = types.BoolValue(true)
	out, stored, diags := runCreate(t, r, planned)
	if diags.HasError() || !stored {
		t.Fatalf("create: stored=%v diags=%v", stored, diags)
	}
	if sent := fake.sent("/write/CreateEncryptionKey"); sent["kms"] != true {
		t.Errorf("create body: %v", sent)
	}
	if !out.Kms.ValueBool() {
		t.Errorf("create state: kms=%v", out.Kms)
	}
	// The flag unset outside Terraform reads back false: the next
	// apply's plan (config true, state false) then re-sends it.
	entity.Kms = false
	out, kept, diags := runRead(t, r, out)
	if diags.HasError() || !kept || out.Kms.ValueBool() {
		t.Errorf("refresh: kept=%v kms=%v diags=%v", kept, out.Kms, diags)
	}
}

// TestEncryptionKeyCreateKeepsStateOnFailedRead checks a key whose
// follow-up read fails after a successful create is tracked (tainted)
// from the create response instead of orphaned: key names are unique,
// so an untracked key would 409 every later apply.
func TestEncryptionKeyCreateKeepsStateOnFailedRead(t *testing.T) {
	fake, c := newFakeCore(t, map[string]fakeHandler{
		"/write/CreateEncryptionKey": respond(client.EncryptionKey{
			Id: "enckey_new", Name: "main", Kind: "Database", Cipher: "XChaCha20Poly1305", CreatedAt: testTime, UpdatedAt: testTime,
		}),
		"/read/GetEncryptionKey": apiError(http.StatusBadGateway, "upstream unavailable"),
	})
	out, stored, diags := runCreate(t, &encryptionKeyResource{baseResource{client: c}}, plannedNewKey(false))
	if !diags.HasError() {
		t.Fatal("the failed read must fail the apply")
	}
	if !stored {
		t.Fatal("the created key was not kept in state")
	}
	if out.Id.ValueString() != "enckey_new" || out.Cipher.ValueString() != "XChaCha20Poly1305" || !out.Initialized.ValueBool() {
		t.Errorf("state from the create response: %+v", out)
	}
	if got := fake.sent("/read/GetEncryptionKey"); got["id"] != "enckey_new" {
		t.Errorf("read of the created key: %v", got)
	}
}

// ---------------------------------------------------------------------------
// cicada_policy / cicada_device / cicada_onboarding_key

// TestPolicyUpdateBody checks the policy body carries every grant (the
// API replaces the lists), a subtree entry of `environments` as
// written, and the state takes the derived `role_names` /
// `effective_capabilities` from the answer.
func TestPolicyUpdateBody(t *testing.T) {
	fake, c := newFakeCore(t, map[string]fakeHandler{
		"/write/UpdatePolicy": respond(client.Policy{
			Id: "policy_1", Name: "readers", Enabled: true, Roles: []string{"reader"}, RoleNames: []string{"reader"},
			Capabilities: []string{"secret:purge"}, EffectiveCapabilities: []string{"secret:read", "secret:purge"},
			Environments: []string{"env_2", "env_2/*"}, Filesystems: []string{"*"}, Providers: []string{"prov_1"},
			ManagedGroups: []string{"*"}, CreatedAt: testTime, UpdatedAt: testTime,
		}),
	})
	prior := policyModel{
		Id: types.StringValue("policy_1"), Name: types.StringValue("readers"), Enabled: types.BoolValue(true),
		Groups: mustSet(t), Roles: mustSet(t, "reader"), RoleNames: mustSet(t, "reader"), Capabilities: mustSet(t),
		EffectiveCapabilities: mustSet(t, "secret:read", "file:read"),
		Environments:          mustSet(t, "env_1"), Filesystems: mustSet(t, "*"), EncryptionKeys: mustSet(t),
		Providers: mustSet(t), ManagedGroups: mustSet(t, "*"),
		CreatedAt: types.StringValue(testTime), UpdatedAt: types.StringValue(testTime),
	}
	planned := prior
	planned.Environments = mustSet(t, "env_2", "env_2/*")
	planned.Providers = mustSet(t, "prov_1")
	planned.Capabilities = mustSet(t, "secret:purge")
	planned.RoleNames = types.SetUnknown(types.StringType)
	planned.EffectiveCapabilities = types.SetUnknown(types.StringType)
	out, diags := runUpdate(t, &policyResource{baseResource{client: c}}, prior, planned)
	if diags.HasError() {
		t.Fatal(diags)
	}
	body := fake.sent("/write/UpdatePolicy")
	want := "capabilities,enabled,encryption_keys,environments,filesystems,groups,id,managed_groups,name,providers,roles"
	if keys := keysOf(body); keys != want {
		t.Errorf("body keys %s, want %s", keys, want)
	}
	for name, want := range map[string][]any{
		"environments": {"env_2", "env_2/*"}, "filesystems": {"*"}, "roles": {"reader"}, "capabilities": {"secret:purge"},
		"encryption_keys": {}, "providers": {"prov_1"}, "managed_groups": {"*"}, "groups": {},
	} {
		if got, _ := body[name].([]any); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: %v, want %v", name, body[name], want)
		}
	}
	if !out.EffectiveCapabilities.Equal(mustSet(t, "secret:read", "secret:purge")) || !out.RoleNames.Equal(mustSet(t, "reader")) {
		t.Errorf("derived state: effective_capabilities %v, role_names %v", out.EffectiveCapabilities, out.RoleNames)
	}
	if !out.Environments.Equal(mustSet(t, "env_2", "env_2/*")) {
		t.Errorf("environments in state: %v", out.Environments)
	}
}

// TestDeviceUpdateSendsKeysOnlyWhenChanged checks the whole-list
// `public_keys` only goes out when the configuration changes it, so an
// unrelated update never undoes a rotation that landed meanwhile.
func TestDeviceUpdateSendsKeysOnlyWhenChanged(t *testing.T) {
	fake, c := newFakeCore(t, map[string]fakeHandler{
		"/write/UpdateDevice": respond(client.Device{
			Id: "dev_1", Name: "renamed", Enabled: true,
			PublicKeys: []client.DevicePublicKey{{PublicKey: "rotated", CreatedAt: testTime}},
			CreatedAt:  testTime, UpdatedAt: testTime,
		}),
	})
	r := &deviceResource{baseResource{client: c}}
	prior := deviceModel{
		Id: types.StringValue("dev_1"), Name: types.StringValue("device"), PublicKeys: mustSet(t, "key"),
		Enabled: types.BoolValue(true), Groups: mustSet(t), CidrWhitelist: mustSet(t), KeyMaxAgeSecs: types.Int64Value(0),
		CreatedAt: types.StringValue(testTime), UpdatedAt: types.StringValue(testTime),
	}
	renamed := prior
	renamed.Name = types.StringValue("renamed")
	out, diags := runUpdate(t, r, prior, renamed)
	if diags.HasError() {
		t.Fatal(diags)
	}
	if _, sent := fake.sent("/write/UpdateDevice")["public_keys"]; sent {
		t.Error("unchanged public_keys were sent")
	}
	if !out.PublicKeys.Equal(prior.PublicKeys) {
		t.Errorf("state keys %v, want the planned ones", out.PublicKeys)
	}

	fake.reset()
	rekeyed := prior
	rekeyed.PublicKeys = mustSet(t, "key", "key2")
	_, _ = runUpdate(t, r, prior, rekeyed)
	if keys, _ := fake.sent("/write/UpdateDevice")["public_keys"].([]any); len(keys) != 2 {
		t.Errorf("changed public_keys not sent: %v", fake.sent("/write/UpdateDevice"))
	}
}

// TestOnboardingKeyUpdateKeepsPrivateKey checks the private key, only
// ever returned at creation, survives an update in state.
func TestOnboardingKeyUpdateKeepsPrivateKey(t *testing.T) {
	fake, c := newFakeCore(t, map[string]fakeHandler{
		"/write/UpdateOnboardingKey": respond(client.OnboardingKey{Id: "onbkey_1", Name: "renamed", PublicKey: "pub", Enabled: true, CreatedAt: testTime, UpdatedAt: testTime}),
	})
	prior := onboardingKeyModel{
		Id: types.StringValue("onbkey_1"), Name: types.StringValue("app"), PrivateKey: types.StringValue("O_secret_O"),
		PublicKey: types.StringValue("pub"), Enabled: types.BoolValue(true), Expires: types.Int64Value(0),
		Groups: mustSet(t), CidrWhitelist: mustSet(t), DeviceKeyMaxAgeSecs: types.Int64Value(0),
		CreatedAt: types.StringValue(testTime), UpdatedAt: types.StringValue(testTime),
	}
	renamed := prior
	renamed.Name = types.StringValue("renamed")
	out, diags := runUpdate(t, &onboardingKeyResource{baseResource{client: c}}, prior, renamed)
	if diags.HasError() {
		t.Fatal(diags)
	}
	body := fake.sent("/write/UpdateOnboardingKey")
	if keys := keysOf(body); keys != "cidr_whitelist,device_delete_after_disconnect_secs,device_key_max_age_secs,enabled,groups,id,name" {
		t.Errorf("body keys %s", keys)
	}
	if out.PrivateKey.ValueString() != "O_secret_O" || out.Name.ValueString() != "renamed" {
		t.Errorf("state: %+v", out)
	}
}

// TestOnboardingKeyUpdateSendsTheRuleWhenItChanges checks a bound key's
// `issuer_id` / `rule_id` go in an update only when they changed, and
// never for a key pair (Core refuses them on one).
func TestOnboardingKeyUpdateSendsTheRuleWhenItChanges(t *testing.T) {
	bound := func(rule string) onboardingKeyModel {
		return onboardingKeyModel{
			Id: types.StringValue("onbkey_2"), Name: types.StringValue("pods"), PrivateKey: types.StringValue(""),
			PublicKey: types.StringValue(""), Enabled: types.BoolValue(true), Expires: types.Int64Value(0),
			Groups: mustSet(t), CidrWhitelist: mustSet(t), DeviceKeyMaxAgeSecs: types.Int64Value(0),
			DeviceDeleteAfterDisconnectSecs: types.Int64Value(900), IssuerId: types.StringValue("k8s"), RuleId: types.StringValue(rule),
			CreatedAt: types.StringValue(testTime), UpdatedAt: types.StringValue(testTime),
		}
	}
	cases := []struct {
		name      string
		prior     onboardingKeyModel
		planned   onboardingKeyModel
		ruleKeys  string
		answerKey client.OnboardingKey
	}{
		{"moved", bound("a"), bound("b"), "cidr_whitelist,device_delete_after_disconnect_secs,device_key_max_age_secs,enabled,groups,id,issuer_id,name,rule_id",
			client.OnboardingKey{Id: "onbkey_2", Name: "pods", IssuerId: "k8s", RuleId: "b", Enabled: true, CreatedAt: testTime, UpdatedAt: testTime}},
		{"unchanged", bound("a"), bound("a"), "cidr_whitelist,device_delete_after_disconnect_secs,device_key_max_age_secs,enabled,groups,id,name",
			client.OnboardingKey{Id: "onbkey_2", Name: "pods", IssuerId: "k8s", RuleId: "a", Enabled: true, CreatedAt: testTime, UpdatedAt: testTime}},
	}
	for _, c := range cases {
		fake, cl := newFakeCore(t, map[string]fakeHandler{"/write/UpdateOnboardingKey": respond(c.answerKey)})
		out, diags := runUpdate(t, &onboardingKeyResource{baseResource{client: cl}}, c.prior, c.planned)
		if diags.HasError() {
			t.Fatalf("%s: %v", c.name, diags)
		}
		if keys := keysOf(fake.sent("/write/UpdateOnboardingKey")); keys != c.ruleKeys {
			t.Errorf("%s: body keys %s", c.name, keys)
		}
		if out.RuleId.ValueString() != c.answerKey.RuleId || out.PrivateKey.ValueString() != "" {
			t.Errorf("%s: state %+v", c.name, out)
		}
	}
}

// TestImportedOnboardingKeyExpiresPlan checks an imported onboarding
// key with an expiry plans no replacement with the natural config,
// which leaves out the `expires` it cannot change: an omitted value
// keeps the stored one, and only a configured different value (`0`
// included) replaces the key.
func TestImportedOnboardingKeyExpiresPlan(t *testing.T) {
	const expires = int64(1798761600000) // 2027-01-01T00:00:00Z
	imported := onboardingKeyModel{
		Id: types.StringValue("onbkey_1"), Name: types.StringValue("app"), PrivateKey: types.StringNull(),
		PublicKey: types.StringValue("pub"), Enabled: types.BoolValue(true), Expires: types.Int64Value(expires),
		ExpiresAt: types.StringValue("2027-01-01T00:00:00Z"), Groups: mustSet(t), CidrWhitelist: mustSet(t),
		DeviceKeyMaxAgeSecs: types.Int64Value(0), CreatedAt: types.StringValue(testTime), UpdatedAt: types.StringValue(testTime),
	}
	for _, c := range []struct {
		name    string
		set     map[string]tftypes.Value
		replace string
	}{
		{"expires omitted", map[string]tftypes.Value{"name": tfString("app")}, ""},
		{"expires omitted, renamed", map[string]tftypes.Value{"name": tfString("renamed")}, ""},
		{"same expiry", map[string]tftypes.Value{"name": tfString("app"), "expires": tftypes.NewValue(tftypes.Number, expires)}, ""},
		{"no expiry", map[string]tftypes.Value{"name": tfString("app"), "expires": tftypes.NewValue(tftypes.Number, 0)}, "expires"},
	} {
		out := planResourceChange(t, "cicada_onboarding_key", &onboardingKeyResource{}, &imported, c.set)
		if errs := out.errors(); len(errs) > 0 {
			t.Errorf("%s: %v", c.name, errs)
			continue
		}
		if replace := strings.Join(out.replace, ","); replace != c.replace {
			t.Errorf("%s: replaced for %q, want %q", c.name, replace, c.replace)
		}
		if c.replace == "" && out.model.Expires.ValueInt64() != expires {
			t.Errorf("%s: planned expires %v", c.name, out.model.Expires)
		}
	}
}

// TestOnboardingKeyRenamePlan checks an update of an onboarding key
// whose private key Cicada generated (`private_key` omitted, held in
// state) plans in place: the omitted key is planned from state, never
// as a change replacing the key.
func TestOnboardingKeyRenamePlan(t *testing.T) {
	prior := onboardingKeyModel{
		Id: types.StringValue("onbkey_1"), Name: types.StringValue("app"), PrivateKey: types.StringValue("O_secret_O"),
		PublicKey: types.StringValue("pub"), Enabled: types.BoolValue(true), Expires: types.Int64Value(0),
		ExpiresAt: types.StringNull(), Groups: mustSet(t), CidrWhitelist: mustSet(t),
		DeviceKeyMaxAgeSecs: types.Int64Value(0), CreatedAt: types.StringValue(testTime), UpdatedAt: types.StringValue(testTime),
	}
	out := planResourceChange(t, "cicada_onboarding_key", &onboardingKeyResource{}, &prior, map[string]tftypes.Value{"name": tfString("renamed")})
	if errs := out.errors(); len(errs) > 0 {
		t.Fatal(errs)
	}
	if len(out.replace) > 0 || out.model.PrivateKey.ValueString() != "O_secret_O" {
		t.Errorf("rename: replaced for %v, planned private key kept=%v", out.replace, out.model.PrivateKey.ValueString() == "O_secret_O")
	}
	// Another configured key replaces it.
	out = planResourceChange(t, "cicada_onboarding_key", &onboardingKeyResource{}, &prior, map[string]tftypes.Value{
		"name": tfString("app"), "private_key": tfString("O_other_O"),
	})
	if strings.Join(out.replace, ",") != "private_key" {
		t.Errorf("new private key: replaced for %v", out.replace)
	}
}
