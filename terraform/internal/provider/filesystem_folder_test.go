package provider

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	"github.com/moghtech/terraform-provider-cicada/internal/client"
)

func tfMap(kv map[string]string) types.Map {
	elements := map[string]attr.Value{}
	for k, v := range kv {
		elements[k] = types.StringValue(v)
	}
	return types.MapValueMust(types.StringType, elements)
}

func tfStringMap(kv map[string]string) tftypes.Value {
	elements := map[string]tftypes.Value{}
	for k, v := range kv {
		elements[k] = tfString(v)
	}
	return tftypes.NewValue(tftypes.Map{ElementType: tftypes.String}, elements)
}

func folderEntry(path, data string, perm *uint16, interpolation string) client.FilesystemFileEntry {
	return client.FilesystemFileEntry{Path: path, Data: data, Perm: perm, Interpolation: interpolation}
}

func perm(bits uint16) *uint16 { return &bits }

// TestFilesystemFolderValidateConfig mirrors the server's path rule
// (`validate_sync_path`) and the resource's own containment checks,
// so a bad declaration fails the plan rather than the apply.
func TestFilesystemFolderValidateConfig(t *testing.T) {
	r := &filesystemFolderResource{}
	s := resourceSchemaOf(t, r)
	run := func(set map[string]tftypes.Value) resource.ValidateConfigResponse {
		res := resource.ValidateConfigResponse{}
		r.ValidateConfig(context.Background(), resource.ValidateConfigRequest{Config: configOf(t, s, set)}, &res)
		return res
	}

	ok := run(map[string]tftypes.Value{
		"filesystem": tfString("fs_1"),
		"path":       tfString("configs/app"),
		"files":      tfStringMap(map[string]string{"a.txt": "A", "conf/b.toml": "B"}),
		"permissions": tfStringMap(map[string]string{
			"a.txt": "0755",
		}),
	})
	if ok.Diagnostics.HasError() {
		t.Fatal(ok.Diagnostics)
	}

	for name, set := range map[string]map[string]tftypes.Value{
		"empty component": {
			"filesystem": tfString("fs_1"),
			"files":      tfStringMap(map[string]string{"a//b": "x"}),
		},
		"dot dot component": {
			"filesystem": tfString("fs_1"),
			"files":      tfStringMap(map[string]string{"a/../b": "x"}),
		},
		"surrounding whitespace": {
			"filesystem": tfString("fs_1"),
			"files":      tfStringMap(map[string]string{" a": "x"}),
		},
		"file doubling as folder": {
			"filesystem": tfString("fs_1"),
			"files":      tfStringMap(map[string]string{"a": "x", "a/b": "y"}),
		},
		"permission for unknown path": {
			"filesystem":  tfString("fs_1"),
			"files":       tfStringMap(map[string]string{"a": "x"}),
			"permissions": tfStringMap(map[string]string{"b": "0644"}),
		},
		"interpolation for unknown path": {
			"filesystem":    tfString("fs_1"),
			"files":         tfStringMap(map[string]string{"a": "x"}),
			"interpolation": tfStringMap(map[string]string{"b": "Disabled"}),
		},
		"bad target path": {
			"filesystem": tfString("fs_1"),
			"path":       tfString("configs/"),
			"files":      tfStringMap(map[string]string{"a": "x"}),
		},
		// The node name rule refuses control characters and a `*`
		// alone (Core's validate_node_name, which validate_sync_path
		// runs on each component).
		"control character": {
			"filesystem": tfString("fs_1"),
			"files":      tfStringMap(map[string]string{"conf/a\tb": "x"}),
		},
		"control character in the target path": {
			"filesystem": tfString("fs_1"),
			"path":       tfString("configs/\x1b[31m"),
			"files":      tfStringMap(map[string]string{"a": "x"}),
		},
		"star component": {
			"filesystem": tfString("fs_1"),
			"files":      tfStringMap(map[string]string{"*/a": "x"}),
		},
		// Where a file lands: at most 4096 bytes (MAX_NODE_PATH_BYTES).
		"file path beyond the limit": {
			"filesystem": tfString("fs_1"),
			"path":       tfString("configs/app"),
			"files":      tfStringMap(map[string]string{pathOfLen(4096 - len("configs/app/") + 1): "x"}),
		},
		"file path beyond the limit at the root": {
			"filesystem": tfString("fs_1"),
			"files":      tfStringMap(map[string]string{pathOfLen(4097): "x"}),
		},
		"target path beyond the limit": {
			"filesystem": tfString("fs_1"),
			"path":       tfString(pathOfLen(4097)),
			"files":      tfStringMap(map[string]string{"a": "x"}),
		},
	} {
		if res := run(set); !res.Diagnostics.HasError() {
			t.Errorf("%s: config should not validate", name)
		}
	}

	// At the limit, and `*` inside a name, pass.
	for name, set := range map[string]map[string]tftypes.Value{
		"file path at the limit": {
			"filesystem": tfString("fs_1"),
			"path":       tfString("configs/app"),
			"files":      tfStringMap(map[string]string{pathOfLen(4096 - len("configs/app/")): "x", "a*": "y"}),
		},
		"file path at the limit at the root": {
			"filesystem": tfString("fs_1"),
			"files":      tfStringMap(map[string]string{pathOfLen(4096): "x"}),
		},
		"target path not known yet": {
			"filesystem": tfString("fs_1"),
			"path":       tfUnknownString(),
			"files":      tfStringMap(map[string]string{pathOfLen(4096): "x"}),
		},
	} {
		if res := run(set); res.Diagnostics.HasError() {
			t.Errorf("%s: %v", name, res.Diagnostics)
		}
	}
	// The error names the length, not the whole path.
	res := run(map[string]tftypes.Value{
		"filesystem": tfString("fs_1"),
		"files":      tfStringMap(map[string]string{pathOfLen(4097): "x"}),
	})
	if !errorsContain(res.Diagnostics, "4097 bytes") || errorsContain(res.Diagnostics, pathOfLen(4097)) {
		t.Errorf("path limit message: %v", res.Diagnostics)
	}
}

// pathOfLen is a valid slash-joined path of exactly n bytes: components
// of at most 255 bytes.
func pathOfLen(n int) string {
	var parts []string
	for left := n; left > 0; {
		size := min(200, left)
		// A separator alone would be left: keep a byte for a last
		// component after it.
		if left-size == 1 {
			size--
		}
		parts = append(parts, strings.Repeat("d", size))
		left -= size
		if left > 0 {
			left-- // the separator
		}
	}
	return strings.Join(parts, "/")
}

// TestFilesystemFolderApply checks the declaration Create sends —
// path-sorted files with parsed perms and interpolation modes — and
// the read back that follows it, warning when the folder does not
// hold what was just written.
func TestFilesystemFolderApply(t *testing.T) {
	fake, c := newFakeCore(t, map[string]fakeHandler{
		"/write/SyncFilesystemFiles": respond(client.SyncFilesystemFilesChanges{
			Created: []string{"a.txt", "run/x.sh"},
		}),
		"/read/GetFilesystemFiles": respond([]client.FilesystemFileEntry{
			folderEntry("a.txt", "A", nil, "Inherit"),
			folderEntry("run/x.sh", "X", perm(0o755), "Disabled"),
		}),
	})
	r := &filesystemFolderResource{baseResource{client: c}}
	plan := filesystemFolderModel{
		Filesystem:     types.StringValue("fs_1"),
		Path:           types.StringValue("sub"),
		Files:          tfMap(map[string]string{"run/x.sh": "X", "a.txt": "A"}),
		Permissions:    tfMap(map[string]string{"run/x.sh": "755"}),
		Interpolation:  tfMap(map[string]string{"run/x.sh": "Disabled"}),
		DeleteUnlisted: types.BoolValue(true),
	}
	state, stored, diags := runCreate(t, r, plan)
	if diags.HasError() || !stored {
		t.Fatal(diags)
	}
	if len(diags.Warnings()) != 0 {
		t.Fatalf("unexpected warnings: %v", diags)
	}
	body := fake.sent("/write/SyncFilesystemFiles")
	if body["filesystem"] != "fs_1" || body["path"] != "sub" || body["delete_unlisted"] != true {
		t.Errorf("sync body: %v", body)
	}
	files, _ := body["files"].([]any)
	if len(files) != 2 {
		t.Fatalf("files: %v", body["files"])
	}
	first, _ := files[0].(map[string]any)
	second, _ := files[1].(map[string]any)
	if first["path"] != "a.txt" || first["data"] != "A" || first["perm"] != nil || first["interpolation"] != nil {
		t.Errorf("first file: %v", first)
	}
	if second["path"] != "run/x.sh" || second["data"] != "X" ||
		second["perm"] != float64(0o755) || second["interpolation"] != "Disabled" {
		t.Errorf("second file: %v", second)
	}
	read := fake.sent("/read/GetFilesystemFiles")
	if read["filesystem"] != "fs_1" || read["path"] != "sub" {
		t.Errorf("read back: %v", read)
	}
	if !state.Files.Equal(plan.Files) || !state.Permissions.Equal(plan.Permissions) {
		t.Errorf("state = %+v", state)
	}

	// The read back missing a written file (something changed it in
	// the same apply) is a warning, not an error.
	_, c = newFakeCore(t, map[string]fakeHandler{
		"/write/SyncFilesystemFiles": respond(client.SyncFilesystemFilesChanges{}),
		"/read/GetFilesystemFiles": respond([]client.FilesystemFileEntry{
			folderEntry("a.txt", "changed underneath", nil, "Inherit"),
		}),
	})
	r = &filesystemFolderResource{baseResource{client: c}}
	_, stored, diags = runCreate(t, r, filesystemFolderModel{
		Filesystem:     types.StringValue("fs_1"),
		Path:           types.StringValue(""),
		Files:          tfMap(map[string]string{"a.txt": "A", "b.txt": "B"}),
		DeleteUnlisted: types.BoolValue(false),
	})
	if diags.HasError() || !stored {
		t.Fatal(diags)
	}
	warnings := diags.Warnings()
	if len(warnings) != 1 || !strings.Contains(warnings[0].Detail(), "a.txt, b.txt") {
		t.Errorf("warnings: %v", diags)
	}
}

// TestFilesystemFolderRead covers the drift rules: matching entries
// keep the state's own values (spelling included), while changed,
// deleted or — with delete_unlisted — leftover files surface as the
// server holds them, the optional maps following along.
func TestFilesystemFolderRead(t *testing.T) {
	r := func(entries []client.FilesystemFileEntry) *filesystemFolderResource {
		_, c := newFakeCore(t, map[string]fakeHandler{
			"/read/GetFilesystemFiles": respond(entries),
		})
		return &filesystemFolderResource{baseResource{client: c}}
	}
	prior := filesystemFolderModel{
		Filesystem:     types.StringValue("fs_1"),
		Path:           types.StringValue(""),
		Files:          tfMap(map[string]string{"a.txt": "A", "run/x.sh": "X"}),
		Permissions:    tfMap(map[string]string{"run/x.sh": "755"}),
		DeleteUnlisted: types.BoolValue(false),
	}

	// Everything matching: the state keeps its own values, including
	// the "755" spelling of 0o755 and the null interpolation map.
	state, kept, diags := runRead(t, r([]client.FilesystemFileEntry{
		folderEntry("a.txt", "A", nil, "Inherit"),
		folderEntry("run/x.sh", "X", perm(0o755), "Inherit"),
	}), prior)
	if diags.HasError() || !kept {
		t.Fatal(diags)
	}
	if !state.Files.Equal(prior.Files) || !state.Permissions.Equal(prior.Permissions) || !state.Interpolation.IsNull() {
		t.Errorf("clean read changed state: %+v", state)
	}

	// A changed file surfaces the live contents, a deleted one drops
	// out (the next plan writes it back), and a cleared perm drops
	// its entry.
	state, kept, diags = runRead(t, r([]client.FilesystemFileEntry{
		folderEntry("a.txt", "drifted", nil, "Inherit"),
		folderEntry("run/x.sh", "X", nil, "Inherit"),
	}), prior)
	if diags.HasError() || !kept {
		t.Fatal(diags)
	}
	if !state.Files.Equal(tfMap(map[string]string{"a.txt": "drifted", "run/x.sh": "X"})) {
		t.Errorf("drifted files = %+v", state.Files)
	}
	if !state.Permissions.IsNull() {
		t.Errorf("cleared perm kept: %+v", state.Permissions)
	}
	state, kept, diags = runRead(t, r([]client.FilesystemFileEntry{
		folderEntry("run/x.sh", "X", perm(0o755), "Inherit"),
	}), prior)
	if diags.HasError() || !kept {
		t.Fatal(diags)
	}
	if !state.Files.Equal(tfMap(map[string]string{"run/x.sh": "X"})) {
		t.Errorf("deleted file still tracked: %+v", state.Files)
	}
	if !state.Permissions.Equal(prior.Permissions) {
		t.Errorf("permissions = %+v", state.Permissions)
	}

	// With delete_unlisted, a leftover file (and its perm / mode) is
	// adopted so the plan shows its deletion.
	authoritative := prior
	authoritative.DeleteUnlisted = types.BoolValue(true)
	state, kept, diags = runRead(t, r([]client.FilesystemFileEntry{
		folderEntry("a.txt", "A", nil, "Inherit"),
		folderEntry("run/x.sh", "X", perm(0o755), "Inherit"),
		folderEntry("stray.txt", "S", perm(0o600), "Disabled"),
	}), authoritative)
	if diags.HasError() || !kept {
		t.Fatal(diags)
	}
	if !state.Files.Equal(tfMap(map[string]string{"a.txt": "A", "run/x.sh": "X", "stray.txt": "S"})) {
		t.Errorf("adopted files = %+v", state.Files)
	}
	if !state.Permissions.Equal(tfMap(map[string]string{"run/x.sh": "755", "stray.txt": "0600"})) {
		t.Errorf("adopted permissions = %+v", state.Permissions)
	}
	if !state.Interpolation.Equal(tfMap(map[string]string{"stray.txt": "Disabled"})) {
		t.Errorf("adopted interpolation = %+v", state.Interpolation)
	}

	// Imported (no files in state): the resource adopts whatever the
	// folder holds, and delete_unlisted settles on false.
	imported := filesystemFolderModel{
		Filesystem: types.StringValue("fs_1"),
		Path:       types.StringValue("sub"),
	}
	state, kept, diags = runRead(t, r([]client.FilesystemFileEntry{
		folderEntry("a.txt", "A", perm(0o600), "EnvVar"),
	}), imported)
	if diags.HasError() || !kept {
		t.Fatal(diags)
	}
	if !state.Files.Equal(tfMap(map[string]string{"a.txt": "A"})) ||
		!state.Permissions.Equal(tfMap(map[string]string{"a.txt": "0600"})) ||
		!state.Interpolation.Equal(tfMap(map[string]string{"a.txt": "EnvVar"})) ||
		state.DeleteUnlisted.ValueBool() {
		t.Errorf("imported state = %+v", state)
	}

	// A gone filesystem / folder removes the resource: the next plan
	// recreates everything.
	_, c := newFakeCore(t, map[string]fakeHandler{
		"/read/GetFilesystemFiles": apiError(http.StatusNotFound, "no filesystem"),
	})
	_, kept, diags = runRead(t, &filesystemFolderResource{baseResource{client: c}}, prior)
	if diags.HasError() || kept {
		t.Errorf("gone folder kept: %v", diags)
	}
}

// TestFilesystemFolderDelete checks a destroy deletes exactly the
// files the state declares — resolved to ids through per-folder
// listings — then prunes the implied folders that ended up empty,
// deepest first, never the target folder itself.
func TestFilesystemFolderDelete(t *testing.T) {
	// The fake tree: a.txt and conf/{app.toml, sub/deep.txt, keep.txt}
	// where keep.txt is NOT managed, so conf must survive the prune
	// while conf/sub goes.
	folderNode := func(id string, inode, parent uint64, name string) client.Node {
		return client.Node{Id: id, Inode: inode, Parent: parent, Name: name, Kind: "Folder"}
	}
	fileNode := func(id string, inode, parent uint64, name string) client.Node {
		return client.Node{Id: id, Inode: inode, Parent: parent, Name: name, Kind: "File"}
	}
	tree := map[uint64][]client.Node{
		1: {fileNode("node_a", 4, 1, "a.txt"), folderNode("node_conf", 2, 1, "conf")},
		2: {fileNode("node_t", 5, 2, "app.toml"), folderNode("node_sub", 3, 2, "sub"), fileNode("node_keep", 7, 2, "keep.txt")},
		3: {fileNode("node_d", 6, 3, "deep.txt")},
	}
	remove := func(id string) {
		for parent, nodes := range tree {
			kept := nodes[:0]
			for _, n := range nodes {
				if n.Id != id {
					kept = append(kept, n)
				}
			}
			tree[parent] = kept
		}
	}
	var deletedBatch []any
	var pruned []string
	fake, c := newFakeCore(t, map[string]fakeHandler{
		"/read/ListNodes": func(params map[string]any) (int, any) {
			parent, _ := params["parent"].(float64)
			return http.StatusOK, tree[uint64(parent)]
		},
		"/write/BatchDeleteNodes": func(params map[string]any) (int, any) {
			deletedBatch, _ = params["ids"].([]any)
			for _, id := range deletedBatch {
				remove(id.(string))
			}
			return http.StatusOK, []client.Node{}
		},
		"/write/DeleteNode": func(params map[string]any) (int, any) {
			id, _ := params["id"].(string)
			pruned = append(pruned, id)
			remove(id)
			return http.StatusOK, []client.Node{}
		},
	})
	r := &filesystemFolderResource{baseResource{client: c}}
	s := resourceSchemaOf(t, r)
	state := stateOf(t, s, filesystemFolderModel{
		Filesystem:     types.StringValue("fs_1"),
		Path:           types.StringValue(""),
		Files:          tfMap(map[string]string{"a.txt": "A", "conf/app.toml": "T", "conf/sub/deep.txt": "D"}),
		DeleteUnlisted: types.BoolValue(true),
	})
	res := resource.DeleteResponse{State: state}
	r.Delete(context.Background(), resource.DeleteRequest{State: state}, &res)
	if res.Diagnostics.HasError() {
		t.Fatal(res.Diagnostics)
	}
	if got := fmt.Sprintf("%v", deletedBatch); got != "[node_a node_d node_t]" {
		t.Errorf("batch deleted: %v", deletedBatch)
	}
	// conf/sub emptied and pruned; conf still holds keep.txt (not
	// ours, even with delete_unlisted) and survives; the root is
	// never touched.
	if got := fmt.Sprintf("%v", pruned); got != "[node_sub]" {
		t.Errorf("pruned: %v", pruned)
	}
	if len(tree[2]) != 1 || tree[2][0].Id != "node_keep" {
		t.Errorf("conf children: %v", tree[2])
	}
	for _, p := range fake.paths() {
		if p == "/read/FindNodeMetadataWithPath" {
			t.Error("root destroy should not resolve a target folder")
		}
	}

	// A target folder already gone leaves nothing to delete.
	gone, c := newFakeCore(t, map[string]fakeHandler{
		"/read/FindNodeMetadataWithPath": apiError(http.StatusNotFound, "no node"),
	})
	r = &filesystemFolderResource{baseResource{client: c}}
	state = stateOf(t, s, filesystemFolderModel{
		Filesystem:     types.StringValue("fs_1"),
		Path:           types.StringValue("sub"),
		Files:          tfMap(map[string]string{"a.txt": "A"}),
		DeleteUnlisted: types.BoolValue(false),
	})
	res = resource.DeleteResponse{State: state}
	r.Delete(context.Background(), resource.DeleteRequest{State: state}, &res)
	if res.Diagnostics.HasError() || len(gone.paths()) != 1 {
		t.Errorf("gone folder: %v %v", res.Diagnostics, gone.paths())
	}
}
