package provider

import (
	"net/http"
	"reflect"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	"github.com/moghtech/terraform-provider-cicada/internal/client"
)

// awaitingKey answers as Core answers a read of a value whose
// encryption key awaits initialization (GetSecret / FindSecret since
// D-C6, GetNode / FindNodeWithPath since D28): 409, the message naming
// the key and what cannot be read, the cause KEY_NOT_INITIALIZED.
func awaitingKey(what string) fakeHandler {
	return func(map[string]any) (int, any) {
		return http.StatusConflict, map[string]any{
			"error": "Encryption key 'mem' awaits initialization: " + what +
				" cannot be read until it is initialized",
			"trace": []string{"Encryption key not initialized"},
		}
	}
}

// unreadable reports whether diags is the one "<Kind> data is
// unreadable" error, naming the key's initialization and carrying
// Core's message.
func unreadable(diags diag.Diagnostics, kind string) bool {
	return len(diags.Errors()) == 1 &&
		errorsContain(diags, kind+" data is unreadable") &&
		errorsContain(diags, "until the key is initialized") &&
		errorsContain(diags, "Encryption key 'mem' awaits initialization")
}

var storedSecretInfo = client.Secret{
	Id: "secret_1", Name: "DB_PASSWORD", Environment: "env_1", EnvironmentName: "app",
	Description: "rotated by the app", EncryptionKey: ptr("enckey_mem"), CheckpointRetention: ptr(int64(3)),
	CreatedAt: testTime, UpdatedAt: "2026-02-01T00:00:00Z",
}

// TestSecretReadWithoutDataReadsNoValue checks a `cicada_secret`
// whose value Terraform does not track refreshes from GetSecretInfo:
// it passes while the value's key awaits initialization (GetSecret's
// 409 would fail every plan), and reads no value. One that tracks its
// value reads it, and the 409 says the data is unreadable until the
// key is initialized, the state kept.
func TestSecretReadWithoutDataReadsNoValue(t *testing.T) {
	fake, c := newFakeCore(t, map[string]fakeHandler{
		"/read/GetSecretInfo": respond(storedSecretInfo),
		"/read/GetSecret":     awaitingKey("the value of secret 'DB_PASSWORD'"),
	})
	r := &secretResource{baseResource{client: c}}

	out, kept, diags := runRead(t, r, secretValue("env_1", nil))
	if diags.HasError() || !kept {
		t.Fatalf("untracked value: kept=%v diags=%v", kept, diags)
	}
	if got := fake.paths(); !reflect.DeepEqual(got, []string{"/read/GetSecretInfo"}) {
		t.Errorf("untracked value read with %v, want GetSecretInfo alone", got)
	}
	if !out.Data.IsNull() || out.Description.ValueString() != "rotated by the app" ||
		out.EncryptionKey.ValueString() != "enckey_mem" || out.CheckpointRetention.ValueInt64() != 3 ||
		out.UpdatedAt.ValueString() != "2026-02-01T00:00:00Z" {
		t.Errorf("untracked value: refreshed %+v", out)
	}

	fake.reset()
	_, kept, diags = runRead(t, r, secretValue("env_1", ptr("x")))
	if !unreadable(diags, "Secret") || !kept {
		t.Errorf("tracked value: kept=%v diags=%v", kept, diags)
	}
	if got := fake.paths(); !reflect.DeepEqual(got, []string{"/read/GetSecret"}) {
		t.Errorf("tracked value read with %v, want GetSecret", got)
	}
}

// TestNodeReadWithoutDataReadsNoContents is the same for a
// `cicada_node`: a file whose contents Terraform does not track, and a
// folder, refresh from GetNodeInfo; a file tracking them reads them,
// and GetNode's 409 says the data is unreadable.
func TestNodeReadWithoutDataReadsNoContents(t *testing.T) {
	info := client.Node{
		Id: "node_1", Filesystem: "fs_1", Inode: 2, Parent: 1, Name: "app.env", Kind: "File",
		Perm: ptr(uint16(0o644)), Checkpointing: "Inherit", Interpolation: "Brackets",
		EncryptionKey: ptr("enckey_mem"), CreatedAt: testTime, UpdatedAt: testTime,
	}
	fake, c := newFakeCore(t, map[string]fakeHandler{
		"/read/GetNodeInfo": func(map[string]any) (int, any) { return http.StatusOK, info },
		"/read/GetNode":     awaitingKey("the contents of file 'app.env'"),
	})
	r := &nodeResource{baseResource{client: c}}

	out, kept, diags := runRead(t, r, nodeValue(nil))
	if diags.HasError() || !kept {
		t.Fatalf("untracked contents: kept=%v diags=%v", kept, diags)
	}
	if got := fake.paths(); !reflect.DeepEqual(got, []string{"/read/GetNodeInfo"}) {
		t.Errorf("untracked contents read with %v, want GetNodeInfo alone", got)
	}
	if !out.Data.IsNull() || out.Interpolation.ValueString() != "Brackets" {
		t.Errorf("untracked contents: refreshed %+v", out)
	}

	fake.reset()
	info.Kind, info.EncryptionKey = "Folder", nil
	folder := nodeValue(nil)
	folder.Kind, folder.EncryptionKey = types.StringValue("Folder"), types.StringNull()
	if _, kept, diags := runRead(t, r, folder); diags.HasError() || !kept {
		t.Errorf("folder: kept=%v diags=%v", kept, diags)
	}
	if got := fake.paths(); !reflect.DeepEqual(got, []string{"/read/GetNodeInfo"}) {
		t.Errorf("folder read with %v, want GetNodeInfo alone", got)
	}

	fake.reset()
	_, kept, diags = runRead(t, r, nodeValue(ptr("A=1")))
	if !unreadable(diags, "Node") || !kept {
		t.Errorf("tracked contents: kept=%v diags=%v", kept, diags)
	}
	if got := fake.paths(); !reflect.DeepEqual(got, []string{"/read/GetNode"}) {
		t.Errorf("tracked contents read with %v, want GetNode", got)
	}
}

// TestDataSourcesSayDataIsUnreadable checks the `cicada_secret` and
// `cicada_node` data sources, which always expose the value, report
// Core's 409 for a key awaiting initialization as unreadable data,
// whichever lookup they make; any other 409 stays a failed read.
func TestDataSourcesSayDataIsUnreadable(t *testing.T) {
	_, c := newFakeCore(t, map[string]fakeHandler{
		"/read/GetSecret":        awaitingKey("the value of secret 'DB_PASSWORD'"),
		"/read/FindSecret":       awaitingKey("the value of secret 'DB_PASSWORD'"),
		"/read/GetNode":          awaitingKey("the contents of file 'app.env'"),
		"/read/FindNodeWithPath": apiError(http.StatusConflict, "File 'app.env' moved concurrently, try again"),
	})
	secrets := &secretDataSource{baseDataSource{client: c}}
	for _, lookup := range []map[string]tftypes.Value{
		{"id": tfString("secret_1")},
		{"name": tfString("DB_PASSWORD"), "environment": tfString("app")},
	} {
		if _, diags := runDataSource(t, secrets, lookup); !unreadable(diags, "Secret") {
			t.Errorf("secret %v: %v", lookup, diags)
		}
	}
	nodes := &nodeDataSource{baseDataSource{client: c}}
	if _, diags := runDataSource(t, nodes, map[string]tftypes.Value{"id": tfString("node_1")}); !unreadable(diags, "Node") {
		t.Errorf("node by id: %v", diags)
	}
	_, diags := runDataSource(t, nodes, map[string]tftypes.Value{
		"filesystem": tfString("fs_1"), "path": tfString("app.env"),
	})
	if !errorsContain(diags, "Failed to read node") || errorsContain(diags, "unreadable") {
		t.Errorf("another 409: %v", diags)
	}
}

// TestIsAwaitingKey pins what reads as a key awaiting initialization:
// Core's 409 by its message or its cause, nothing else.
func TestIsAwaitingKey(t *testing.T) {
	for _, c := range []struct {
		err  error
		want bool
	}{
		{&client.Error{Status: 409, Error_: "Encryption key 'k' awaits initialization: the contents of file 'a' cannot be read until it is initialized"}, true},
		{&client.Error{Status: 409, Error_: "Interpolation failed", Trace: []string{"x", "Encryption key not initialized"}}, true},
		{&client.Error{Status: 409, Error_: "File 'a' moved concurrently, try again"}, false},
		{&client.Error{Status: 500, Error_: "Encryption key 'k' awaits initialization"}, false},
		{nil, false},
	} {
		if got := client.IsAwaitingKey(c.err); got != c.want {
			msg := "<nil>"
			if c.err != nil {
				msg = strings.SplitN(c.err.Error(), "\n", 2)[0]
			}
			t.Errorf("%s: %v, want %v", msg, got, c.want)
		}
	}
}
