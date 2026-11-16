package provider

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

// Core's texts of the access refusals the second audit round added
// (FX2-C-access), as Core words them.
const (
	// A review device's keys and its deletion are an admin's
	// (auth/trusted_issuer.rs review_device_refusal).
	reviewDeviceKeysRefused = "The device reviews the workload tokens of a trusted issuer, and whoever connects " +
		"as it vouches for every rule of that issuer: only an admin may set its public keys"
	reviewDeviceDeleteRefused = "The device reviews the workload tokens of a trusted issuer, and whoever connects " +
		"as it vouches for every rule of that issuer: only an admin may delete it"
	// Moving the default key flag takes `encryption_key:update` on
	// every key (api/write/encryption_key.rs ensure_moves_default).
	defaultKeyRefused = "Permission denied: making a key the default needs 'encryption_key:update' on every key. " +
		"The default key is the instance's: every environment and filesystem created without a key lands under " +
		"it, with no attach"
	defaultKeyCreateRefused = "Permission denied: creating a key with the default flag needs " +
		"'encryption_key:update' on every key. The default key is the instance's: every environment and " +
		"filesystem created without a key lands under it, with no attach"
	// A new name takes every capability implied group access gives
	// on it (permission.rs ensure_naming).
	filesystemNamingRefused = "Permission denied: a group of this name gets 'file:list', 'file:read', " +
		"'filesystem:list' here through implied group access, so the name needs each of them here. You lack " +
		"'file:list', 'filesystem:list'"
	environmentNamingRefused = "Permission denied: a group of this name gets 'secret:list', 'secret:read', " +
		"'environment:list', 'mapping:list' here through implied group access, so the name needs each of them " +
		"here. You lack 'secret:list', 'environment:list', 'mapping:list'"
	// A node lands at a path of at most 4096 bytes (names.rs
	// ensure_node_path_len): the provider cannot tell a `cicada_node`'s
	// path at plan time (its parent is an inode), so Core's 400 is the
	// error.
	nodePathRefused = "Invalid node path: 4097 bytes long where the node lands (the deepest path below a folder " +
		"included), at most 4096 allowed: a device addresses no longer path."
)

// refusedWith reports whether diags hold one error whose summary is
// summary and whose detail carries Core's text whole: the apply error
// says what failed and why, in Core's words.
func refusedWith(diags diag.Diagnostics, summary, text string) bool {
	errors := diags.Errors()
	return len(errors) == 1 && errors[0].Summary() == summary && strings.Contains(errors[0].Detail(), text)
}

// TestAccessRefusalsSurfaceAtApply checks the refusals Core gained in
// the second audit round reach the apply as a clear error, the
// resource's own summary with Core's text whole, for the writes the
// provider sends them on: a review device's new `public_keys` and its
// destroy (an admin's), the `default` flag set on a key or a key
// created with it (`encryption_key:update` on every key), a rename of a
// filesystem or an environment and an environment created under a
// parent (every capability implied group access gives there), and a
// node landing beyond the path limit (Core's 400). The control
// characters in node and secret names are refused at plan time
// (TestNamesCoreRefuses), and so is a `cicada_filesystem_folder` file
// beyond the path limit (TestFilesystemFolderValidateConfig).
func TestAccessRefusalsSurfaceAtApply(t *testing.T) {
	refuse := func(status int, text string) fakeHandler { return apiError(status, text) }
	_, c := newFakeCore(t, map[string]fakeHandler{
		"/write/UpdateDevice":        refuse(http.StatusForbidden, reviewDeviceKeysRefused),
		"/write/DeleteDevice":        refuse(http.StatusForbidden, reviewDeviceDeleteRefused),
		"/write/UpdateEncryptionKey": refuse(http.StatusForbidden, defaultKeyRefused),
		"/write/CreateEncryptionKey": refuse(http.StatusForbidden, defaultKeyCreateRefused),
		"/write/UpdateFilesystem":    refuse(http.StatusForbidden, filesystemNamingRefused),
		"/write/UpdateEnvironment":   refuse(http.StatusForbidden, environmentNamingRefused),
		"/write/CreateEnvironment":   refuse(http.StatusForbidden, environmentNamingRefused),
		"/write/CreateNode":          refuse(http.StatusBadRequest, nodePathRefused),
	})
	ctx := context.Background()

	device := deviceModel{
		Id: types.StringValue("dev_1"), Name: types.StringValue("reviewer"), PublicKeys: mustSet(t, "key"),
		Enabled: types.BoolValue(true), Groups: mustSet(t), CidrWhitelist: mustSet(t), KeyMaxAgeSecs: types.Int64Value(0),
		CreatedAt: types.StringValue(testTime), UpdatedAt: types.StringValue(testTime),
	}
	rekeyed := device
	rekeyed.PublicKeys = mustSet(t, "key", "key2")
	devices := &deviceResource{baseResource{client: c}}
	if _, diags := runUpdate(t, devices, device, rekeyed); !refusedWith(diags, "Failed to update device", reviewDeviceKeysRefused) {
		t.Errorf("review device keys: %v", diags)
	}
	deleted := resource.DeleteResponse{State: stateOf(t, resourceSchemaOf(t, devices), device)}
	devices.Delete(ctx, resource.DeleteRequest{State: deleted.State}, &deleted)
	if errs := deleted.Diagnostics.Errors(); len(errs) != 1 || !strings.Contains(errs[0].Detail(), reviewDeviceDeleteRefused) {
		t.Errorf("review device delete: %v", deleted.Diagnostics)
	}

	keys := &encryptionKeyResource{baseResource{client: c}}
	key := encryptionKeyValue("Database")
	flagged := key
	flagged.Default = types.BoolValue(true)
	if _, diags := runUpdate(t, keys, key, flagged); !refusedWith(diags, "Failed to update encryption key", defaultKeyRefused) {
		t.Errorf("default flag set: %v", diags)
	}
	created := flagged
	created.Id, created.CreatedAt, created.UpdatedAt = types.StringUnknown(), types.StringUnknown(), types.StringUnknown()
	if _, _, diags := runCreate(t, keys, created); !refusedWith(diags, "Failed to create encryption key", defaultKeyCreateRefused) {
		t.Errorf("default key create: %v", diags)
	}

	filesystems := &filesystemResource{baseResource{client: c}}
	renamed := filesystemValue()
	renamed.Name = types.StringValue("app2")
	if _, diags := runUpdate(t, filesystems, filesystemValue(), renamed); !refusedWith(diags, "Failed to update filesystem", filesystemNamingRefused) {
		t.Errorf("filesystem rename: %v", diags)
	}

	environments := &environmentResource{baseResource{client: c}}
	if _, diags := runUpdate(t, environments, environmentValue("app", nil, "app"), environmentValue("web", nil, "web")); !refusedWith(diags, "Failed to update environment", environmentNamingRefused) {
		t.Errorf("environment rename: %v", diags)
	}
	nested := environmentValue("prod", ptr("env_app"), "app/prod")
	nested.Id, nested.Path = types.StringUnknown(), types.StringUnknown()
	if _, _, diags := runCreate(t, environments, nested); !refusedWith(diags, "Failed to create environment", environmentNamingRefused) {
		t.Errorf("environment created under a parent: %v", diags)
	}

	nodes := &nodeResource{baseResource{client: c}}
	node := nodeValue(nil)
	node.Id, node.Inode = types.StringUnknown(), types.Int64Unknown()
	if _, _, diags := runCreate(t, nodes, node); !refusedWith(diags, "Failed to create node", nodePathRefused) {
		t.Errorf("node create: %v", diags)
	}
}
