package provider

import (
	"context"
	"net/http"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/moghtech/terraform-provider-cicada/internal/client"
)

// Every archivable entity must keep reporting its archive state:
// readEntity (and the data sources) only see an archived record
// through this interface, so a dropped method would let an archived
// record read as live — and never be recreated.
var (
	_ archivable = (*client.Filesystem)(nil)
	_ archivable = (*client.Node)(nil)
	_ archivable = (*client.Secret)(nil)
	_ archivable = (*client.EncryptionKey)(nil)
	_ archivable = (*client.KeyProvider)(nil)
	_ archivable = (*client.SecretProvider)(nil)
	_ archivable = (*client.FilesystemProvider)(nil)
	_ archivable = (*client.Environment)(nil)
)

// readEntityOnce runs readEntity[T] against a fake Core answering
// GetX with handler, from a state holding a resource.
func readEntityOnce[T any](t *testing.T, handler fakeHandler) (*T, bool, resource.ReadResponse) {
	t.Helper()
	ctx := context.Background()
	_, c := newFakeCore(t, map[string]fakeHandler{"/read/GetX": handler})
	// Any resource schema will do: readEntity only removes the state
	// or leaves it be.
	s := resourceSchemaOf(t, &filesystemResource{})
	state := stateOf(t, s, filesystemModel{
		Id: types.StringValue("x"), Name: types.StringValue("x"), Subpath: types.StringValue(""),
		CreatedAt: types.StringValue(testTime), UpdatedAt: types.StringValue(testTime),
	})
	res := resource.ReadResponse{State: state}
	entity, ok := readEntity[T](ctx, c, "GetX", map[string]any{"id": "x"}, "thing", &res)
	return entity, ok, res
}

// checkReadEntity covers readEntity for one entity type: a live record
// is returned with the state kept, an archived one (as Get* returns it
// for records soft-deleted eg. in the UI) and a 404 remove the resource
// so the next plan recreates it, any other error is reported with the
// state kept.
func checkReadEntity[T any](t *testing.T) {
	t.Helper()
	live := map[string]any{"id": "x", "name": "x", "archived": nil}
	archived := map[string]any{"id": "x", "name": "x", "archived": "2026-09-23T00:00:00Z"}

	if entity, ok, res := readEntityOnce[T](t, respond(live)); !ok || entity == nil || res.State.Raw.IsNull() || res.Diagnostics.HasError() {
		t.Errorf("%T live: ok=%v removed=%v diags=%v", *new(T), ok, res.State.Raw.IsNull(), res.Diagnostics)
	}
	if entity, ok, res := readEntityOnce[T](t, respond(archived)); ok || entity != nil || !res.State.Raw.IsNull() || res.Diagnostics.HasError() {
		t.Errorf("%T archived: ok=%v removed=%v diags=%v", *new(T), ok, res.State.Raw.IsNull(), res.Diagnostics)
	}
	if _, ok, res := readEntityOnce[T](t, apiError(http.StatusNotFound, "gone")); ok || !res.State.Raw.IsNull() || res.Diagnostics.HasError() {
		t.Errorf("%T 404: ok=%v removed=%v diags=%v", *new(T), ok, res.State.Raw.IsNull(), res.Diagnostics)
	}
	if _, ok, res := readEntityOnce[T](t, apiError(http.StatusInternalServerError, "boom")); ok || res.State.Raw.IsNull() || !errorsContain(res.Diagnostics, "Failed to read thing") {
		t.Errorf("%T 500: ok=%v removed=%v diags=%v", *new(T), ok, res.State.Raw.IsNull(), res.Diagnostics)
	}
}

// TestReadEntityArchived runs checkReadEntity for every archivable
// entity type.
func TestReadEntityArchived(t *testing.T) {
	checkReadEntity[client.Filesystem](t)
	checkReadEntity[client.Node](t)
	checkReadEntity[client.Secret](t)
	checkReadEntity[client.EncryptionKey](t)
	checkReadEntity[client.KeyProvider](t)
	checkReadEntity[client.SecretProvider](t)
	checkReadEntity[client.FilesystemProvider](t)
	checkReadEntity[client.Environment](t)
}

// TestSecretReadArchivedIsGone checks the wiring end to end: a secret
// archived outside Terraform refreshes out of state.
func TestSecretReadArchivedIsGone(t *testing.T) {
	_, c := newFakeCore(t, map[string]fakeHandler{
		"/read/GetSecret": respond(client.Secret{
			Id: "secret_1", Name: "DB_PASSWORD", Environment: "env_1", EncryptionKey: ptr("enckey_1"),
			Data: ptr("x"), Archived: ptr("2026-09-23T00:00:00Z"), CreatedAt: testTime, UpdatedAt: testTime,
		}),
	})
	_, kept, diags := runRead(t, &secretResource{baseResource{client: c}}, secretValue("env_1", ptr("x")))
	if diags.HasError() {
		t.Fatal(diags)
	}
	if kept {
		t.Error("an archived secret must read as gone")
	}
}
