package provider

import (
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
)

// derivedCase is a resource whose computed attribute derives from
// records another resource can change in the same apply: planned
// changed (one of the resource's own attributes changes) it must be
// unknown, since the update answers the current value, and unchanged
// (a no-op plan) the state value.
type derivedCase struct {
	name string
	// plan plans the resource with the configured attributes,
	// returning the derived attributes' planned values by name.
	plan    func(t *testing.T, set map[string]tftypes.Value) map[string]attr.Value
	same    map[string]tftypes.Value // the configuration matching state
	changed map[string]tftypes.Value // the same with an unrelated change
	state   map[string]string        // the derived attributes' state values
}

// TestDerivedAttributesUnknownOnChange covers the derived attributes
// another resource changes: a child environment's `path` (an ancestor
// renamed or reparented), a secret's / mapping's `environment_name`
// (its environment renamed), a secret's / node's `encryption_key` (the
// environment's / filesystem's key rotated) and a filesystem's `link`
// (its provider's endpoint changed). Planned from state on an update,
// the update's answer would contradict the plan ("Provider produced
// inconsistent result after apply").
func TestDerivedAttributesUnknownOnChange(t *testing.T) {
	str := types.StringValue
	environment := environmentResourceModel{
		Id: str("env_prod"), Name: str("prod"), Parent: str("env_app"), Path: str("app/prod"), Description: str(""),
		EncryptionKey: str("enckey_1"), UnrotatedSecrets: types.Int64Value(0), CreatedAt: str(testTime), UpdatedAt: str(testTime),
	}
	secret := secretModel{
		Id: str("secret_1"), Name: str("DB"), Environment: str("env_prod"), EnvironmentName: str("app/prod"),
		Description: str(""), Data: str("x"), EncryptionKey: str("enckey_1"), CreatedAt: str(testTime), UpdatedAt: str(testTime),
	}
	mapping := secretMappingModel{
		Id: str("secmap_1"), Name: str("vault"), Environment: str("env_prod"), EnvironmentName: str("app/prod"),
		ProviderId: str("prov_1"), Position: types.Int64Value(0), Mode: str("Map"), Path: str("secret/app"),
		Field: types.StringNull(), CreatedAt: str(testTime), UpdatedAt: str(testTime),
	}
	node := nodeModel{
		Id: str("node_1"), Filesystem: str("fs_1"), Parent: types.Int64Value(1), Name: str("app.env"), Kind: str("File"),
		Perm: str("0644"), Checkpointing: str("Inherit"), Interpolation: str("Inherit"), Data: str("x"),
		EncryptionKey: str("enckey_1"), SyncedOid: types.StringNull(), Inode: types.Int64Value(2),
		CreatedAt: str(testTime), UpdatedAt: str(testTime),
	}
	filesystem := withNullCollections(filesystemModel{
		Id: str("fs_1"), Name: str("mirror"), Checkpointing: str("Enabled"), Interpolation: str("Disabled"),
		EncryptionKey: str("enckey_1"), UnrotatedNodes: types.Int64Value(0), ProviderId: str("prov_1"),
		Repo: str("org/configs"), Link: str("https://github.com/org/configs"), Subpath: str(""),
		CreatedAt: str(testTime), UpdatedAt: str(testTime),
	})
	filesystem.SourceEnvironments = mustList(t)
	cases := []derivedCase{
		{
			name: "cicada_environment",
			plan: func(t *testing.T, set map[string]tftypes.Value) map[string]attr.Value {
				out := planResourceChange(t, "cicada_environment", &environmentResource{}, &environment, set)
				failOn(t, out.errors())
				return map[string]attr.Value{"path": out.model.Path}
			},
			same:    map[string]tftypes.Value{"name": tfString("prod"), "parent": tfString("env_app")},
			changed: map[string]tftypes.Value{"name": tfString("prod"), "parent": tfString("env_app"), "description": tfString("x")},
			state:   map[string]string{"path": "app/prod"},
		},
		{
			name: "cicada_secret",
			plan: func(t *testing.T, set map[string]tftypes.Value) map[string]attr.Value {
				out := planResourceChange(t, "cicada_secret", &secretResource{}, &secret, set)
				failOn(t, out.errors())
				return map[string]attr.Value{"environment_name": out.model.EnvironmentName, "encryption_key": out.model.EncryptionKey}
			},
			same:    map[string]tftypes.Value{"name": tfString("DB"), "environment": tfString("env_prod"), "data": tfString("x")},
			changed: map[string]tftypes.Value{"name": tfString("DB"), "environment": tfString("env_prod"), "data": tfString("y")},
			state:   map[string]string{"environment_name": "app/prod", "encryption_key": "enckey_1"},
		},
		{
			name: "cicada_secret_mapping",
			plan: func(t *testing.T, set map[string]tftypes.Value) map[string]attr.Value {
				out := planResourceChange(t, "cicada_secret_mapping", &secretMappingResource{}, &mapping, set)
				failOn(t, out.errors())
				return map[string]attr.Value{"environment_name": out.model.EnvironmentName}
			},
			same: map[string]tftypes.Value{"name": tfString("vault"), "environment": tfString("env_prod"),
				"provider_id": tfString("prov_1"), "path": tfString("secret/app")},
			changed: map[string]tftypes.Value{"name": tfString("vault"), "environment": tfString("env_prod"),
				"provider_id": tfString("prov_1"), "path": tfString("secret/app"), "position": tftypes.NewValue(tftypes.Number, 1)},
			state: map[string]string{"environment_name": "app/prod"},
		},
		{
			name: "cicada_node",
			plan: func(t *testing.T, set map[string]tftypes.Value) map[string]attr.Value {
				out := planResourceChange(t, "cicada_node", &nodeResource{}, &node, set)
				failOn(t, out.errors())
				return map[string]attr.Value{"encryption_key": out.model.EncryptionKey}
			},
			same: map[string]tftypes.Value{"filesystem": tfString("fs_1"), "name": tfString("app.env"), "kind": tfString("File"),
				"data": tfString("x")},
			changed: map[string]tftypes.Value{"filesystem": tfString("fs_1"), "name": tfString("app.env"), "kind": tfString("File"),
				"data": tfString("y")},
			state: map[string]string{"encryption_key": "enckey_1"},
		},
		{
			name: "cicada_filesystem",
			plan: func(t *testing.T, set map[string]tftypes.Value) map[string]attr.Value {
				out := planResourceChange(t, "cicada_filesystem", &filesystemResource{}, &filesystem, set)
				failOn(t, out.errors())
				return map[string]attr.Value{"link": out.model.Link}
			},
			same: map[string]tftypes.Value{"name": tfString("mirror"), "provider_id": tfString("prov_1"),
				"repo": tfString("org/configs"), "checkpointing": tfString("Enabled"), "interpolation": tfString("Disabled")},
			changed: map[string]tftypes.Value{"name": tfString("mirror"), "provider_id": tfString("prov_1"),
				"repo": tfString("org/configs"), "checkpointing": tfString("Disabled"), "interpolation": tfString("Disabled")},
			state: map[string]string{"link": "https://github.com/org/configs"},
		},
	}
	// A respelled `perm` is no change at all (the node's ModifyPlan
	// restores the no-op), `encryption_key` included.
	respelled := planResourceChange(t, "cicada_node", &nodeResource{}, &node, map[string]tftypes.Value{
		"filesystem": tfString("fs_1"), "name": tfString("app.env"), "kind": tfString("File"), "perm": tfString("644"),
		"data": tfString("x"),
	})
	failOn(t, respelled.errors())
	if respelled.model != node {
		t.Errorf("cicada_node: a respelled perm plans %+v, want the state", respelled.model)
	}
	for _, c := range cases {
		for name, v := range c.plan(t, c.same) {
			if v.IsUnknown() || v.(types.String).ValueString() != c.state[name] {
				t.Errorf("%s: no-op plan: %s planned %v, want the state value", c.name, name, v)
			}
		}
		for name, v := range c.plan(t, c.changed) {
			if !v.IsUnknown() {
				t.Errorf("%s: update: %s planned %v, want unknown (another resource may change it)", c.name, name, v)
			}
		}
	}
}

// failOn fails the test on plan errors.
func failOn(t *testing.T, errors []string) {
	t.Helper()
	if len(errors) > 0 {
		t.Fatal(errors)
	}
}

// TestRemovedAttributesKeepTheirValue pins the documented behaviour of
// the optional attributes whose default Core picks: removed from the
// configuration, they keep the current value and plan no change (a
// node keeps its mode, a provider's inline credential the bootstrap key
// it rests under and the provider its settings). A user's `admin` /
// `super_admin` are not among them: they default to false
// (TestUserElevationDefaultsToFalse).
func TestRemovedAttributesKeepTheirValue(t *testing.T) {
	str := types.StringValue
	node := nodeModel{
		Id: str("node_1"), Filesystem: str("fs_1"), Parent: types.Int64Value(1), Name: str("run.sh"), Kind: str("File"),
		Perm: str("0755"), Checkpointing: str("Disabled"), Interpolation: str("Disabled"), Data: str("x"),
		EncryptionKey: str("enckey_1"), SyncedOid: types.StringNull(), Inode: types.Int64Value(2),
		CreatedAt: str(testTime), UpdatedAt: str(testTime),
	}
	out := planResourceChange(t, "cicada_node", &nodeResource{}, &node, map[string]tftypes.Value{
		"filesystem": tfString("fs_1"), "name": tfString("run.sh"), "kind": tfString("File"), "data": tfString("x"),
	})
	failOn(t, out.errors())
	if out.model != node {
		t.Errorf("modes removed: planned %+v, want no change", out.model)
	}
	provider := vaultProviderValue(nil)
	provider.CacheTtlSecs = types.Int64Value(60)
	kept := planResourceChange(t, "cicada_provider", &providerResource{}, &provider, map[string]tftypes.Value{
		"name": tfString("vault"), "kind": tfString("Vault"), "endpoint": tfString("https://vault.example.com"),
		"credential": tfString("token"),
	})
	failOn(t, kept.errors())
	if changed := changedAttributes(provider, kept.model); changed != "" {
		t.Errorf("bootstrap key and cache ttl removed: planned changes to %s, want none", changed)
	}
}
