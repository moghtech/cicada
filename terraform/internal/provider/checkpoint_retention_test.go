package provider

import (
	"net/http"
	"sort"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	"github.com/moghtech/terraform-provider-cicada/internal/client"
)

// retentionCore is a fake Core holding one record with a
// `checkpoint_retention`, stored as Core stores it: a create keeps the
// sent value (none when absent or null), an update sets a sent value
// or clears it on `clear_checkpoint_retention`, refusing the two
// together and a value outside 0 to 100000 (400), and every answer
// carries the stored value (null when none). The bodies it received
// are kept for the test.
type retentionCore struct {
	t       *testing.T
	stored  *int64
	creates []map[string]any
	updates []map[string]any
}

// decodeRetention is the `checkpoint_retention` of a request body as
// Core reads it (a u32, null or absent for none), or why Core refuses
// it.
func decodeRetention(params map[string]any) (*int64, string) {
	raw, ok := params["checkpoint_retention"]
	if !ok || raw == nil {
		return nil, ""
	}
	f, ok := raw.(float64)
	if !ok || f < 0 || f != float64(int64(f)) {
		return nil, "invalid checkpoint_retention"
	}
	if f > maxCheckpointRetention {
		return nil, "checkpoint_retention is at most 100000"
	}
	v := int64(f)
	return &v, ""
}

// handlers answers the create, read and update requests of one kind,
// record building the answer around the stored retention.
func (c *retentionCore) handlers(create, get, update string, record func(retention *int64) any) map[string]fakeHandler {
	refuse := func(message string) (int, any) {
		return http.StatusBadRequest, map[string]any{"error": message}
	}
	return map[string]fakeHandler{
		"/write/" + create: func(params map[string]any) (int, any) {
			c.creates = append(c.creates, params)
			if _, sent := params["clear_checkpoint_retention"]; sent {
				c.t.Errorf("%s sent clear_checkpoint_retention: %v", create, params)
			}
			retention, problem := decodeRetention(params)
			if problem != "" {
				return refuse(problem)
			}
			c.stored = retention
			return http.StatusOK, record(c.stored)
		},
		"/read/" + get: func(map[string]any) (int, any) { return http.StatusOK, record(c.stored) },
		"/write/" + update: func(params map[string]any) (int, any) {
			c.updates = append(c.updates, params)
			retention, problem := decodeRetention(params)
			clear := params["clear_checkpoint_retention"] == true
			switch {
			case problem != "":
				return refuse(problem)
			case clear && retention != nil:
				return refuse("checkpoint_retention and clear_checkpoint_retention cannot be combined")
			case clear:
				c.stored = nil
			case retention != nil:
				c.stored = retention
			}
			return http.StatusOK, record(c.stored)
		},
	}
}

// lastUpdate is the body of the last update, nil before one.
func (c *retentionCore) lastUpdate() map[string]any {
	if len(c.updates) == 0 {
		return nil
	}
	return c.updates[len(c.updates)-1]
}

// retentionCase is one resource with a `checkpoint_retention`: its
// type, the configuration of a minimal record, the requests of the
// fake Core and the record it answers.
type retentionCase struct {
	typeName            string
	resource            func() resource.Resource
	config              map[string]tftypes.Value
	create, get, update string
	record              func(retention *int64) any
}

func retentionCases() []retentionCase {
	return []retentionCase{
		{
			typeName: "cicada_secret", resource: newSecretResource,
			// No `data`: the refresh reads the secret's info, not its value.
			config: map[string]tftypes.Value{"name": tfString("DB_PASSWORD"), "environment": tfString("env_1")},
			create: "CreateSecret", get: "GetSecretInfo", update: "UpdateSecret",
			record: func(retention *int64) any {
				return client.Secret{
					Id: "secret_1", Name: "DB_PASSWORD", Environment: "env_1", EnvironmentName: "app",
					EncryptionKey: ptr("enckey_1"), Data: ptr(""), CheckpointRetention: retention,
					CreatedAt: testTime, UpdatedAt: testTime,
				}
			},
		},
		{
			typeName: "cicada_environment", resource: newEnvironmentResource,
			config: map[string]tftypes.Value{"name": tfString("app")},
			create: "CreateEnvironment", get: "GetEnvironment", update: "UpdateEnvironment",
			record: func(retention *int64) any {
				return client.Environment{
					Id: "env_1", Name: "app", Path: "app", EncryptionKey: ptr("enckey_1"),
					CheckpointRetention: retention, CreatedAt: testTime, UpdatedAt: testTime,
				}
			},
		},
		{
			// A folder: its value is the one of the files below it. It
			// holds no contents, so the refresh reads its info.
			typeName: "cicada_node", resource: newNodeResource,
			config: map[string]tftypes.Value{"filesystem": tfString("fs_1"), "name": tfString("config")},
			create: "CreateNode", get: "GetNodeInfo", update: "UpdateNode",
			record: func(retention *int64) any {
				return client.Node{
					Id: "node_1", Filesystem: "fs_1", Inode: 2, Parent: 1, Name: "config", Kind: "Folder",
					Checkpointing: "Inherit", Interpolation: "Inherit", EncryptionKey: ptr("enckey_1"),
					CheckpointRetention: retention, CreatedAt: testTime, UpdatedAt: testTime,
				}
			},
		},
		{
			typeName: "cicada_filesystem", resource: newFilesystemResource,
			config: map[string]tftypes.Value{"name": tfString("app")},
			create: "CreateFilesystem", get: "GetFilesystem", update: "UpdateFilesystem",
			record: func(retention *int64) any {
				return client.Filesystem{
					Id: "fs_1", Name: "app", Checkpointing: "Enabled", Interpolation: "Brackets",
					EncryptionKey: ptr("enckey_1"), SourceEnvironments: []string{}, CheckpointRetention: retention,
					CreatedAt: testTime, UpdatedAt: testTime,
				}
			},
		},
	}
}

// tfNumber is a configured number.
func tfNumber(n int64) tftypes.Value { return tftypes.NewValue(tftypes.Number, n) }

// retentionOf reads the `checkpoint_retention` of an applied state.
type retentionOf[M any] func(M) types.Int64

// TestCheckpointRetentionApplies takes `checkpoint_retention` on each
// of the secret, environment, node and filesystem resources through
// Terraform's apply check, against a fake Core storing it as Core does:
// a create with a value stores it, a change to `0` (keep every
// checkpoint, not the same as no value) sends `0`, removing the
// attribute sends `clear_checkpoint_retention` alone (back to
// inheriting, never with a value: Core refuses the two together), a
// value set in Cicada outside Terraform shows in the next plan and is
// cleared again, and a create without it sends none. Each apply then
// refreshes and plans clean.
func TestCheckpointRetentionApplies(t *testing.T) {
	for _, c := range retentionCases() {
		t.Run(c.typeName, func(t *testing.T) {
			switch r := c.resource().(type) {
			case *secretResource:
				checkRetentionLifecycle(t, c, r, func(m secretModel) types.Int64 { return m.CheckpointRetention })
			case *environmentResource:
				checkRetentionLifecycle(t, c, r, func(m environmentResourceModel) types.Int64 { return m.CheckpointRetention })
			case *nodeResource:
				checkRetentionLifecycle(t, c, r, func(m nodeModel) types.Int64 { return m.CheckpointRetention })
			case *filesystemResource:
				checkRetentionLifecycle(t, c, r, func(m filesystemModel) types.Int64 { return m.CheckpointRetention })
			default:
				t.Fatalf("no model for %T", r)
			}
		})
	}
}

func checkRetentionLifecycle[M any](t *testing.T, c retentionCase, r resource.Resource, retention retentionOf[M]) {
	core := &retentionCore{t: t}
	handlers := core.handlers(c.create, c.get, c.update, c.record)
	config := make(map[string]tftypes.Value, len(c.config)+1)
	for name, v := range c.config {
		config[name] = v
	}
	stored := func() string {
		if core.stored == nil {
			return "none"
		}
		return types.Int64Value(*core.stored).String()
	}

	// Created with a value: Core stores it, the state reads it back.
	config["checkpoint_retention"] = tfNumber(5)
	applied := applyThroughServer[M](t, c.typeName, r, nil, config, handlers)
	if got := retention(applied); !got.Equal(types.Int64Value(5)) || stored() != "5" {
		t.Fatalf("create: state %v, Core %s", got, stored())
	}

	// 0 keeps every checkpoint: a value of its own, sent as 0.
	config["checkpoint_retention"] = tfNumber(0)
	applied = applyThroughServer(t, c.typeName, r, &applied, config, handlers)
	body := core.lastUpdate()
	if v, sent := body["checkpoint_retention"]; !sent || v != float64(0) || body["clear_checkpoint_retention"] != nil {
		t.Errorf("set to 0: update body %v", body)
	}
	if got := retention(applied); !got.Equal(types.Int64Value(0)) || stored() != "0" {
		t.Errorf("set to 0: state %v, Core %s", got, stored())
	}

	// Removed from the configuration: back to inheriting, the clear
	// alone.
	delete(config, "checkpoint_retention")
	applied = applyThroughServer(t, c.typeName, r, &applied, config, handlers)
	body = core.lastUpdate()
	if _, sent := body["checkpoint_retention"]; sent || body["clear_checkpoint_retention"] != true {
		t.Errorf("removed: update body %v", body)
	}
	if got := retention(applied); !got.IsNull() || stored() != "none" {
		t.Errorf("removed: state %v, Core %s", got, stored())
	}

	// Set in Cicada outside Terraform: the refresh reads it, the plan
	// changes it back, and the apply clears it again.
	core.stored = ptr[int64](7)
	refreshed, diags := refreshThroughServer(t, c.typeName, r, applied, handlers)
	failOnErrors(t, "refresh", diags)
	if refreshed == nil || !retention(*refreshed).Equal(types.Int64Value(7)) {
		t.Fatalf("drift: the refresh did not read the value set in Cicada")
	}
	updates := len(core.updates)
	applied = applyThroughServer(t, c.typeName, r, refreshed, config, handlers)
	body = core.lastUpdate()
	if len(core.updates) != updates+1 || body["clear_checkpoint_retention"] != true {
		t.Errorf("drift: update body %v", body)
	}
	if got := retention(applied); !got.IsNull() || stored() != "none" {
		t.Errorf("drift: state %v, Core %s", got, stored())
	}

	// Created without it: nothing to inherit from Terraform's side.
	core.stored = ptr[int64](3)
	applied = applyThroughServer[M](t, c.typeName, r, nil, config, handlers)
	if v := core.creates[len(core.creates)-1]["checkpoint_retention"]; v != nil {
		t.Errorf("a create without it sent checkpoint_retention %v", v)
	}
	if got := retention(applied); !got.IsNull() || stored() != "none" {
		t.Errorf("create without it: state %v, Core %s", got, stored())
	}
}

// TestCheckpointRetentionUpdateBody checks `checkpoint_retention` goes
// out only when it changes (an unrelated update must not take the
// capability the setting needs), as a value when the plan sets one and
// as `clear_checkpoint_retention` alone when the plan removes it.
func TestCheckpointRetentionUpdateBody(t *testing.T) {
	set := func(v int64) types.Int64 { return types.Int64Value(v) }
	cases := []struct {
		name           string
		prior, planned types.Int64
		keys           string
	}{
		{"unchanged", set(5), set(5), ""},
		{"unchanged none", types.Int64Null(), types.Int64Null(), ""},
		{"set", types.Int64Null(), set(5), "checkpoint_retention"},
		{"changed", set(5), set(0), "checkpoint_retention"},
		{"removed", set(0), types.Int64Null(), "clear_checkpoint_retention"},
	}
	// The body keys expected next to the unrelated change other.
	withOther := func(keys, other string) string {
		want := []string{"id", other}
		if keys != "" {
			want = append(want, keys)
		}
		sort.Strings(want)
		return strings.Join(want, ",")
	}
	for _, uc := range cases {
		fake, c := newFakeCore(t, map[string]fakeHandler{
			"/write/UpdateSecret": respond(client.Secret{
				Id: "secret_1", Name: "DB_PASSWORD", Environment: "env_1", EnvironmentName: "app",
				EncryptionKey: ptr("enckey_1"), Data: ptr("x"), CreatedAt: testTime, UpdatedAt: testTime,
			}),
			"/write/UpdateEnvironment": respond(storedEnvironment("app", nil)),
			"/write/UpdateNode": respond(client.Node{
				Id: "node_1", Filesystem: "fs_1", Inode: 2, Parent: 1, Name: "app.env", Kind: "File",
				Checkpointing: "Inherit", Interpolation: "Inherit", EncryptionKey: ptr("enckey_1"),
				CreatedAt: testTime, UpdatedAt: testTime,
			}),
			"/write/UpdateFilesystem": respond(client.Filesystem{
				Id: "fs_1", Name: "app", Checkpointing: "Enabled", Interpolation: "Brackets",
				EncryptionKey: ptr("enckey_1"), CreatedAt: testTime, UpdatedAt: testTime,
			}),
		})

		// Each next to an unrelated change, which goes out alone when
		// the retention does not change.
		secretPrior, secretPlanned := secretValue("env_1", ptr("x")), secretValue("env_1", ptr("x"))
		secretPrior.CheckpointRetention, secretPlanned.CheckpointRetention = uc.prior, uc.planned
		secretPlanned.Description = types.StringValue("db")
		_, _ = runUpdate(t, &secretResource{baseResource{client: c}}, secretPrior, secretPlanned)
		if keys, want := keysOf(fake.sent("/write/UpdateSecret")), withOther(uc.keys, "description"); keys != want {
			t.Errorf("secret, %s: body keys %s, want %s", uc.name, keys, want)
		}

		envPrior, envPlanned := environmentValue("app", nil, "app"), environmentValue("app", nil, "app")
		envPrior.CheckpointRetention, envPlanned.CheckpointRetention = uc.prior, uc.planned
		envPlanned.Description = types.StringValue("db")
		_, _ = runUpdate(t, &environmentResource{baseResource{client: c}}, envPrior, envPlanned)
		if keys, want := keysOf(fake.sent("/write/UpdateEnvironment")), withOther(uc.keys, "description"); keys != want {
			t.Errorf("environment, %s: body keys %s, want %s", uc.name, keys, want)
		}

		nodePrior, nodePlanned := nodeValue(ptr("x")), nodeValue(ptr("x"))
		nodePrior.CheckpointRetention, nodePlanned.CheckpointRetention = uc.prior, uc.planned
		nodePlanned.Perm = types.StringValue("0600")
		_, _ = runUpdate(t, &nodeResource{baseResource{client: c}}, nodePrior, nodePlanned)
		if keys, want := keysOf(fake.sent("/write/UpdateNode")), withOther(uc.keys, "perm"); keys != want {
			t.Errorf("node, %s: body keys %s, want %s", uc.name, keys, want)
		}

		fsPrior, fsPlanned := filesystemValue(), filesystemValue()
		fsPrior.CheckpointRetention, fsPlanned.CheckpointRetention = uc.prior, uc.planned
		fsPlanned.Interpolation = types.StringValue("Disabled")
		_, _ = runUpdate(t, &filesystemResource{baseResource{client: c}}, fsPrior, fsPlanned)
		if keys, want := keysOf(fake.sent("/write/UpdateFilesystem")), withOther(uc.keys, "interpolation"); keys != want {
			t.Errorf("filesystem, %s: body keys %s, want %s", uc.name, keys, want)
		}
	}
}

// TestCheckpointRetentionNamesItsCapabilities checks every
// `checkpoint_retention` says what a change takes (decision C-B-4):
// `0` the resource's update capability, any other value or the
// removal `checkpoint:delete` where Core checks the native delete of
// the target's checkpoints.
func TestCheckpointRetentionNamesItsCapabilities(t *testing.T) {
	for typeName, want := range map[string][2]string{
		"cicada_secret":      {"`secret:update`", "`checkpoint:delete` on the secret's environment"},
		"cicada_environment": {"`environment:update`", "`checkpoint:delete` on the environment"},
		"cicada_node":        {"`file:update`", "`checkpoint:delete` on the node's path"},
		"cicada_filesystem":  {"`filesystem:update`", "`checkpoint:delete` on the whole filesystem"},
	} {
		var r resource.Resource
		for _, c := range retentionCases() {
			if c.typeName == typeName {
				r = c.resource()
			}
		}
		if r == nil {
			t.Fatalf("no retention case for %s", typeName)
		}
		description := resourceSchemaOf(t, r).Attributes["checkpoint_retention"].GetMarkdownDescription()
		for _, text := range want {
			if !strings.Contains(description, text) {
				t.Errorf("%s: the description does not name %s: %s", typeName, text, description)
			}
		}
	}
}
