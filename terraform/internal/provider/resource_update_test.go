package provider

import (
	"context"
	"net/http"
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

// updateCase is one Update run: the prior state and the plan, and the
// exact keys the update body must carry.
type updateCase[M any] struct {
	name           string
	prior, planned M
	keys           string
}

// ---------------------------------------------------------------------------
// cicada_filesystem_provider

func filesystemProviderValue(credential, key, tokenPath *string) filesystemProviderModel {
	return filesystemProviderModel{
		Id:               types.StringValue("fsprov_1"),
		Name:             types.StringValue("github"),
		Kind:             types.StringValue("Git"),
		Endpoint:         types.StringValue("https://github.com"),
		PollIntervalSecs: types.Int64Value(300),
		Credential:       types.StringPointerValue(credential),
		EncryptionKey:    types.StringPointerValue(key),
		TokenPath:        types.StringPointerValue(tokenPath),
		CreatedAt:        types.StringValue(testTime),
		UpdatedAt:        types.StringValue(testTime),
	}
}

// TestFilesystemProviderUpdateBody checks the update sends `endpoint`
// and the credential fields only when they change: Core syncs every
// sourced filesystem inline whenever one is sent, so a rename or a new
// poll interval must not carry them.
func TestFilesystemProviderUpdateBody(t *testing.T) {
	token, key := ptr("ghp_1"), ptr("enckey_1")
	renamed := filesystemProviderValue(token, key, nil)
	renamed.Name = types.StringValue("github-org")
	polled := filesystemProviderValue(token, key, nil)
	polled.PollIntervalSecs = types.Int64Value(60)
	moved := filesystemProviderValue(token, key, nil)
	moved.Endpoint = types.StringValue("https://git.example.com")
	imported := filesystemProviderValue(nil, key, nil)
	cases := []updateCase[filesystemProviderModel]{
		{"rename", filesystemProviderValue(token, key, nil), renamed, "id,name,poll_interval_secs"},
		{"poll interval", filesystemProviderValue(token, key, nil), polled, "id,name,poll_interval_secs"},
		{"endpoint", filesystemProviderValue(token, key, nil), moved, "endpoint,id,name,poll_interval_secs"},
		{"new token", filesystemProviderValue(token, key, nil), filesystemProviderValue(ptr("ghp_2"), key, nil), "credential,encryption_key,id,name,poll_interval_secs"},
		{"token to another key", filesystemProviderValue(token, key, nil), filesystemProviderValue(token, ptr("enckey_2"), nil), "credential,encryption_key,id,name,poll_interval_secs"},
		{"token after an import", imported, filesystemProviderValue(token, key, nil), "credential,encryption_key,id,name,poll_interval_secs"},
		{"token to file", filesystemProviderValue(token, key, nil), filesystemProviderValue(nil, nil, ptr("/etc/token")), "id,name,poll_interval_secs,token_path"},
		{"same file", filesystemProviderValue(nil, nil, ptr("/etc/token")), filesystemProviderValue(nil, nil, ptr("/etc/token")), "id,name,poll_interval_secs"},
		{"other file", filesystemProviderValue(nil, nil, ptr("/etc/token")), filesystemProviderValue(nil, nil, ptr("/etc/token2")), "id,name,poll_interval_secs,token_path"},
		{"token dropped (public)", filesystemProviderValue(token, key, nil), filesystemProviderValue(nil, nil, nil), "clear_credential,id,name,poll_interval_secs"},
		{"file dropped (public)", filesystemProviderValue(nil, nil, ptr("/etc/token")), filesystemProviderValue(nil, nil, nil), "clear_credential,id,name,poll_interval_secs"},
		{"imported token dropped", imported, filesystemProviderValue(nil, nil, nil), "clear_credential,id,name,poll_interval_secs"},
		{"stays public", filesystemProviderValue(nil, nil, nil), filesystemProviderValue(nil, nil, nil), "id,name,poll_interval_secs"},
	}
	for _, c := range cases {
		body := filesystemProviderUpdateBody(&c.planned, &c.prior)
		if keys := keysOf(body); keys != c.keys {
			t.Errorf("%s: body keys %s, want %s (%v)", c.name, keys, c.keys, body)
		}
	}

	// And through Update: the body reaches Core as built.
	fake, c := newFakeCore(t, map[string]fakeHandler{
		"/write/UpdateFilesystemProvider": respond(client.FilesystemProvider{
			Id: "fsprov_1", Name: "github-org", Kind: "Git", Endpoint: "https://github.com",
			PollIntervalSecs: 300, CredentialSet: true, EncryptionKey: key, CreatedAt: testTime, UpdatedAt: testTime,
		}),
	})
	out, diags := runUpdate(t, &filesystemProviderResource{baseResource{client: c}}, filesystemProviderValue(token, key, nil), renamed)
	if diags.HasError() {
		t.Fatal(diags)
	}
	if keys := keysOf(fake.sent("/write/UpdateFilesystemProvider")); keys != "id,name,poll_interval_secs" {
		t.Errorf("rename sent %s", keys)
	}
	if out.Name.ValueString() != "github-org" || out.Credential.ValueString() != "ghp_1" {
		t.Errorf("state: %+v", out)
	}
}

// ---------------------------------------------------------------------------
// cicada_secret_provider

func secretProviderValue(kind string, credentialId *string) secretProviderModel {
	m := secretProviderModel{
		Id:            types.StringValue("secprov_1"),
		Name:          types.StringValue("vault"),
		Kind:          types.StringValue(kind),
		Endpoint:      types.StringValue("https://vault.example.com"),
		CredentialId:  types.StringPointerValue(credentialId),
		Credential:    types.StringValue("token"),
		EncryptionKey: types.StringValue("enckey_1"),
		CacheTtlSecs:  types.Int64Value(120),
		CreatedAt:     types.StringValue(testTime),
		UpdatedAt:     types.StringValue(testTime),
	}
	if kind == "Barbican" {
		m.AuthEndpoint = types.StringValue("https://keystone.example.com")
	}
	return m
}

// TestSecretProviderUpdateBody checks `credential_id` only travels when
// it changes ("" clears it) and `auth_endpoint` only for Barbican.
func TestSecretProviderUpdateBody(t *testing.T) {
	fake, c := newFakeCore(t, map[string]fakeHandler{
		"/write/UpdateSecretProvider": respond(client.SecretProvider{
			Id: "secprov_1", Name: "vault", Kind: "Vault", Endpoint: "https://vault.example.com",
			EncryptionKey: ptr("enckey_1"), CacheTtlSecs: 120, CreatedAt: testTime, UpdatedAt: testTime,
		}),
	})
	r := &secretProviderResource{baseResource{client: c}}
	cases := []updateCase[secretProviderModel]{
		{"unchanged approle", secretProviderValue("Vault", ptr("role")), secretProviderValue("Vault", ptr("role")), "cache_ttl_secs,credential,encryption_key,endpoint,id,name"},
		{"approle dropped", secretProviderValue("Vault", ptr("role")), secretProviderValue("Vault", nil), "cache_ttl_secs,credential,credential_id,encryption_key,endpoint,id,name"},
		{"barbican", secretProviderValue("Barbican", ptr("app")), secretProviderValue("Barbican", ptr("app")), "auth_endpoint,cache_ttl_secs,credential,encryption_key,endpoint,id,name"},
	}
	for _, uc := range cases {
		fake.reset()
		_, _ = runUpdate(t, r, uc.prior, uc.planned)
		body := fake.sent("/write/UpdateSecretProvider")
		if keys := keysOf(body); keys != uc.keys {
			t.Errorf("%s: body keys %s, want %s", uc.name, keys, uc.keys)
		}
		if uc.name == "approle dropped" && body["credential_id"] != "" {
			t.Errorf("a dropped credential_id must be sent as \"\": %v", body)
		}
	}
}

// ---------------------------------------------------------------------------
// cicada_key_provider

// TestKeyProviderUpdateBody checks the credential source switch: an
// inline credential sends its parts and the bootstrap key, files send
// the paths (the OvhKms certificate paths only for OvhKms), and
// `credential_id` only travels when it changes, never for OvhKms.
func TestKeyProviderUpdateBody(t *testing.T) {
	fake, c := newFakeCore(t, map[string]fakeHandler{
		"/write/UpdateKeyProvider": respond(client.KeyProvider{
			Id: "keyprov_1", Name: "kms", Kind: "Vault", Endpoint: "https://vault.example.com",
			CreatedAt: testTime, UpdatedAt: testTime,
		}),
	})
	r := &keyProviderResource{baseResource{client: c}}
	inline := keyProviderModel{
		Id: types.StringValue("keyprov_1"), Name: types.StringValue("kms"), Kind: types.StringValue("Vault"),
		Endpoint: types.StringValue("https://vault.example.com"), Credential: types.StringValue("token"),
		EncryptionKey: types.StringValue("enckey_1"), CreatedAt: types.StringValue(testTime), UpdatedAt: types.StringValue(testTime),
	}
	files := inline
	files.Credential, files.EncryptionKey = types.StringNull(), types.StringNull()
	files.TokenPath = types.StringValue("/etc/vault-token")
	ovh := files
	ovh.Kind, ovh.KmsId, ovh.CertificatePath = types.StringValue("OvhKms"), types.StringValue("kms"), types.StringValue("/etc/cert.pem")
	ovh.TokenPath = types.StringNull()
	approle := inline
	approle.CredentialId = types.StringValue("role")
	cases := []updateCase[keyProviderModel]{
		{"inline", inline, inline, "certificate,certificate_key,credential,encryption_key,endpoint,id,name"},
		{"inline to files", inline, files, "endpoint,id,name,token_path"},
		{"ovh files", ovh, ovh, "certificate_key_path,certificate_path,endpoint,id,name,token_path"},
		{"approle added", inline, approle, "certificate,certificate_key,credential,credential_id,encryption_key,endpoint,id,name"},
	}
	for _, uc := range cases {
		fake.reset()
		_, _ = runUpdate(t, r, uc.prior, uc.planned)
		if keys := keysOf(fake.sent("/write/UpdateKeyProvider")); keys != uc.keys {
			t.Errorf("%s: body keys %s, want %s", uc.name, keys, uc.keys)
		}
	}
}

// ---------------------------------------------------------------------------
// cicada_secret_mapping

func secretMappingValue() secretMappingModel {
	return secretMappingModel{
		Id: types.StringValue("secmap_1"), Name: types.StringValue("vault"),
		Environment: types.StringValue("env_1"), EnvironmentName: types.StringValue("app"),
		SecretProvider: types.StringValue("secprov_1"), Position: types.Int64Value(0),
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
			Provider: "secprov_1", Mode: "Path", Path: "secret/app", CreatedAt: testTime, UpdatedAt: testTime,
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

// ---------------------------------------------------------------------------
// cicada_filesystem

func filesystemValue() filesystemModel {
	return filesystemModel{
		Id: types.StringValue("fs_1"), Name: types.StringValue("app"),
		Checkpointing: types.StringValue("Enabled"), Interpolation: types.StringValue("Brackets"),
		EncryptionKey: types.StringValue("enckey_1"), UnrotatedNodes: types.Int64Value(0),
		FilesystemProvider: types.StringValue("fsprov_1"), Repo: types.StringValue("org/configs"),
		Link: types.StringValue("https://github.com/org/configs"), Subpath: types.StringValue(""),
		CreatedAt: types.StringValue(testTime), UpdatedAt: types.StringValue(testTime),
	}
}

// TestFilesystemUpdateBody checks the rotation-triggering
// `encryption_key` and the verification-triggering source fields only
// travel when they change, and a dropped source goes as clear_source.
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
	rotated := filesystemValue()
	rotated.EncryptionKey = types.StringValue("enckey_2")
	branch := filesystemValue()
	branch.GitRef = types.StringValue("main")
	released := filesystemValue()
	released.FilesystemProvider, released.Repo = types.StringNull(), types.StringNull()
	cases := []updateCase[filesystemModel]{
		{"rename", filesystemValue(), renamed, "checkpointing,id,interpolation,name"},
		{"rotation", filesystemValue(), rotated, "checkpointing,encryption_key,id,interpolation,name"},
		{"git ref", filesystemValue(), branch, "checkpointing,git_ref,id,interpolation,name"},
		{"source dropped", filesystemValue(), released, "checkpointing,clear_source,id,interpolation,name"},
	}
	for _, uc := range cases {
		fake.reset()
		_, _ = runUpdate(t, r, uc.prior, uc.planned)
		if keys := keysOf(fake.sent("/write/UpdateFilesystem")); keys != uc.keys {
			t.Errorf("%s: body keys %s, want %s", uc.name, keys, uc.keys)
		}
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
// unchanged value stays as planned in state.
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
	if out.Data.ValueString() != "A=1" {
		t.Errorf("state data %q, want the planned value", out.Data.ValueString())
	}

	fake.reset()
	out, diags = runUpdate(t, r, nodeValue(ptr("A=1")), nodeValue(ptr("B=2")))
	if diags.HasError() {
		t.Fatal(diags)
	}
	if paths := strings.Join(fake.paths(), " "); paths != "/write/UpdateNode /write/UpdateNodeData" {
		t.Errorf("data change requests: %s", paths)
	}
	if body := fake.sent("/write/UpdateNodeData"); body["data"] != "B=2" || body["id"] != "node_1" {
		t.Errorf("data body: %v", body)
	}
	if out.Data.ValueString() != "B=2" {
		t.Errorf("state data %q", out.Data.ValueString())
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
	if keys := keysOf(fake.sent("/write/UpdateSecret")); keys != "description,id,name" {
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
	if body := fake.sent("/write/UpdateSecret"); keysOf(body) != "description,environment,id,name" || body["environment"] != "env_2" {
		t.Errorf("move body: %v", body)
	}
	if body := fake.sent("/write/UpdateSecretData"); body["data"] != "new" {
		t.Errorf("data body: %v", body)
	}
	// UpdateSecretData skips the environment name lookup: carried over.
	if out.EnvironmentName.ValueString() != "app/prod" {
		t.Errorf("environment_name %q", out.EnvironmentName.ValueString())
	}
}

// ---------------------------------------------------------------------------
// cicada_encryption_key

func encryptionKeyValue(kind string) encryptionKeyModel {
	return encryptionKeyModel{
		Id: types.StringValue("enckey_1"), Name: types.StringValue("main"), Kind: types.StringValue(kind),
		Cipher: types.StringValue("XChaCha20Poly1305"), Default: types.BoolValue(false), App: types.BoolValue(false),
		UnrotatedAppSecrets: types.Int64Value(0), Initialized: types.BoolValue(true),
		CreatedAt: types.StringValue(testTime), UpdatedAt: types.StringValue(testTime),
	}
}

// TestEncryptionKeyUpdateBody checks `path` only goes out for Disk
// keys, `provider` only for External ones, and `app` only when it
// changes (changing it needs a super admin).
func TestEncryptionKeyUpdateBody(t *testing.T) {
	fake, c := newFakeCore(t, map[string]fakeHandler{
		"/write/UpdateEncryptionKey": respond(client.EncryptionKey{Id: "enckey_1", Name: "main", Kind: "Database", Cipher: "XChaCha20Poly1305", CreatedAt: testTime, UpdatedAt: testTime}),
		"/read/GetEncryptionKey":     respond(client.EncryptionKey{Id: "enckey_1", Name: "main", Kind: "Database", Cipher: "XChaCha20Poly1305", CreatedAt: testTime, UpdatedAt: testTime}),
	})
	r := &encryptionKeyResource{baseResource{client: c}}
	disk := encryptionKeyValue("Disk")
	disk.Path = types.StringValue("/keys/main.key")
	external := encryptionKeyValue("External")
	external.KeyProvider = types.StringValue("keyprov_1")
	external.Path = types.StringValue("secret/cicada/key")
	appKey := encryptionKeyValue("Database")
	appKey.App = types.BoolValue(true)
	renamedAppKey := appKey
	renamedAppKey.Name = types.StringValue("renamed")
	cases := []updateCase[encryptionKeyModel]{
		{"database", encryptionKeyValue("Database"), encryptionKeyValue("Database"), "cipher,default,id,name"},
		{"disk", disk, disk, "cipher,default,id,name,path"},
		{"external", external, external, "cipher,default,id,name,provider"},
		{"app key renamed", appKey, renamedAppKey, "cipher,default,id,name"},
		{"app set", encryptionKeyValue("Database"), appKey, "app,cipher,default,id,name"},
		{"app unset", appKey, encryptionKeyValue("Database"), "app,cipher,default,id,name"},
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
	}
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

// plannedNewKey is a create plan for a Database key, the computed
// attributes unknown.
func plannedNewKey(app bool) encryptionKeyModel {
	planned := encryptionKeyValue("Database")
	planned.App = types.BoolValue(app)
	planned.Id, planned.Cipher, planned.Initialized = types.StringUnknown(), types.StringUnknown(), types.BoolUnknown()
	planned.UnrotatedAppSecrets = types.Int64Unknown()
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
// API replaces the lists).
func TestPolicyUpdateBody(t *testing.T) {
	fake, c := newFakeCore(t, map[string]fakeHandler{
		"/write/UpdatePolicy": respond(client.Policy{Id: "policy_1", Name: "readers", Enabled: true, Environments: []string{"env_2"}, CreatedAt: testTime, UpdatedAt: testTime}),
	})
	prior := policyModel{
		Id: types.StringValue("policy_1"), Name: types.StringValue("readers"), Enabled: types.BoolValue(true),
		Groups: mustSet(t), Filesystems: mustSet(t), AllFilesystems: types.BoolValue(false),
		Environments: mustSet(t, "env_1"), AllEnvironments: types.BoolValue(false),
		FilesystemWrite: types.BoolValue(false), SecretWrite: types.BoolValue(false),
		CreatedAt: types.StringValue(testTime), UpdatedAt: types.StringValue(testTime),
	}
	planned := prior
	planned.Environments = mustSet(t, "env_2")
	_, diags := runUpdate(t, &policyResource{baseResource{client: c}}, prior, planned)
	if diags.HasError() {
		t.Fatal(diags)
	}
	body := fake.sent("/write/UpdatePolicy")
	want := "all_environments,all_filesystems,enabled,environments,filesystem_write,filesystems,groups,id,name,secret_write"
	if keys := keysOf(body); keys != want {
		t.Errorf("body keys %s, want %s", keys, want)
	}
	if envs, _ := body["environments"].([]any); len(envs) != 1 || envs[0] != "env_2" {
		t.Errorf("environments: %v", body["environments"])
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
	if keys := keysOf(body); keys != "cidr_whitelist,device_key_max_age_secs,enabled,groups,id,name" {
		t.Errorf("body keys %s", keys)
	}
	if out.PrivateKey.ValueString() != "O_secret_O" || out.Name.ValueString() != "renamed" {
		t.Errorf("state: %+v", out)
	}
}
