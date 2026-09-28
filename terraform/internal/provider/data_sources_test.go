package provider

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	"github.com/moghtech/terraform-provider-cicada/internal/client"
)

// TestSecretMappingDataSourceNameLookup checks a mapping name — unique
// per environment only — resolves to exactly one mapping: a name
// shared across environments is an error naming them, `environment`
// (by id or path, resolved by Core, so a path spelled with surrounding
// slashes still matches) narrows it, and the listing asks for the name
// as a search term (a substring match: `vault-2` must not match).
func TestSecretMappingDataSourceNameLookup(t *testing.T) {
	mappings := []client.SecretMapping{
		{Id: "secmap_1", Name: "vault", Environment: "env_app", EnvironmentName: "app", Provider: "secprov_1", Mode: "Map", Path: "secret/app", CreatedAt: testTime, UpdatedAt: testTime},
		{Id: "secmap_2", Name: "vault", Environment: "env_prod", EnvironmentName: "app/prod", Provider: "secprov_1", Mode: "Map", Path: "secret/prod", CreatedAt: testTime, UpdatedAt: testTime},
		{Id: "secmap_3", Name: "vault-2", Environment: "env_prod", EnvironmentName: "app/prod", Provider: "secprov_1", Mode: "Map", Path: "secret/other", CreatedAt: testTime, UpdatedAt: testTime},
	}
	environments := []client.Environment{
		{Id: "env_app", Name: "app", Path: "app", CreatedAt: testTime, UpdatedAt: testTime},
		{Id: "env_prod", Name: "prod", Parent: ptr("env_app"), Path: "app/prod", CreatedAt: testTime, UpdatedAt: testTime},
	}
	fake, c := newFakeCore(t, map[string]fakeHandler{
		"/read/ListSecretMappings": respond(mappings),
		// Core's get_environment: by id, or by normalized path.
		"/read/GetEnvironment": func(params map[string]any) (int, any) {
			lookup, _ := params["environment"].(string)
			for _, e := range environments {
				if e.Id == lookup || e.Path == strings.Trim(strings.TrimSpace(lookup), "/") {
					return http.StatusOK, e
				}
			}
			return http.StatusNotFound, map[string]any{"error": "no environment"}
		},
	})
	d := &secretMappingDataSource{baseDataSource{client: c}}

	_, diags := runDataSource(t, d, map[string]tftypes.Value{"name": tfString("vault")})
	if !errorsContain(diags, "Ambiguous secret mapping") || !errorsContain(diags, "secmap_1 in app") || !errorsContain(diags, "secmap_2 in app/prod") {
		t.Errorf("ambiguous name: %v", diags)
	}
	sent := fake.sent("/read/ListSecretMappings")
	if terms, _ := sent["terms"].([]any); len(terms) != 1 || terms[0] != "vault" || sent["limit"] != float64(0) {
		t.Errorf("list params: %v", sent)
	}

	for _, env := range []string{"app/prod", "env_prod", "app/prod/", "/app/prod"} {
		state, diags := runDataSource(t, d, map[string]tftypes.Value{"name": tfString("vault"), "environment": tfString(env)})
		if diags.HasError() {
			t.Fatalf("%s: %v", env, diags)
		}
		if id := stringAt(t, state, "id"); id.ValueString() != "secmap_2" {
			t.Errorf("%s: picked %v", env, id)
		}
		// The configured lookup keeps its spelling.
		if got := stringAt(t, state, "environment"); got.ValueString() != env {
			t.Errorf("environment %v, want %q", got, env)
		}
		if got := stringAt(t, state, "environment_name"); got.ValueString() != "app/prod" {
			t.Errorf("environment_name %v", got)
		}
	}

	state, diags := runDataSource(t, d, map[string]tftypes.Value{"name": tfString("vault-2")})
	if diags.HasError() {
		t.Fatal(diags)
	}
	if got := stringAt(t, state, "environment"); got.ValueString() != "env_prod" {
		t.Errorf("unconfigured environment reads back the id: %v", got)
	}

	_, diags = runDataSource(t, d, map[string]tftypes.Value{"name": tfString("vault-2"), "environment": tfString("app")})
	if !errorsContain(diags, "Secret mapping not found") || !errorsContain(diags, "in environment app") {
		t.Errorf("not found in the environment: %v", diags)
	}

	// An unknown environment is its own error, not "not found".
	_, diags = runDataSource(t, d, map[string]tftypes.Value{"name": tfString("vault"), "environment": tfString("app/staging")})
	if !errorsContain(diags, "Failed to resolve environment app/staging") {
		t.Errorf("unknown environment: %v", diags)
	}
}

// TestEncryptionKeyDataSourceLookup checks the name lookup picks the
// exact name among the listing's substring matches (with its app /
// kms flags and count), and an id lookup landing on an archived key
// is refused.
func TestEncryptionKeyDataSourceLookup(t *testing.T) {
	_, c := newFakeCore(t, map[string]fakeHandler{
		"/read/ListEncryptionKeys": respond([]client.EncryptionKey{
			{Id: "enckey_2", Name: "main-2", Kind: "Database", Cipher: "Aes256Gcm", CreatedAt: testTime, UpdatedAt: testTime},
			{Id: "enckey_1", Name: "main", Kind: "Memory", Cipher: "XChaCha20Poly1305", Initialized: ptr(false), App: true, UnrotatedAppSecrets: 3, Kms: true, CreatedAt: testTime, UpdatedAt: testTime},
		}),
		"/read/GetEncryptionKey": respond(client.EncryptionKey{
			Id: "enckey_old", Name: "old", Kind: "Database", Cipher: "XChaCha20Poly1305",
			Archived: ptr("2026-09-23T00:00:00Z"), CreatedAt: testTime, UpdatedAt: testTime,
		}),
	})
	d := &encryptionKeyDataSource{baseDataSource{client: c}}

	state, diags := runDataSource(t, d, map[string]tftypes.Value{"name": tfString("main")})
	if diags.HasError() {
		t.Fatal(diags)
	}
	var initialized, app, kms types.Bool
	var unrotated types.Int64
	state.GetAttribute(context.Background(), path.Root("initialized"), &initialized)
	state.GetAttribute(context.Background(), path.Root("app"), &app)
	state.GetAttribute(context.Background(), path.Root("kms"), &kms)
	state.GetAttribute(context.Background(), path.Root("unrotated_app_secrets"), &unrotated)
	if id := stringAt(t, state, "id"); id.ValueString() != "enckey_1" || initialized.ValueBool() {
		t.Errorf("picked %v (initialized %v)", id, initialized)
	}
	if !app.ValueBool() || unrotated.ValueInt64() != 3 {
		t.Errorf("app %v, unrotated_app_secrets %v", app, unrotated)
	}
	if !kms.ValueBool() {
		t.Errorf("kms %v", kms)
	}

	_, diags = runDataSource(t, d, map[string]tftypes.Value{"name": tfString("other")})
	if !errorsContain(diags, "Encryption key not found") {
		t.Errorf("unknown name: %v", diags)
	}

	_, diags = runDataSource(t, d, map[string]tftypes.Value{"id": tfString("enckey_old")})
	if !errorsContain(diags, "not found (archived)") {
		t.Errorf("archived id: %v", diags)
	}
}

// TestLoginProviderDataSourceLookup checks a provider name (not
// unique) shared by two providers is an error pointing at `slug`, the
// slug and either id pick one, and the data source reports the
// effective `enabled` next to `secret_set`.
func TestLoginProviderDataSourceLookup(t *testing.T) {
	config := func(clientId string) *client.ProviderConfig {
		return &client.ProviderConfig{Kind: "Oidc", Params: client.ProviderParams{Enabled: true, ClientId: clientId, Provider: "https://sso.example.com"}}
	}
	_, c := newFakeCore(t, map[string]fakeHandler{
		"/read/ListLoginProviders": respond([]client.LoginProvider{
			{Id: "loginprov_1", ProviderId: "aaaa", Name: "SSO", Slug: "sso", Enabled: false, SecretSet: true, Config: config("one"), CreatedAt: testTime, UpdatedAt: testTime},
			{Id: "loginprov_2", ProviderId: "bbbb", Name: "SSO", Slug: "sso-2", Enabled: true, Config: config("two"), CreatedAt: testTime, UpdatedAt: testTime},
		}),
	})
	d := &loginProviderDataSource{baseDataSource{client: c}}

	_, diags := runDataSource(t, d, map[string]tftypes.Value{"name": tfString("SSO")})
	if !errorsContain(diags, "Ambiguous login provider") || !errorsContain(diags, "sso, sso-2") {
		t.Errorf("ambiguous name: %v", diags)
	}

	for _, lookup := range []map[string]tftypes.Value{
		{"slug": tfString("sso")},
		{"id": tfString("aaaa")},
		{"id": tfString("loginprov_1")},
	} {
		state, diags := runDataSource(t, d, lookup)
		if diags.HasError() {
			t.Fatalf("%v: %v", lookup, diags)
		}
		var enabled, secretSet types.Bool
		state.GetAttribute(context.Background(), path.Root("enabled"), &enabled)
		state.GetAttribute(context.Background(), path.Root("secret_set"), &secretSet)
		if stringAt(t, state, "client_id").ValueString() != "one" || stringAt(t, state, "record_id").ValueString() != "loginprov_1" ||
			enabled.ValueBool() || !secretSet.ValueBool() {
			t.Errorf("%v: client_id=%v enabled=%v secret_set=%v", lookup, stringAt(t, state, "client_id"), enabled, secretSet)
		}
	}

	_, diags = runDataSource(t, d, map[string]tftypes.Value{"slug": tfString("none")})
	if !errorsContain(diags, "Login provider not found") {
		t.Errorf("unknown slug: %v", diags)
	}
}

// TestTrustedIssuerDataSourceLookup checks an issuer name (not unique)
// shared by two issuers is an error naming their record ids, and an id
// picks one.
func TestTrustedIssuerDataSourceLookup(t *testing.T) {
	issuer := func(id string) client.TrustedIssuer {
		return client.TrustedIssuer{Id: id, Name: "GitHub Actions", Enabled: true, Issuer: "https://token.actions.githubusercontent.com",
			Keys: client.NewTrustedIssuerKeys("Discovery", ""), Audiences: []string{"cicada"}}
	}
	_, c := newFakeCore(t, map[string]fakeHandler{
		"/read/ListTrustedIssuers": respond([]client.TrustedIssuerRecord{
			{Id: "issuer_1", IssuerId: "aaaa", Issuer: issuer("aaaa"), CreatedAt: testTime, UpdatedAt: testTime},
			{Id: "issuer_2", IssuerId: "bbbb", Issuer: issuer("bbbb"), CreatedAt: testTime, UpdatedAt: testTime},
		}),
	})
	d := &trustedIssuerDataSource{baseDataSource{client: c}}

	_, diags := runDataSource(t, d, map[string]tftypes.Value{"name": tfString("GitHub Actions")})
	if !errorsContain(diags, "Ambiguous trusted issuer") || !errorsContain(diags, "issuer_1, issuer_2") {
		t.Errorf("ambiguous name: %v", diags)
	}
	state, diags := runDataSource(t, d, map[string]tftypes.Value{"id": tfString("issuer_2")})
	if diags.HasError() {
		t.Fatal(diags)
	}
	if got := stringAt(t, state, "id"); got.ValueString() != "bbbb" {
		t.Errorf("picked %v", got)
	}
}

// TestEnvironmentDataSourceByPath checks a nested environment is found
// by path (GetEnvironment takes it as is), the lookup keeps its
// spelling, and a `name` 404 points at `path`.
func TestEnvironmentDataSourceByPath(t *testing.T) {
	fake, c := newFakeCore(t, map[string]fakeHandler{
		"/read/GetEnvironment": func(params map[string]any) (int, any) {
			if params["environment"] != "app/prod" {
				return http.StatusNotFound, map[string]any{"error": "no environment"}
			}
			return http.StatusOK, client.Environment{Id: "env_prod", Name: "prod", Parent: ptr("env_app"), Path: "app/prod", CreatedAt: testTime, UpdatedAt: testTime}
		},
	})
	d := &environmentDataSource{baseDataSource{client: c}}
	state, diags := runDataSource(t, d, map[string]tftypes.Value{"path": tfString("app/prod")})
	if diags.HasError() {
		t.Fatal(diags)
	}
	if fake.sent("/read/GetEnvironment")["environment"] != "app/prod" {
		t.Errorf("lookup params: %v", fake.sent("/read/GetEnvironment"))
	}
	if stringAt(t, state, "id").ValueString() != "env_prod" || stringAt(t, state, "parent").ValueString() != "env_app" ||
		stringAt(t, state, "name").ValueString() != "prod" || stringAt(t, state, "path").ValueString() != "app/prod" {
		t.Errorf("state: id=%v parent=%v", stringAt(t, state, "id"), stringAt(t, state, "parent"))
	}

	_, diags = runDataSource(t, d, map[string]tftypes.Value{"name": tfString("prod")})
	if !errorsContain(diags, "look a nested environment up by `path`") {
		t.Errorf("name 404 hint: %v", diags)
	}
}

// TestNodeDataSourceInterpolated checks the path lookup carries the
// interpolation request: `interpolated` and the environments, in
// order, an id resolved to its path (only when interpolating).
func TestNodeDataSourceInterpolated(t *testing.T) {
	fake, c := newFakeCore(t, map[string]fakeHandler{
		"/read/GetEnvironment": respond(client.Environment{Id: "env_prod", Name: "prod", Path: "app/prod"}),
		"/read/FindNodeWithPath": respond(client.Node{
			Id: "node_1", Filesystem: "fs_1", Inode: 3, Parent: 2, Name: "app.env", Kind: "File",
			Perm: ptr[uint16](0o600), Checkpointing: "Inherit", Interpolation: "Inherit", Data: ptr("A=secret"),
			CreatedAt: testTime, UpdatedAt: testTime,
		}),
	})
	d := &nodeDataSource{baseDataSource{client: c}}
	state, diags := runDataSource(t, d, map[string]tftypes.Value{
		"filesystem":   tfString("fs_1"),
		"path":         tfString("/config/app.env"),
		"interpolated": tfBool(true),
		"environments": tftypes.NewValue(tftypes.List{ElementType: tftypes.String}, []tftypes.Value{tfString("app"), tfString("env_prod")}),
	})
	if diags.HasError() {
		t.Fatal(diags)
	}
	sent := fake.sent("/read/FindNodeWithPath")
	// The id is resolved to its path: interpolation requests address
	// environments by path only.
	envs, _ := sent["environments"].([]any)
	if sent["interpolated"] != true || sent["path"] != "/config/app.env" || len(envs) != 2 || envs[0] != "app" || envs[1] != "app/prod" {
		t.Errorf("lookup params: %v", sent)
	}
	if fake.sent("/read/GetEnvironment")["environment"] != "env_prod" {
		t.Errorf("id resolution: %v", fake.sent("/read/GetEnvironment"))
	}
	if stringAt(t, state, "data").ValueString() != "A=secret" || stringAt(t, state, "perm").ValueString() != "0600" {
		t.Errorf("data=%v perm=%v", stringAt(t, state, "data"), stringAt(t, state, "perm"))
	}

	// A plain read ignores the environments, so none is resolved (an
	// archived or gone id must not fail it).
	fake.reset()
	_, diags = runDataSource(t, d, map[string]tftypes.Value{
		"filesystem":   tfString("fs_1"),
		"path":         tfString("/config/app.env"),
		"environments": tftypes.NewValue(tftypes.List{ElementType: tftypes.String}, []tftypes.Value{tfString("env_gone")}),
	})
	if diags.HasError() {
		t.Fatal(diags)
	}
	if paths := fake.paths(); len(paths) != 1 || paths[0] != "/read/FindNodeWithPath" {
		t.Errorf("plain read requests: %v", paths)
	}
}

// TestDeviceDataSourceAgent checks the device's agent is exposed, so a
// cicada_loader connection is told apart from a Periphery on the same
// version.
func TestDeviceDataSourceAgent(t *testing.T) {
	device := client.Device{
		Id: "dev_1", Name: "app", Enabled: true, Connected: true,
		PeripheryVersion: ptr("0.20.0"), Agent: ptr("cicada_loader"),
		PublicKeys: []client.DevicePublicKey{{PublicKey: "key", CreatedAt: testTime}},
		CreatedAt:  testTime, UpdatedAt: testTime,
	}
	_, c := newFakeCore(t, map[string]fakeHandler{"/read/GetDevice": respond(device)})
	state, diags := runDataSource(t, &deviceDataSource{baseDataSource{client: c}}, map[string]tftypes.Value{"id": tfString("dev_1")})
	if diags.HasError() {
		t.Fatal(diags)
	}
	if stringAt(t, state, "agent").ValueString() != "cicada_loader" || stringAt(t, state, "periphery_version").ValueString() != "0.20.0" {
		t.Errorf("agent=%v version=%v", stringAt(t, state, "agent"), stringAt(t, state, "periphery_version"))
	}
}
