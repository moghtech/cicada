package provider

import (
	"net/http"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	"github.com/moghtech/terraform-provider-cicada/internal/client"
)

// moveCase is one provider Update: the prior state, the plan, and the
// requests Core must receive, in order, each as "<path> <body keys>".
type moveCase struct {
	name           string
	prior, planned providerResourceModel
	requests       []string
}

// providerCore is a fake Core for the provider resource: the move and
// update requests apply the name, endpoint, credential id, key and
// settings they carry to the stored record, and answer it (refuse lists
// the paths answering 403 instead).
type providerCore struct {
	kind, name, endpoint, key, tokenPath, jwtPath string
	credentialId, role                            *string
	cacheTtlSecs, pollIntervalSecs                int64
	refuse                                        map[string]bool
}

// storedProvider is a providerCore holding prior's record.
func storedProvider(prior providerResourceModel) *providerCore {
	return &providerCore{
		kind: prior.Kind.ValueString(), name: prior.Name.ValueString(), endpoint: prior.Endpoint.ValueString(),
		key: prior.EncryptionKey.ValueString(), tokenPath: prior.TokenPath.ValueString(), jwtPath: prior.JwtPath.ValueString(),
		credentialId: prior.CredentialId.ValueStringPointer(), role: prior.Role.ValueStringPointer(),
		cacheTtlSecs: prior.CacheTtlSecs.ValueInt64(), pollIntervalSecs: prior.PollIntervalSecs.ValueInt64(),
	}
}

// handle applies a request carrying params to the stored record,
// reporting whether it is refused.
func (p *providerCore) handle(path string, params map[string]any) bool {
	if p.refuse[path] {
		return false
	}
	if v, ok := params["name"].(string); ok {
		p.name = v
	}
	if v, ok := params["endpoint"].(string); ok {
		p.endpoint = v
	}
	if v, ok := params["encryption_key"].(string); ok {
		p.key = v
	}
	// The switch to a credential file or a workload identity drops the
	// stored credential.
	if v, ok := params["token_path"].(string); ok {
		p.tokenPath, p.key = v, ""
	}
	if v, ok := params["jwt_path"].(string); ok {
		p.jwtPath, p.key = v, ""
	}
	if v, ok := params["credential_id"].(string); ok {
		p.credentialId = &v
		if v == "" {
			p.credentialId = nil
		}
	}
	if v, ok := params["role"].(string); ok {
		p.role = &v
	}
	if v, ok := params["cache_ttl_secs"].(float64); ok {
		p.cacheTtlSecs = int64(v)
	}
	if v, ok := params["poll_interval_secs"].(float64); ok {
		p.pollIntervalSecs = int64(v)
	}
	return true
}

// record is the stored provider as Core answers it.
func (p *providerCore) record() client.Provider {
	r := providerRecord(p.kind, p.name, p.endpoint)
	r.CredentialId, r.CredentialSet, r.EncryptionKey = p.credentialId, p.key != "", nonEmpty(p.key)
	r.TokenPath, r.JwtPath, r.Role = nonEmpty(p.tokenPath), nonEmpty(p.jwtPath), p.role
	r.CacheTtlSecs, r.PollIntervalSecs = p.cacheTtlSecs, p.pollIntervalSecs
	return r
}

// handlers serves the update and move paths with the stored record.
func (p *providerCore) handlers() map[string]fakeHandler {
	handler := func(path string) fakeHandler {
		return func(params map[string]any) (int, any) {
			if !p.handle(path, params) {
				return http.StatusForbidden, map[string]any{"error": "refused"}
			}
			return http.StatusOK, p.record()
		}
	}
	return map[string]fakeHandler{
		"/write/UpdateProvider":              handler("/write/UpdateProvider"),
		"/write/UpdateProviderEncryptionKey": handler("/write/UpdateProviderEncryptionKey"),
	}
}

// nonEmpty is s as an optional record field: nil for "".
func nonEmpty(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// requestsOf spells what the fake Core received, for comparing with a
// moveCase's requests, and checks no request but an update carrying
// the credential carries one.
func requestsOf(t *testing.T, name string, fake *fakeCore) []string {
	t.Helper()
	fake.mu.Lock()
	defer fake.mu.Unlock()
	out := make([]string, len(fake.requests))
	for i, r := range fake.requests {
		out[i] = r.path + " " + keysOf(r.params)
		if strings.HasSuffix(r.path, "EncryptionKey") {
			for field := range r.params {
				if field != "id" && field != "encryption_key" {
					t.Errorf("%s: the move carries %s: %v", name, field, r.params)
				}
			}
		}
	}
	return out
}

// TestProviderCredentialKeyMoves checks the provider resource moves a
// stored inline credential onto a new `encryption_key` with
// UpdateProviderEncryptionKey whenever the key is the only credential
// change, on every kind: the credential is not sent (Core counts a
// re-sent one as a credential change, taking `encryption_key:custody`
// on a provider encryption keys live on, and resyncs the sourced
// filesystems), the
// update follows only for the other changes the plan makes, and a new
// credential, endpoint or `credential_id` keeps the one update
// carrying the credential under the new key. The update carries the
// unchanged `name` no longer (TestProviderUpdateSendsOnlyWhatChanged).
func TestProviderCredentialKeyMoves(t *testing.T) {
	str := types.StringValue
	const (
		move   = "/write/UpdateProviderEncryptionKey encryption_key,id"
		update = "/write/UpdateProvider "
	)
	vault := vaultProviderValue(nil)
	with := func(v providerResourceModel, change func(*providerResourceModel)) providerResourceModel {
		v.EncryptionKey = str("enckey_2")
		change(&v)
		return v
	}
	ovh := ovhProviderValue(ptr("token"), ptr("-----BEGIN CERTIFICATE-----"), nil, nil, nil)
	cicada := cicadaProviderValue(ptr("K_a_K"), "S_a_S")
	git := gitProviderValue(ptr("ghp_1"), ptr("enckey_1"), nil)
	cases := []moveCase{
		{"key alone", vault, with(vault, func(*providerResourceModel) {}), []string{move}},
		{"key and name", vault, with(vault, func(v *providerResourceModel) { v.Name = str("vault-2") }), []string{move, update + "id,name"}},
		{"key and cache ttl", vault, with(vault, func(v *providerResourceModel) { v.CacheTtlSecs = types.Int64Value(60) }),
			[]string{move, update + "cache_ttl_secs,id"}},
		{"ovh token and certificate, key alone", ovh, with(ovh, func(*providerResourceModel) {}), []string{move}},
		{"key and token", vault, with(vault, func(v *providerResourceModel) { v.Credential = str("token-2") }),
			[]string{update + "credential,encryption_key,id"}},
		{"key and endpoint", vault, with(vault, func(v *providerResourceModel) { v.Endpoint = str("https://vault-2.example.com") }),
			[]string{update + "credential,encryption_key,endpoint,id"}},
		{"key and approle", vault, with(vault, func(v *providerResourceModel) { v.CredentialId = str("role") }),
			[]string{update + "credential,credential_id,encryption_key,id"}},
		{"key and files", vault, vaultFileValue("/etc/vault-token"), []string{update + "id,token_path"}},
		// A workload identity holds no credential: nothing moves, the
		// switch is an update (its stored credential is cleared).
		{"identity", vault, withIdentity(vault, "/var/run/secrets/token"), []string{update + "id,jwt_path,role"}},
		{"cicada key alone (never verified)", cicada, with(cicada, func(*providerResourceModel) {}), []string{move}},
		{"cicada key and remote api key", cicada, with(cicada, func(v *providerResourceModel) { v.CredentialId = str("K_b_K") }),
			[]string{update + "credential,credential_id,encryption_key,id"}},
		{"git key alone (no resync)", git, with(git, func(*providerResourceModel) {}), []string{move}},
		{"git key and poll interval", git, with(git, func(v *providerResourceModel) { v.PollIntervalSecs = types.Int64Value(60) }),
			[]string{move, update + "id,poll_interval_secs"}},
		{"git key and token", git, with(git, func(v *providerResourceModel) { v.Credential = str("ghp_2") }),
			[]string{update + "credential,encryption_key,id"}},
		{"git key and endpoint", git, with(git, func(v *providerResourceModel) { v.Endpoint = str("https://git.example.com") }),
			[]string{update + "credential,encryption_key,endpoint,id"}},
	}
	for _, c := range cases {
		stored := storedProvider(c.prior)
		fake, cl := newFakeCore(t, stored.handlers())
		out, diags := runUpdate(t, &providerResource{baseResource{client: cl}}, c.prior, c.planned)
		if diags.HasError() {
			t.Errorf("%s: %v", c.name, diags)
			continue
		}
		if got := requestsOf(t, c.name, fake); strings.Join(got, " | ") != strings.Join(c.requests, " | ") {
			t.Errorf("%s: requests %v, want %v", c.name, got, c.requests)
		}
		if out.Name != c.planned.Name || out.EncryptionKey != c.planned.EncryptionKey || out.Credential != c.planned.Credential ||
			out.CredentialId != c.planned.CredentialId || out.CacheTtlSecs != c.planned.CacheTtlSecs ||
			out.PollIntervalSecs != c.planned.PollIntervalSecs {
			t.Errorf("%s: state %+v", c.name, out)
		}
	}
}

// TestProviderCredentialKeyMoveFailures checks a refused move stops
// the update before anything else is sent (state stays the prior one),
// and an update failing after the move leaves state recording the
// move, so the next plan only retries the rest.
func TestProviderCredentialKeyMoveFailures(t *testing.T) {
	str := types.StringValue
	prior := vaultProviderValue(nil)
	planned := prior
	planned.Name, planned.EncryptionKey = str("vault-2"), str("enckey_2")
	for _, c := range []struct {
		name     string
		refuse   string
		requests []string
		says     string
		key      string // the key state records, "" for no state set
	}{
		{"move refused", "/write/UpdateProviderEncryptionKey",
			[]string{"/write/UpdateProviderEncryptionKey encryption_key,id"}, "Failed to move the provider's credential", ""},
		{"update refused after the move", "/write/UpdateProvider",
			[]string{"/write/UpdateProviderEncryptionKey encryption_key,id", "/write/UpdateProvider id,name"},
			"Failed to update provider", "enckey_2"},
	} {
		stored := storedProvider(prior)
		stored.refuse = map[string]bool{c.refuse: true}
		fake, cl := newFakeCore(t, stored.handlers())
		out, diags := runUpdate(t, &providerResource{baseResource{client: cl}}, prior, planned)
		if !errorsContain(diags, c.says) {
			t.Errorf("%s: diagnostics %v", c.name, diags)
		}
		if got := requestsOf(t, c.name, fake); strings.Join(got, " | ") != strings.Join(c.requests, " | ") {
			t.Errorf("%s: requests %v, want %v", c.name, got, c.requests)
		}
		if out.EncryptionKey.ValueString() != c.key {
			t.Errorf("%s: state records key %v, want %q", c.name, out.EncryptionKey, c.key)
		}
		// The state recorded after the move is Core's: the old name.
		if c.key != "" && (out.Name.ValueString() != "vault" || out.Credential.ValueString() != "token") {
			t.Errorf("%s: state %+v", c.name, out)
		}
	}
}

// TestProviderCredentialKeyMovePlan checks a new `encryption_key` plans
// an in-place update of a provider of any kind, while leaving it out of
// a configuration holding an inline credential keeps the key the
// credential rests under (no move).
func TestProviderCredentialKeyMovePlan(t *testing.T) {
	vault, git := vaultProviderValue(nil), gitProviderValue(ptr("ghp_1"), ptr("enckey_1"), nil)
	// planned is a plan's key, the attributes it replaces the provider
	// for, and its errors.
	type planned struct {
		key           string
		replace, errs []string
	}
	plan := func(prior *providerResourceModel, config map[string]tftypes.Value) planned {
		out := planResourceChange(t, "cicada_provider", &providerResource{}, prior, config)
		return planned{out.model.EncryptionKey.ValueString(), out.replace, out.errors()}
	}
	for _, c := range []struct {
		name string
		got  planned
		want string
	}{
		{"vault, new key", plan(&vault, vaultProviderConfig(ptr("enckey_2"))), "enckey_2"},
		{"vault, key left out", plan(&vault, vaultProviderConfig(nil)), "enckey_1"},
		{"git, new key", plan(&git, gitProviderConfig(ptr("enckey_2"))), "enckey_2"},
		{"git, key left out", plan(&git, gitProviderConfig(nil)), "enckey_1"},
	} {
		if len(c.got.errs) > 0 || len(c.got.replace) > 0 || c.got.key != c.want {
			t.Errorf("%s: planned key %q (want %q), replaced for %v, errors %v", c.name, c.got.key, c.want, c.got.replace, c.got.errs)
		}
	}
}

// vaultProviderConfig / gitProviderConfig configure the
// vaultProviderValue / gitProviderValue providers, with
// `encryption_key` when key is set.
func vaultProviderConfig(key *string) map[string]tftypes.Value {
	config := map[string]tftypes.Value{
		"name": tfString("vault"), "kind": tfString("Vault"), "endpoint": tfString("https://vault.example.com"),
		"credential": tfString("token"), "cache_ttl_secs": tftypes.NewValue(tftypes.Number, 120),
	}
	if key != nil {
		config["encryption_key"] = tfString(*key)
	}
	return config
}

func gitProviderConfig(key *string) map[string]tftypes.Value {
	config := map[string]tftypes.Value{
		"name": tfString("github"), "kind": tfString("Git"), "endpoint": tfString("https://github.com"),
		"credential": tfString("ghp_1"), "poll_interval_secs": tftypes.NewValue(tftypes.Number, 300),
	}
	if key != nil {
		config["encryption_key"] = tfString(*key)
	}
	return config
}

// TestProviderCredentialRules pins the rules of the inline credential
// (providerCredentialMove, and whether the update body carries the
// credential): a new `encryption_key` alone moves the stored credential
// without sending it; the credential travels, under the planned key,
// when it or its key changes along with anything else about it, after
// an import (state holds none), on the switch from a credential file or
// a workload identity (neither stores a credential), and with a new
// endpoint or a `Cicada` provider's new `credential_id`; an unrelated
// update sends nothing. The write-only twin follows the same rules with
// its version in the value's place (D21): a new version, or a switch
// between the forms, sends it, a new key alone under the same version
// moves it.
func TestProviderCredentialRules(t *testing.T) {
	str := types.StringValue
	null := types.StringNull()
	base := vaultProviderValue(nil)
	with := func(change func(*providerResourceModel)) providerResourceModel {
		c := base
		change(&c)
		return c
	}
	newKey := func(c *providerResourceModel) { c.EncryptionKey = str("enckey_2") }
	// twin is the credential as `credential_wo` under version v: a
	// state's never holds the value, a plan's does (from the
	// configuration).
	twin := func(v int64, value string) func(*providerResourceModel) {
		return func(c *providerResourceModel) {
			c.Credential, c.CredentialWoVersion = null, types.Int64Value(v)
			c.CredentialWo = types.StringValue(value)
			if value == "" {
				c.CredentialWo = null
			}
		}
	}
	toFile := func(c *providerResourceModel) { c.Credential, c.EncryptionKey, c.TokenPath = null, null, str("/t") }
	toIdentity := func(c *providerResourceModel) {
		c.Credential, c.EncryptionKey, c.JwtPath, c.Role = null, null, str("/j"), str("cicada")
	}
	cicada := func(credentialId string) func(*providerResourceModel) {
		return func(c *providerResourceModel) {
			c.Kind, c.Endpoint, c.CredentialId = str("Cicada"), str("https://cicada.example.com"), str(credentialId)
			c.Credential = str("S_a_S")
		}
	}
	for _, c := range []struct {
		name        string
		state, plan providerResourceModel
		move        string
		resent      bool
	}{
		{"unchanged", base, base, "", false},
		{"key alone", base, with(newKey), "enckey_2", false},
		{"planned key not known yet", base, with(func(c *providerResourceModel) { c.EncryptionKey = types.StringUnknown() }), "", true},
		{"new credential", base, with(func(c *providerResourceModel) { c.Credential = str("token-2") }), "", true},
		{"new credential and key", base, with(func(c *providerResourceModel) { newKey(c); c.Credential = str("token-2") }), "", true},
		{"new endpoint", base, with(func(c *providerResourceModel) { c.Endpoint = str("https://vault-2.example.com") }), "", true},
		{"new key and endpoint", base, with(func(c *providerResourceModel) {
			newKey(c)
			c.Endpoint = str("https://vault-2.example.com")
		}), "", true},
		{"new key and approle", base, with(func(c *providerResourceModel) { newKey(c); c.CredentialId = str("role") }), "", true},
		{"after an import", with(func(c *providerResourceModel) { c.Credential = null }), base, "", true},
		{"from a credential file", with(toFile), base, "", true},
		{"to a credential file", base, with(toFile), "", false},
		{"from a workload identity", with(toIdentity), base, "", true},
		{"to a workload identity", base, with(toIdentity), "", false},
		{"twin, same version", with(twin(1, "")), with(twin(1, "token")), "", false},
		{"twin, new value under the same version", with(twin(1, "")), with(twin(1, "token-2")), "", false},
		{"twin, new version", with(twin(1, "")), with(twin(2, "token-2")), "", true},
		{"twin, key alone", with(twin(1, "")), with(func(c *providerResourceModel) { twin(1, "token")(c); newKey(c) }), "enckey_2", false},
		{"plain to twin", base, with(twin(1, "token")), "", true},
		{"twin to plain", with(twin(1, "")), base, "", true},
		{"twin after an import", with(func(c *providerResourceModel) { c.Credential = null }), with(twin(1, "token")), "", true},
		{"cicada, new api key", with(cicada("K_a_K")), with(cicada("K_b_K")), "", true},
		{"cicada, key alone", with(cicada("K_a_K")), with(func(c *providerResourceModel) { cicada("K_a_K")(c); newKey(c) }), "enckey_2", false},
	} {
		plan, state := c.plan, c.state
		if move := providerCredentialMove(&plan, &state); move != c.move {
			t.Errorf("%s: moves onto %q, want %q", c.name, move, c.move)
		}
		if _, resent := providerUpdateBody(&plan, &state)["credential"]; resent != c.resent {
			t.Errorf("%s: resent = %v, want %v", c.name, resent, c.resent)
		}
	}
}

// TestProviderUpdateSendsOnlyWhatChanged checks an UpdateProvider body
// carries only what the plan changes. Core asks `provider:update` for
// the name, the resource settings and the key a credential rests
// under, and `provider:connect` for the connection, for each part a
// request carries: so a rename carries no connection, and a credential
// rotation (or a new endpoint) neither the unchanged `name` nor the
// unchanged `encryption_key`, which Core keeps the credential under
// anyway. A role granting `provider:connect` alone can rotate it.
func TestProviderUpdateSendsOnlyWhatChanged(t *testing.T) {
	str := types.StringValue
	base := vaultProviderValue(nil)
	with := func(state providerResourceModel, change func(*providerResourceModel)) providerResourceModel {
		change(&state)
		return state
	}
	files := vaultFileValue("/t")
	for _, c := range []struct {
		name        string
		state, plan providerResourceModel
		keys        string
	}{
		{"unchanged", base, base, "id"},
		{"rename", base, with(base, func(m *providerResourceModel) { m.Name = str("vault-2") }), "id,name"},
		{"credential rotation", base, with(base, func(m *providerResourceModel) { m.Credential = str("token-2") }),
			"credential,id"},
		{"new endpoint", base, with(base, func(m *providerResourceModel) { m.Endpoint = str("https://vault-2.example.com") }),
			"credential,endpoint,id"},
		{"rotation under a new key", base, with(base, func(m *providerResourceModel) {
			m.Credential, m.EncryptionKey = str("token-2"), str("enckey_2")
		}), "credential,encryption_key,id"},
		{"rotation with Core picking the key", base, with(base, func(m *providerResourceModel) {
			m.Credential, m.EncryptionKey = str("token-2"), types.StringUnknown()
		}), "credential,id"},
		{"from a file, under a configured key", files, base, "credential,encryption_key,id"},
		{"rename and rotation", base, with(base, func(m *providerResourceModel) {
			m.Name, m.Credential = str("vault-2"), str("token-2")
		}), "credential,id,name"},
		{"cache ttl", base, with(base, func(m *providerResourceModel) { m.CacheTtlSecs = types.Int64Value(60) }),
			"cache_ttl_secs,id"},
	} {
		plan, state := c.plan, c.state
		if keys := keysOf(providerUpdateBody(&plan, &state)); keys != c.keys {
			t.Errorf("%s: sends %s, want %s", c.name, keys, c.keys)
		}
	}
}

// TestProviderConnectionChangeNeedsNoUpdate runs updates against a Core
// refusing (403) every field `provider:update` covers (the name, the
// resource settings, the bootstrap key), as it does for a caller
// granted `provider:connect` alone: a credential rotation, in either
// form, and a new endpoint go through, while a rename is refused.
func TestProviderConnectionChangeNeedsNoUpdate(t *testing.T) {
	str := types.StringValue
	_, c := newFakeCore(t, map[string]fakeHandler{
		"/write/UpdateProvider": func(params map[string]any) (int, any) {
			for _, field := range []string{"name", "cache_ttl_secs", "poll_interval_secs", "encryption_key"} {
				if v, sent := params[field]; sent && v != nil {
					return http.StatusForbidden, map[string]any{"error": "Permission denied: needs 'provider:update'"}
				}
			}
			record := providerRecord("Vault", "vault", "https://vault.example.com")
			record.CredentialSet, record.EncryptionKey = true, ptr("enckey_1")
			return http.StatusOK, record
		},
	})
	r := &providerResource{baseResource{client: c}}
	vault := vaultProviderValue(nil)
	twin := vault
	twin.Credential, twin.CredentialWoVersion = types.StringNull(), types.Int64Value(1)
	bumped := twin
	bumped.CredentialWo, bumped.CredentialWoVersion = str("token-2"), types.Int64Value(2)
	rotated := vault
	rotated.Credential = str("token-2")
	moved := vault
	moved.Endpoint = str("https://vault-2.example.com")
	for _, uc := range []struct {
		name           string
		prior, planned providerResourceModel
	}{
		{"credential rotation", vault, rotated},
		{"write-only credential, new version", twin, bumped},
		{"new endpoint", vault, moved},
	} {
		if _, diags := runUpdate(t, r, uc.prior, uc.planned); diags.HasError() {
			t.Errorf("%s: %v", uc.name, diags)
		}
	}
	renamed := vault
	renamed.Name = str("vault-2")
	if _, diags := runUpdate(t, r, vault, renamed); !errorsContain(diags, "provider:update") {
		t.Errorf("a rename must need provider:update: %v", diags)
	}
}
