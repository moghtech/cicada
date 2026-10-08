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
type moveCase[M any] struct {
	name           string
	prior, planned M
	requests       []string
}

// providerCore is a fake Core for one provider resource: the move and
// update requests apply the name, endpoint, credential id and key they
// carry to the stored record, and answer it (refuse lists the paths
// answering 403 instead).
type providerCore struct {
	name, endpoint, key, tokenPath string
	credentialId                   *string
	refuse                         map[string]bool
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
	// The switch to a credential file drops the stored credential.
	if v, ok := params["token_path"].(string); ok {
		p.tokenPath, p.key = v, ""
	}
	if v, ok := params["credential_id"].(string); ok {
		p.credentialId = &v
		if v == "" {
			p.credentialId = nil
		}
	}
	return true
}

// handlers serves the update and move paths with the record record
// builds from the stored values.
func (p *providerCore) handlers(update, move string, record func() any) map[string]fakeHandler {
	handler := func(path string) fakeHandler {
		return func(params map[string]any) (int, any) {
			if !p.handle(path, params) {
				return http.StatusForbidden, map[string]any{"error": "refused"}
			}
			return http.StatusOK, record()
		}
	}
	return map[string]fakeHandler{
		"/write/" + update: handler("/write/" + update),
		"/write/" + move:   handler("/write/" + move),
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

// TestProviderCredentialKeyMoves checks the secret, filesystem and key
// provider resources move a stored inline credential onto a new
// `encryption_key` with their Update*ProviderEncryptionKey whenever the
// key is the only credential change: the credential is not sent (Core
// counts a re-sent one as a credential change, a super admin's on a key
// provider encryption keys live on, verifies it against a `Cicada`
// remote again and resyncs a filesystem provider's filesystems), the
// update follows only for the other changes the plan makes, and a new
// credential, endpoint or `credential_id` keeps the one update carrying
// the credential under the new key.
func TestProviderCredentialKeyMoves(t *testing.T) {
	str := types.StringValue
	const (
		kpMove   = "/write/UpdateKeyProviderEncryptionKey encryption_key,id"
		kpUpdate = "/write/UpdateKeyProvider "
		spMove   = "/write/UpdateSecretProviderEncryptionKey encryption_key,id"
		spUpdate = "/write/UpdateSecretProvider "
		fpMove   = "/write/UpdateFilesystemProviderEncryptionKey encryption_key,id"
		fpUpdate = "/write/UpdateFilesystemProvider "
	)

	// cicada_key_provider
	kp := keyProviderModel{
		Id: str("keyprov_1"), Name: str("kms"), Kind: str("Vault"), Endpoint: str("https://vault.example.com"),
		Credential: str("token"), EncryptionKey: str("enckey_1"), CreatedAt: str(testTime), UpdatedAt: str(testTime),
	}
	kpWith := func(change func(*keyProviderModel)) keyProviderModel {
		v := kp
		v.EncryptionKey = str("enckey_2")
		change(&v)
		return v
	}
	ovh := keyProviderValue(ptr("token"), ptr("-----BEGIN CERTIFICATE-----"), nil, nil, nil)
	ovhMoved := ovh
	ovhMoved.EncryptionKey = str("enckey_2")
	inlineParts := "certificate,certificate_key,credential,encryption_key"
	keyCases := []moveCase[keyProviderModel]{
		{"key alone", kp, kpWith(func(*keyProviderModel) {}), []string{kpMove}},
		{"key and name", kp, kpWith(func(v *keyProviderModel) { v.Name = str("kms-2") }), []string{kpMove, kpUpdate + "id,name"}},
		{"ovh token and certificate, key alone", ovh, ovhMoved, []string{kpMove}},
		{"key and token", kp, kpWith(func(v *keyProviderModel) { v.Credential = str("token-2") }),
			[]string{kpUpdate + inlineParts + ",id,name"}},
		{"key and endpoint", kp, kpWith(func(v *keyProviderModel) { v.Endpoint = str("https://vault-2.example.com") }),
			[]string{kpUpdate + inlineParts + ",endpoint,id,name"}},
		{"key and approle", kp, kpWith(func(v *keyProviderModel) { v.CredentialId = str("role") }),
			[]string{kpUpdate + "certificate,certificate_key,credential,credential_id,encryption_key,id,name"}},
		{"key and files", kp, func() keyProviderModel {
			v := kp
			v.Credential, v.EncryptionKey, v.TokenPath = types.StringNull(), types.StringNull(), str("/etc/vault-token")
			return v
		}(), []string{kpUpdate + "id,name,token_path"}},
	}
	for _, c := range keyCases {
		stored := &providerCore{name: c.prior.Name.ValueString(), endpoint: c.prior.Endpoint.ValueString(), key: c.prior.EncryptionKey.ValueString()}
		fake, cl := newFakeCore(t, stored.handlers("UpdateKeyProvider", "UpdateKeyProviderEncryptionKey", func() any {
			return client.KeyProvider{
				Id: "keyprov_1", Name: stored.name, Kind: c.prior.Kind.ValueString(), Endpoint: stored.endpoint,
				KmsId: c.prior.KmsId.ValueStringPointer(), CredentialId: stored.credentialId, CredentialSet: stored.key != "",
				EncryptionKey: nonEmpty(stored.key), TokenPath: nonEmpty(stored.tokenPath), CreatedAt: testTime, UpdatedAt: testTime,
			}
		}))
		out, diags := runUpdate(t, &keyProviderResource{baseResource{client: cl}}, c.prior, c.planned)
		if diags.HasError() {
			t.Errorf("key provider %s: %v", c.name, diags)
			continue
		}
		if got := requestsOf(t, c.name, fake); strings.Join(got, " | ") != strings.Join(c.requests, " | ") {
			t.Errorf("key provider %s: requests %v, want %v", c.name, got, c.requests)
		}
		if out.Name != c.planned.Name || out.EncryptionKey != c.planned.EncryptionKey || out.Credential != c.planned.Credential {
			t.Errorf("key provider %s: state %+v", c.name, out)
		}
	}

	// cicada_secret_provider
	sp := secretProviderValue("Vault", nil)
	spWith := func(v secretProviderModel, change func(*secretProviderModel)) secretProviderModel {
		v.EncryptionKey = str("enckey_2")
		change(&v)
		return v
	}
	cicada := cicadaSecretProviderValue(ptr("K_a_K"), "S_a_S")
	secretCases := []moveCase[secretProviderModel]{
		{"key alone", sp, spWith(sp, func(*secretProviderModel) {}), []string{spMove}},
		{"key and cache ttl", sp, spWith(sp, func(v *secretProviderModel) { v.CacheTtlSecs = types.Int64Value(60) }),
			[]string{spMove, spUpdate + "cache_ttl_secs,endpoint,id,name"}},
		{"cicada key alone (never verified)", cicada, spWith(cicada, func(*secretProviderModel) {}), []string{spMove}},
		{"key and credential", sp, spWith(sp, func(v *secretProviderModel) { v.Credential = str("token-2") }),
			[]string{spUpdate + "cache_ttl_secs,credential,encryption_key,endpoint,id,name"}},
		{"key and endpoint", sp, spWith(sp, func(v *secretProviderModel) { v.Endpoint = str("https://vault-2.example.com") }),
			[]string{spUpdate + "cache_ttl_secs,credential,encryption_key,endpoint,id,name"}},
		{"cicada key and remote api key", cicada, spWith(cicada, func(v *secretProviderModel) { v.CredentialId = str("K_b_K") }),
			[]string{spUpdate + "cache_ttl_secs,credential,credential_id,encryption_key,endpoint,id,name"}},
	}
	for _, c := range secretCases {
		stored := &providerCore{name: c.prior.Name.ValueString(), endpoint: c.prior.Endpoint.ValueString(),
			key: c.prior.EncryptionKey.ValueString(), credentialId: c.prior.CredentialId.ValueStringPointer()}
		ttl := c.planned.CacheTtlSecs.ValueInt64()
		fake, cl := newFakeCore(t, stored.handlers("UpdateSecretProvider", "UpdateSecretProviderEncryptionKey", func() any {
			return client.SecretProvider{
				Id: "secprov_1", Name: stored.name, Kind: c.prior.Kind.ValueString(), Endpoint: stored.endpoint,
				CredentialId: stored.credentialId, CredentialSet: true, EncryptionKey: ptr(stored.key),
				CacheTtlSecs: ttl, CreatedAt: testTime, UpdatedAt: testTime,
			}
		}))
		out, diags := runUpdate(t, &secretProviderResource{baseResource{client: cl}}, c.prior, c.planned)
		if diags.HasError() {
			t.Errorf("secret provider %s: %v", c.name, diags)
			continue
		}
		if got := requestsOf(t, c.name, fake); strings.Join(got, " | ") != strings.Join(c.requests, " | ") {
			t.Errorf("secret provider %s: requests %v, want %v", c.name, got, c.requests)
		}
		if out.EncryptionKey != c.planned.EncryptionKey || out.Credential != c.planned.Credential ||
			out.CredentialId != c.planned.CredentialId {
			t.Errorf("secret provider %s: state %+v", c.name, out)
		}
	}

	// cicada_filesystem_provider
	fp := filesystemProviderValue(ptr("ghp_1"), ptr("enckey_1"), nil)
	fpWith := func(v filesystemProviderModel, change func(*filesystemProviderModel)) filesystemProviderModel {
		v.EncryptionKey = str("enckey_2")
		change(&v)
		return v
	}
	remote := cicadaFilesystemProviderValue(ptr("K_a_K"), ptr("S_a_S"), nil)
	filesystemCases := []moveCase[filesystemProviderModel]{
		{"key alone (no resync)", fp, fpWith(fp, func(*filesystemProviderModel) {}), []string{fpMove}},
		{"key and poll interval", fp, fpWith(fp, func(v *filesystemProviderModel) { v.PollIntervalSecs = types.Int64Value(60) }),
			[]string{fpMove, fpUpdate + "id,name,poll_interval_secs"}},
		{"key and token", fp, fpWith(fp, func(v *filesystemProviderModel) { v.Credential = str("ghp_2") }),
			[]string{fpUpdate + "credential,encryption_key,id,name,poll_interval_secs"}},
		{"key and endpoint", fp, fpWith(fp, func(v *filesystemProviderModel) { v.Endpoint = str("https://git.example.com") }),
			[]string{fpUpdate + "credential,encryption_key,endpoint,id,name,poll_interval_secs"}},
		{"cicada key alone", remote, fpWith(remote, func(*filesystemProviderModel) {}), []string{fpMove}},
		{"cicada key and remote api key", remote, fpWith(remote, func(v *filesystemProviderModel) { v.CredentialId = str("K_b_K") }),
			[]string{fpUpdate + "credential,credential_id,encryption_key,id,name,poll_interval_secs"}},
	}
	for _, c := range filesystemCases {
		stored := &providerCore{name: c.prior.Name.ValueString(), endpoint: c.prior.Endpoint.ValueString(),
			key: c.prior.EncryptionKey.ValueString(), credentialId: c.prior.CredentialId.ValueStringPointer()}
		interval := c.planned.PollIntervalSecs.ValueInt64()
		fake, cl := newFakeCore(t, stored.handlers("UpdateFilesystemProvider", "UpdateFilesystemProviderEncryptionKey", func() any {
			return client.FilesystemProvider{
				Id: "fsprov_1", Name: stored.name, Kind: c.prior.Kind.ValueString(), Endpoint: stored.endpoint,
				CredentialId: stored.credentialId, PollIntervalSecs: interval, CredentialSet: true,
				EncryptionKey: ptr(stored.key), CreatedAt: testTime, UpdatedAt: testTime,
			}
		}))
		out, diags := runUpdate(t, &filesystemProviderResource{baseResource{client: cl}}, c.prior, c.planned)
		if diags.HasError() {
			t.Errorf("filesystem provider %s: %v", c.name, diags)
			continue
		}
		if got := requestsOf(t, c.name, fake); strings.Join(got, " | ") != strings.Join(c.requests, " | ") {
			t.Errorf("filesystem provider %s: requests %v, want %v", c.name, got, c.requests)
		}
		if out.EncryptionKey != c.planned.EncryptionKey || out.Credential != c.planned.Credential {
			t.Errorf("filesystem provider %s: state %+v", c.name, out)
		}
	}
}

// TestProviderCredentialKeyMoveFailures checks a refused move stops
// the update before anything else is sent (state stays the prior one),
// and an update failing after the move leaves state recording the
// move, so the next plan only retries the rest.
func TestProviderCredentialKeyMoveFailures(t *testing.T) {
	str := types.StringValue
	prior := keyProviderModel{
		Id: str("keyprov_1"), Name: str("kms"), Kind: str("Vault"), Endpoint: str("https://vault.example.com"),
		Credential: str("token"), EncryptionKey: str("enckey_1"), CreatedAt: str(testTime), UpdatedAt: str(testTime),
	}
	planned := prior
	planned.Name, planned.EncryptionKey = str("kms-2"), str("enckey_2")
	for _, c := range []struct {
		name     string
		refuse   string
		requests []string
		says     string
		key      string // the key state records, "" for no state set
	}{
		{"move refused", "/write/UpdateKeyProviderEncryptionKey",
			[]string{"/write/UpdateKeyProviderEncryptionKey encryption_key,id"}, "Failed to move the key provider's credential", ""},
		{"update refused after the move", "/write/UpdateKeyProvider",
			[]string{"/write/UpdateKeyProviderEncryptionKey encryption_key,id", "/write/UpdateKeyProvider id,name"},
			"Failed to update key provider", "enckey_2"},
	} {
		stored := &providerCore{name: "kms", endpoint: "https://vault.example.com", key: "enckey_1", refuse: map[string]bool{c.refuse: true}}
		fake, cl := newFakeCore(t, stored.handlers("UpdateKeyProvider", "UpdateKeyProviderEncryptionKey", func() any {
			return client.KeyProvider{
				Id: "keyprov_1", Name: stored.name, Kind: "Vault", Endpoint: stored.endpoint, CredentialSet: true,
				EncryptionKey: ptr(stored.key), CreatedAt: testTime, UpdatedAt: testTime,
			}
		}))
		out, diags := runUpdate(t, &keyProviderResource{baseResource{client: cl}}, prior, planned)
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
		if c.key != "" && (out.Name.ValueString() != "kms" || out.Credential.ValueString() != "token") {
			t.Errorf("%s: state %+v", c.name, out)
		}
	}
}

// TestProviderCredentialKeyMovePlan checks a new `encryption_key` plans
// an in-place update of each provider, while leaving `encryption_key`
// out of a secret / filesystem provider's configuration keeps the key
// the credential rests under (no move).
func TestProviderCredentialKeyMovePlan(t *testing.T) {
	sp := secretProviderValue("Vault", nil)
	fp := filesystemProviderValue(ptr("ghp_1"), ptr("enckey_1"), nil)
	kp := keyProviderModel{
		Id: types.StringValue("keyprov_1"), Name: types.StringValue("kms"), Kind: types.StringValue("Vault"),
		Endpoint: types.StringValue("https://vault.example.com"), Credential: types.StringValue("token"),
		EncryptionKey: types.StringValue("enckey_1"), CreatedAt: types.StringValue(testTime), UpdatedAt: types.StringValue(testTime),
	}
	// planned is a plan's key, the attributes it replaces the provider
	// for, and its errors.
	type planned struct {
		key           string
		replace, errs []string
	}
	secret := func(key *string) planned {
		out := planResourceChange(t, "cicada_secret_provider", &secretProviderResource{}, &sp, secretProviderConfig(key))
		return planned{out.model.EncryptionKey.ValueString(), out.replace, out.errors()}
	}
	filesystem := func(key *string) planned {
		out := planResourceChange(t, "cicada_filesystem_provider", &filesystemProviderResource{}, &fp, filesystemProviderConfig(key))
		return planned{out.model.EncryptionKey.ValueString(), out.replace, out.errors()}
	}
	keyProvider := func(key string) planned {
		out := planResourceChange(t, "cicada_key_provider", &keyProviderResource{}, &kp, map[string]tftypes.Value{
			"name": tfString("kms"), "kind": tfString("Vault"), "endpoint": tfString("https://vault.example.com"),
			"credential": tfString("token"), "encryption_key": tfString(key),
		})
		return planned{out.model.EncryptionKey.ValueString(), out.replace, out.errors()}
	}
	for _, c := range []struct {
		name string
		got  planned
		want string
	}{
		{"secret provider, new key", secret(ptr("enckey_2")), "enckey_2"},
		{"secret provider, key left out", secret(nil), "enckey_1"},
		{"filesystem provider, new key", filesystem(ptr("enckey_2")), "enckey_2"},
		{"filesystem provider, key left out", filesystem(nil), "enckey_1"},
		{"key provider, new key", keyProvider("enckey_2"), "enckey_2"},
	} {
		if len(c.got.errs) > 0 || len(c.got.replace) > 0 || c.got.key != c.want {
			t.Errorf("%s: planned key %q (want %q), replaced for %v, errors %v", c.name, c.got.key, c.want, c.got.replace, c.got.errs)
		}
	}
}

// secretProviderConfig / filesystemProviderConfig configure the
// secretProviderValue / filesystemProviderValue providers, with
// `encryption_key` when key is set.
func secretProviderConfig(key *string) map[string]tftypes.Value {
	config := map[string]tftypes.Value{
		"name": tfString("vault"), "kind": tfString("Vault"), "endpoint": tfString("https://vault.example.com"),
		"credential": tfString("token"), "cache_ttl_secs": tftypes.NewValue(tftypes.Number, 120),
	}
	if key != nil {
		config["encryption_key"] = tfString(*key)
	}
	return config
}

func filesystemProviderConfig(key *string) map[string]tftypes.Value {
	config := map[string]tftypes.Value{
		"name": tfString("github"), "kind": tfString("Git"), "endpoint": tfString("https://github.com"),
		"credential": tfString("ghp_1"), "poll_interval_secs": tftypes.NewValue(tftypes.Number, 300),
	}
	if key != nil {
		config["encryption_key"] = tfString(*key)
	}
	return config
}
