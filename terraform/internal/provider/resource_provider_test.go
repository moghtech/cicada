package provider

import (
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	"github.com/moghtech/terraform-provider-cicada/internal/client"
)

// providerRecord is a provider record of kind, as the fake Core answers
// it: `serves` as Core reports it, the per-resource settings at their
// defaults.
func providerRecord(kind, name, endpoint string) client.Provider {
	return client.Provider{
		Id: "prov_1", Name: name, Kind: kind, Serves: providerServes[kind], Endpoint: endpoint,
		CacheTtlSecs: 120, PollIntervalSecs: 300, CreatedAt: testTime, UpdatedAt: testTime,
	}
}

// providerBase is a provider model of kind, as state holds one read
// back: `serves` from the kind, the computed settings at Core's
// defaults.
func providerBase(kind, name, endpoint string) providerResourceModel {
	return providerResourceModel{
		Id: types.StringValue("prov_1"), Name: types.StringValue(name), Kind: types.StringValue(kind),
		Serves: servesValue(providerServes[kind]), Endpoint: types.StringValue(endpoint),
		CacheTtlSecs: types.Int64Value(120), PollIntervalSecs: types.Int64Value(300),
		CreatedAt: types.StringValue(testTime), UpdatedAt: types.StringValue(testTime),
	}
}

// ovhProviderValue is an `OvhKms` provider with the given inline
// credential parts and credential file paths (nil = unset).
func ovhProviderValue(credential, certificate, tokenPath, certificatePath, certificateKeyPath *string) providerResourceModel {
	m := providerBase("OvhKms", "okms", "https://eu-west-rbx.okms.ovh.net")
	m.KmsId = types.StringValue("kms")
	m.Credential = types.StringPointerValue(credential)
	m.Certificate = types.StringPointerValue(certificate)
	m.TokenPath = types.StringPointerValue(tokenPath)
	m.CertificatePath = types.StringPointerValue(certificatePath)
	m.CertificateKeyPath = types.StringPointerValue(certificateKeyPath)
	if credential != nil || certificate != nil {
		m.EncryptionKey = types.StringValue("enckey_1")
	}
	return m
}

// vaultProviderValue is a `Vault` provider with an inline token (under
// enckey_1), an AppRole login with credentialId.
func vaultProviderValue(credentialId *string) providerResourceModel {
	m := providerBase("Vault", "vault", "https://vault.example.com")
	m.CredentialId = types.StringPointerValue(credentialId)
	m.Credential = types.StringValue("token")
	m.EncryptionKey = types.StringValue("enckey_1")
	return m
}

// vaultFileValue is vaultProviderValue on a token file.
func vaultFileValue(tokenPath string) providerResourceModel {
	m := vaultProviderValue(nil)
	m.Credential, m.EncryptionKey = types.StringNull(), types.StringNull()
	m.TokenPath = types.StringValue(tokenPath)
	return m
}

// barbicanProviderValue is a `Barbican` provider with an inline
// application credential secret (under enckey_1).
func barbicanProviderValue() providerResourceModel {
	m := providerBase("Barbican", "barbican", "https://keymanager.example.com")
	m.AuthEndpoint = types.StringValue("https://keystone.example.com")
	m.CredentialId = types.StringValue("app")
	m.Credential = types.StringValue("secret")
	m.EncryptionKey = types.StringValue("enckey_1")
	return m
}

// barbicanFileValue is barbicanProviderValue on a secret file.
func barbicanFileValue() providerResourceModel {
	m := barbicanProviderValue()
	m.Credential, m.EncryptionKey = types.StringNull(), types.StringNull()
	m.TokenPath = types.StringValue("/etc/app-secret")
	return m
}

// cicadaProviderValue is a `Cicada` provider with an inline credential
// (under enckey_1; "" for none in state, as after an import): api key
// auth with credentialId, signing key auth without.
func cicadaProviderValue(credentialId *string, credential string) providerResourceModel {
	m := providerBase("Cicada", "remote", "https://cicada.example.com")
	m.CredentialId = types.StringPointerValue(credentialId)
	m.Credential = types.StringValue(credential)
	if credential == "" {
		m.Credential = types.StringNull()
	}
	m.EncryptionKey = types.StringValue("enckey_1")
	return m
}

// cicadaFileValue is a `Cicada` provider reading its credential from a
// file.
func cicadaFileValue(credentialId *string) providerResourceModel {
	m := cicadaProviderValue(credentialId, "")
	m.EncryptionKey = types.StringNull()
	m.TokenPath = types.StringValue("/etc/cicada/remote")
	return m
}

// gitProviderValue is a `Git` provider with an inline token under key,
// or a token file, or neither (public repositories).
func gitProviderValue(credential, key, tokenPath *string) providerResourceModel {
	m := providerBase("Git", "github", "https://github.com")
	m.Credential = types.StringPointerValue(credential)
	m.EncryptionKey = types.StringPointerValue(key)
	m.TokenPath = types.StringPointerValue(tokenPath)
	return m
}

// withIdentity puts m on a workload identity: no credential (nor
// `credential_id`), the token file at jwtPath, with the companions the
// kind's login takes.
func withIdentity(m providerResourceModel, jwtPath string) providerResourceModel {
	m.Credential, m.Certificate, m.EncryptionKey, m.TokenPath, m.CertificatePath, m.CredentialId =
		types.StringNull(), types.StringNull(), types.StringNull(), types.StringNull(), types.StringNull(), types.StringNull()
	m.JwtPath = types.StringValue(jwtPath)
	switch m.Kind.ValueString() {
	case "Vault":
		m.Role = types.StringValue("cicada")
	case "Barbican":
		m.FederationIdp, m.ProjectId = types.StringValue("keycloak"), types.StringValue("0b5e7f2e-0000-0000-0000-000000000001")
	}
	return m
}

// renamed is m under another name.
func renamed(m providerResourceModel) providerResourceModel {
	m.Name = types.StringValue(m.Name.ValueString() + "-2")
	return m
}

// repointed is m on another endpoint.
func repointed(m providerResourceModel) providerResourceModel {
	m.Endpoint = types.StringValue(strings.Replace(m.Endpoint.ValueString(), "://", "://moved-", 1))
	return m
}

// withCredential / withEncryptionKey change one attribute of a
// provider value ("" credential: none in state, as after an import).
func withCredential(m providerResourceModel, credential string) providerResourceModel {
	m.Credential = types.StringValue(credential)
	if credential == "" {
		m.Credential = types.StringNull()
	}
	return m
}

func withEncryptionKey(m providerResourceModel, key string) providerResourceModel {
	m.EncryptionKey = types.StringValue(key)
	return m
}

// TestProviderServes pins what each kind serves (ProviderKind::serves,
// in Core's order), that every kind is covered, and that the plan
// derives `serves` from a known `kind` (unknown for one known only at
// apply), on a create and on an update alike.
func TestProviderServes(t *testing.T) {
	for kind, serves := range map[string][]string{
		"OvhKms":   {"EncryptionKeys"},
		"Barbican": {"EncryptionKeys", "Secrets"},
		"Vault":    {"EncryptionKeys", "Secrets"},
		"Cicada":   {"EncryptionKeys", "Secrets", "Filesystems"},
		"Git":      {"Filesystems"},
	} {
		if !slices.Equal(providerServes[kind], serves) {
			t.Errorf("%s serves %v, want %v", kind, providerServes[kind], serves)
		}
	}
	if len(providerServes) != len(providerKinds) {
		t.Errorf("providerServes covers %d kinds, providerKinds %d", len(providerServes), len(providerKinds))
	}
	for _, kind := range providerKinds {
		if _, ok := providerServes[kind]; !ok {
			t.Errorf("%s: not in providerServes", kind)
		}
	}

	vault := map[string]tftypes.Value{
		"name": tfString("vault"), "kind": tfString("Vault"), "endpoint": tfString("https://vault.example.com"),
		"credential": tfString("token"), "encryption_key": tfString("enckey_1"),
	}
	created := planResourceChange[providerResourceModel](t, "cicada_provider", &providerResource{}, nil, vault)
	failOn(t, created.errors())
	if !created.model.Serves.Equal(servesValue(providerServes["Vault"])) {
		t.Errorf("create: planned serves %v", created.model.Serves)
	}
	unknownKind := planResourceChange[providerResourceModel](t, "cicada_provider", &providerResource{}, nil,
		merge(vault, map[string]tftypes.Value{"kind": tfUnknownString()}))
	failOn(t, unknownKind.errors())
	if !unknownKind.model.Serves.IsUnknown() {
		t.Errorf("create with an unknown kind: planned serves %v, want unknown", unknownKind.model.Serves)
	}
	prior := vaultProviderValue(nil)
	updated := planResourceChange(t, "cicada_provider", &providerResource{}, &prior,
		merge(vault, map[string]tftypes.Value{"name": tfString("vault-2")}))
	failOn(t, updated.errors())
	if !updated.model.Serves.Equal(prior.Serves) || len(updated.replace) > 0 {
		t.Errorf("rename: planned serves %v, replaced for %v", updated.model.Serves, updated.replace)
	}
	// A new kind replaces the provider, with the new kind's serves.
	git := planResourceChange(t, "cicada_provider", &providerResource{}, &prior, map[string]tftypes.Value{
		"name": tfString("vault"), "kind": tfString("Git"), "endpoint": tfString("https://github.com"),
	})
	failOn(t, git.errors())
	if strings.Join(git.replace, ",") != "kind" || !git.model.Serves.Equal(servesValue(providerServes["Git"])) {
		t.Errorf("new kind: replaced for %v, planned serves %v", git.replace, git.model.Serves)
	}
}

// TestProviderEncryptionKeyPlan checks the plan of the computed
// `encryption_key` (bootstrapKeyModifier): a configured key stands;
// an inline credential first stored without one (a create, the switch
// from files or a workload identity) plans it unknown, for Core to seal
// the credential under the provider's current bootstrap key, else the
// default key; an inline credential kept under a key the configuration
// no longer names keeps that key (no change is planned); without an
// inline part (credential files, a workload identity, a `Git` host
// without a credential) it plans null; a new key alone plans the move.
func TestProviderEncryptionKeyPlan(t *testing.T) {
	str := types.StringValue
	vault := map[string]tftypes.Value{
		"name": tfString("vault"), "kind": tfString("Vault"), "endpoint": tfString("https://vault.example.com"),
		"credential": tfString("token"),
	}
	keyed := map[string]tftypes.Value{"encryption_key": tfString("enckey_1")}
	files := merge(vault, map[string]tftypes.Value{"credential": omit, "token_path": tfString("/etc/vault-token")})
	identity := merge(vault, map[string]tftypes.Value{"credential": omit, "jwt_path": tfString("/j"), "role": tfString("cicada")})
	git := map[string]tftypes.Value{"name": tfString("github"), "kind": tfString("Git"), "endpoint": tfString("https://github.com")}
	twin := merge(vault, map[string]tftypes.Value{
		"credential": omit, "credential_wo": tfString("token"), "credential_wo_version": tfInt(2),
	})
	inline, onFiles := vaultProviderValue(nil), vaultFileValue("/etc/vault-token")
	twinPrior := inline
	twinPrior.Credential, twinPrior.CredentialWoVersion = types.StringNull(), types.Int64Value(1)
	for _, c := range []struct {
		name    string
		prior   *providerResourceModel
		set     map[string]tftypes.Value
		key     types.String
		changes string // the attributes an update changes ("" for none)
	}{
		{"create, inline under the default key", nil, vault, types.StringUnknown(), ""},
		{"create, inline under a key", nil, merge(vault, keyed), str("enckey_1"), ""},
		{"create, files", nil, files, types.StringNull(), ""},
		{"create, identity", nil, identity, types.StringNull(), ""},
		{"create, git without a credential", nil, git, types.StringNull(), ""},
		{"update, key kept", &inline, merge(vault, keyed), str("enckey_1"), ""},
		{"update, key left out", &inline, vault, str("enckey_1"), ""},
		{"update, other key (a move)", &inline, merge(vault, map[string]tftypes.Value{"encryption_key": tfString("enckey_2")}),
			str("enckey_2"), "encryption_key,updated_at"},
		{"update, new credential under the kept key", &inline, merge(vault, map[string]tftypes.Value{"credential": tfString("token-2")}),
			str("enckey_1"), "credential,updated_at"},
		{"update, inline to files", &inline, files, types.StringNull(), "credential,encryption_key,token_path,updated_at"},
		{"update, inline to identity", &inline, identity, types.StringNull(), "credential,encryption_key,jwt_path,role,updated_at"},
		{"update, files to inline under the default key", &onFiles, vault, types.StringUnknown(), "credential,encryption_key,token_path,updated_at"},
		{"update, files to inline under a key", &onFiles, merge(vault, keyed), str("enckey_1"), "credential,encryption_key,token_path,updated_at"},
		{"update, twin version bumped under the kept key", &twinPrior, twin, str("enckey_1"), "credential_wo_version,updated_at"},
	} {
		out := planResourceChange(t, "cicada_provider", &providerResource{}, c.prior, c.set)
		failOn(t, out.errors())
		if !out.model.EncryptionKey.Equal(c.key) {
			t.Errorf("%s: planned encryption_key %v, want %v", c.name, out.model.EncryptionKey, c.key)
		}
		if c.prior != nil {
			if changed := changedAttributes(*c.prior, out.model); changed != c.changes {
				t.Errorf("%s: changes %q, want %q", c.name, changed, c.changes)
			}
		}
	}
}

// TestProviderUpdateBody checks what an update sends, over every kind
// and credential source: `endpoint`, `auth_endpoint` (`Barbican` /
// `OvhKms`), the Vault settings, `credential_id` ("" clears it) and
// the per-resource settings (`cache_ttl_secs` for the kinds serving
// secrets, `poll_interval_secs` for those serving filesystems) only
// when they change; the credential source — the inline parts with
// their `encryption_key`, the file paths, or the workload identity
// `jwt_path` with its companions — only when it changes, switches the
// source (setting or changing a file path takes an admin), or
// goes along with a new `endpoint` / `auth_endpoint` / `Cicada`
// `credential_id` as the credential re-entry Core requires for it; a
// `Git` provider dropping its credential sends `clear_credential`; a
// dropped `jwt_path` goes as "" (Core clears it) with the credential
// the config has instead. A rename never re-sends anything (a `Cicada`
// provider is verified against the remote whenever the credential
// travels), and a new bootstrap key alone sends no UpdateProvider: the
// stored credential moves (TestProviderCredentialKeyMoves).
func TestProviderUpdateBody(t *testing.T) {
	str := types.StringValue
	fake, c := newFakeCore(t, map[string]fakeHandler{
		"/write/UpdateProvider": func(params map[string]any) (int, any) {
			record := providerRecord("Vault", "vault", "https://vault.example.com")
			record.CredentialSet, record.EncryptionKey = true, ptr("enckey_1")
			return http.StatusOK, record
		},
		"/write/UpdateProviderEncryptionKey": func(params map[string]any) (int, any) {
			record := providerRecord("Vault", "vault", "https://vault.example.com")
			record.CredentialSet, record.EncryptionKey = true, ptr("enckey_2")
			return http.StatusOK, record
		},
	})
	r := &providerResource{baseResource{client: c}}
	token, key := ptr("ghp_1"), ptr("enckey_1")
	file := ptr("/etc/token")
	keyA, keyB, secretA, secretB := ptr("K_a_K"), ptr("K_b_K"), "S_a_S", "S_b_S"
	jwt := "/var/run/secrets/kubernetes.io/serviceaccount/token"
	// Git: a public repository holds no credential at all.
	git, gitFile, public := gitProviderValue(token, key, nil), gitProviderValue(nil, nil, file), gitProviderValue(nil, nil, nil)
	gitImported := gitProviderValue(nil, key, nil)
	polled := git
	polled.PollIntervalSecs = types.Int64Value(60)
	// Cicada: the credential belongs to the remote api key (or the
	// auth mode), so a new `credential_id` carries it along.
	cicada, cicadaFile := cicadaProviderValue(keyA, secretA), cicadaFileValue(keyA)
	cicadaIdentity := withIdentity(cicadaProviderValue(nil, ""), jwt)
	// Vault: a token, an AppRole secret id, a token file or the JWT
	// login; the Vault settings travel when they change.
	vault, approle, vaultFile := vaultProviderValue(nil), vaultProviderValue(ptr("role")), vaultFileValue("/etc/vault-token")
	vaultIdentity := withIdentity(vaultProviderValue(nil), jwt)
	vaultIdentityRole := vaultIdentity
	vaultIdentityRole.Role = str("cicada-2")
	vaultIdentityMount := vaultIdentity
	vaultIdentityMount.AuthMount = str("auth/jwt")
	cached := vault
	cached.CacheTtlSecs = types.Int64Value(60)
	// Barbican: the application credential secret goes to Keystone, so
	// a new `auth_endpoint` carries it along too.
	barbican, barbicanFile := barbicanProviderValue(), barbicanFileValue()
	reauth := func(m providerResourceModel) providerResourceModel {
		m.AuthEndpoint = str("https://keystone-2.example.com")
		return m
	}
	barbicanIdentity := withIdentity(barbicanProviderValue(), jwt)
	barbicanIdentityProject := barbicanIdentity
	barbicanIdentityProject.ProjectId = str("0b5e7f2e-0000-0000-0000-000000000002")
	barbicanIdentityProtocol := barbicanIdentity
	barbicanIdentityProtocol.FederationProtocol = str("oidc")
	// OvhKms: up to three inline parts, which travel whole, and the
	// certificate paths; a service account's token endpoint.
	cert := ptr("-----BEGIN CERTIFICATE-----")
	ovhToken, ovhInline := ovhProviderValue(token, nil, nil, nil, nil), ovhProviderValue(token, cert, nil, nil, nil)
	ovhNewCertificate := ovhProviderValue(token, ptr("-----BEGIN CERTIFICATE----- 2"), nil, nil, nil)
	ovhFiles := ovhProviderValue(nil, nil, ptr("/run/okms-token"), ptr("/run/okms.pem"), ptr("/run/okms.key"))
	ovhCert := ovhProviderValue(nil, nil, nil, ptr("/etc/cert.pem"), nil)
	ovhCertMoved := ovhProviderValue(nil, nil, nil, ptr("/etc/cert-2.pem"), nil)
	ovhAccount := ovhToken
	ovhAccount.CredentialId = str("client-id")
	ovhAccountCa := ovhAccount
	ovhAccountCa.AuthEndpoint = str("https://ca.ovh.com/auth/oauth2/token")
	ovhParts := "certificate,certificate_key,credential,encryption_key"
	cases := []updateCase[providerResourceModel]{
		// Git.
		{"git rename", git, renamed(git), "id,name"},
		{"git poll interval", git, polled, "id,name,poll_interval_secs"},
		{"git endpoint", git, repointed(git), "credential,encryption_key,endpoint,id,name"},
		{"git endpoint and new token", git, repointed(gitProviderValue(ptr("ghp_2"), key, nil)), "credential,encryption_key,endpoint,id,name"},
		{"git endpoint after an import", gitImported, repointed(git), "credential,encryption_key,endpoint,id,name"},
		{"git endpoint, same file", gitFile, repointed(gitFile), "endpoint,id,name,token_path"},
		{"git endpoint, token to file", git, repointed(gitFile), "endpoint,id,name,token_path"},
		{"git endpoint, file to token", gitFile, repointed(git), "credential,encryption_key,endpoint,id,name"},
		{"git endpoint, stays public", public, repointed(public), "endpoint,id,name"},
		{"git endpoint, token dropped", git, repointed(public), "clear_credential,endpoint,id,name"},
		{"git new token", git, gitProviderValue(ptr("ghp_2"), key, nil), "credential,encryption_key,id,name"},
		{"git token to another key", git, gitProviderValue(token, ptr("enckey_2"), nil), ""},
		{"git new token under another key", git, gitProviderValue(ptr("ghp_2"), ptr("enckey_2"), nil), "credential,encryption_key,id,name"},
		{"git token after an import", gitImported, git, "credential,encryption_key,id,name"},
		{"git token to file", git, gitFile, "id,name,token_path"},
		{"git same file", gitFile, gitFile, "id,name"},
		{"git other file", gitFile, gitProviderValue(nil, nil, ptr("/etc/token2")), "id,name,token_path"},
		{"git token dropped (public)", git, public, "clear_credential,id,name"},
		{"git file dropped (public)", gitFile, public, "clear_credential,id,name"},
		{"git imported token dropped", gitImported, public, "clear_credential,id,name"},
		{"git stays public", public, public, "id,name"},
		// Cicada.
		{"cicada rename, inline", cicada, renamed(cicada), "id,name"},
		{"cicada same file", cicadaFile, cicadaFile, "id,name"},
		{"cicada key rotated, inline", cicada, cicadaProviderValue(keyB, secretB), "credential,credential_id,encryption_key,id,name"},
		{"cicada key id changed, same secret", cicada, cicadaProviderValue(keyB, secretA), "credential,credential_id,encryption_key,id,name"},
		{"cicada key id changed, same file", cicadaFile, cicadaFileValue(keyB), "credential_id,id,name,token_path"},
		{"cicada to signing key, same file", cicadaFile, cicadaFileValue(nil), "credential_id,id,name,token_path"},
		{"cicada to api key, same file", cicadaFileValue(nil), cicadaFile, "credential_id,id,name,token_path"},
		{"cicada to signing key, inline", cicada, cicadaProviderValue(nil, testSigningKey), "credential,credential_id,encryption_key,id,name"},
		{"cicada endpoint, inline", cicada, repointed(cicada), "credential,encryption_key,endpoint,id,name"},
		{"cicada endpoint, same file", cicadaFile, repointed(cicadaFile), "endpoint,id,name,token_path"},
		{"cicada poll interval and cache ttl", cicada, func() providerResourceModel {
			m := cicada
			m.CacheTtlSecs, m.PollIntervalSecs = types.Int64Value(30), types.Int64Value(60)
			return m
		}(), "cache_ttl_secs,id,name,poll_interval_secs"},
		{"cicada identity renamed", cicadaIdentity, renamed(cicadaIdentity), "id,name"},
		{"cicada identity, endpoint moved", cicadaIdentity, repointed(cicadaIdentity), "endpoint,id,jwt_path,name"},
		{"cicada identity, other token file", cicadaIdentity, withIdentity(cicadaIdentity, "/run/spiffe/jwt"), "id,jwt_path,name"},
		{"cicada api key to identity", cicada, cicadaIdentity, "credential_id,id,jwt_path,name"},
		{"cicada signing key file to identity", cicadaFileValue(nil), cicadaIdentity, "id,jwt_path,name"},
		{"cicada identity to signing key file", cicadaIdentity, cicadaFileValue(nil), "id,jwt_path,name,token_path"},
		{"cicada identity to api key, inline", cicadaIdentity, cicada, "credential,credential_id,encryption_key,id,jwt_path,name"},
		// Vault.
		{"vault inline renamed", vault, renamed(vault), "id,name"},
		{"vault files renamed", vaultFile, renamed(vaultFile), "id,name"},
		{"vault approle renamed", approle, renamed(approle), "id,name"},
		{"vault cache ttl", vault, cached, "cache_ttl_secs,id,name"},
		{"vault endpoint moved, inline", vault, repointed(vault), "credential,encryption_key,endpoint,id,name"},
		{"vault endpoint moved, token file", vaultFile, repointed(vaultFile), "endpoint,id,name,token_path"},
		{"vault endpoint moved, file to inline", vaultFile, repointed(vault), "credential,encryption_key,endpoint,id,name"},
		{"vault endpoint moved and renamed, files", vaultFile, repointed(renamed(vaultFile)), "endpoint,id,name,token_path"},
		{"vault unchanged approle", approle, approle, "id,name"},
		{"vault approle added", vault, approle, "credential_id,id,name"},
		{"vault approle dropped", approle, vault, "credential_id,id,name"},
		{"vault new credential", vault, withCredential(vault, "token-2"), "credential,encryption_key,id,name"},
		{"vault credential to another key", vault, withEncryptionKey(vault, "enckey_2"), ""},
		{"vault new credential under another key", vault, withEncryptionKey(withCredential(vault, "token-2"), "enckey_2"), "credential,encryption_key,id,name"},
		{"vault imported (credential never read back)", withCredential(vault, ""), vault, "credential,encryption_key,id,name"},
		{"vault same token file", vaultFile, vaultFile, "id,name"},
		{"vault other token file", vaultFile, vaultFileValue("/etc/vault-token2"), "id,name,token_path"},
		{"vault inline to file", vault, vaultFile, "id,name,token_path"},
		{"vault file to inline", vaultFile, vault, "credential,encryption_key,id,name"},
		{"vault identity renamed", vaultIdentity, renamed(vaultIdentity), "id,name"},
		{"vault identity, endpoint moved", vaultIdentity, repointed(vaultIdentity), "endpoint,id,jwt_path,name"},
		{"vault identity, other token file", vaultIdentity, withIdentity(vaultIdentity, "/run/spiffe/jwt"), "id,jwt_path,name"},
		{"vault identity, role changed", vaultIdentity, vaultIdentityRole, "id,name,role"},
		{"vault identity, auth mount set", vaultIdentity, vaultIdentityMount, "auth_mount,id,name"},
		{"vault inline to identity", vault, vaultIdentity, "id,jwt_path,name,role"},
		{"vault approle to identity", approle, vaultIdentity, "credential_id,id,jwt_path,name,role"},
		{"vault file to identity", vaultFile, vaultIdentity, "id,jwt_path,name,role"},
		{"vault identity to inline", vaultIdentity, vault, "credential,encryption_key,id,jwt_path,name,role"},
		{"vault identity to file", vaultIdentity, vaultFile, "id,jwt_path,name,role,token_path"},
		// Barbican.
		{"barbican inline", barbican, barbican, "id,name"},
		{"barbican files renamed", barbicanFile, renamed(barbicanFile), "id,name"},
		{"barbican files, endpoint moved", barbicanFile, repointed(barbicanFile), "endpoint,id,name,token_path"},
		{"barbican files, auth endpoint moved", barbicanFile, reauth(barbicanFile), "auth_endpoint,id,name,token_path"},
		{"barbican inline, auth endpoint moved", barbican, reauth(barbican), "auth_endpoint,credential,encryption_key,id,name"},
		{"barbican identity", barbicanIdentity, barbicanIdentity, "id,name"},
		{"barbican identity, auth endpoint moved", barbicanIdentity, reauth(barbicanIdentity), "auth_endpoint,id,jwt_path,name"},
		{"barbican identity, project changed", barbicanIdentity, barbicanIdentityProject, "id,name,project_id"},
		{"barbican identity, protocol set", barbicanIdentity, barbicanIdentityProtocol, "federation_protocol,id,name"},
		{"barbican file to identity", barbicanFile, barbicanIdentity, "credential_id,federation_idp,id,jwt_path,name,project_id"},
		{"barbican identity to file", barbicanIdentity, barbicanFile, "credential_id,federation_idp,id,jwt_path,name,project_id,token_path"},
		// OvhKms.
		{"ovh files", ovhFiles, ovhFiles, "id,name"},
		{"ovh inline renamed", ovhInline, renamed(ovhInline), "id,name"},
		{"ovh inline, new certificate", ovhInline, ovhNewCertificate, ovhParts + ",id,name"},
		{"ovh inline, other bootstrap key", ovhInline, withEncryptionKey(ovhInline, "enckey_2"), ""},
		{"ovh inline to files", ovhInline, ovhFiles, "certificate_key_path,certificate_path,id,name,token_path"},
		{"ovh files to inline", ovhFiles, ovhToken, ovhParts + ",id,name"},
		{"ovh certificate moved", ovhCert, ovhCertMoved, "certificate_path,id,name"},
		{"ovh inline, endpoint moved", ovhToken, repointed(ovhToken), ovhParts + ",endpoint,id,name"},
		{"ovh files, endpoint moved", ovhFiles, repointed(ovhFiles), "certificate_key_path,certificate_path,endpoint,id,name,token_path"},
		{"ovh service account renamed", ovhAccount, renamed(ovhAccount), "id,name"},
		{"ovh token to service account", ovhToken, ovhAccount, "credential_id,id,name"},
		{"ovh service account to token", ovhAccount, ovhToken, "credential_id,id,name"},
		{"ovh service account, token endpoint set", ovhAccount, ovhAccountCa, "auth_endpoint," + ovhParts + ",id,name"},
		{"ovh service account, token endpoint dropped", ovhAccountCa, ovhAccount, "auth_endpoint," + ovhParts + ",id,name"},
		{"ovh service account, endpoint moved", ovhAccountCa, repointed(ovhAccountCa), ovhParts + ",endpoint,id,name"},
	}
	for _, uc := range cases {
		fake.reset()
		_, _ = runUpdate(t, r, uc.prior, uc.planned)
		body := fake.sent("/write/UpdateProvider")
		if keys := keysOf(body); keys != uc.keys {
			t.Errorf("%s: body keys %s, want %s", uc.name, keys, uc.keys)
		}
		// What travels is the planned value ("" for a dropped one).
		for field, planned := range map[string]types.String{
			"endpoint": uc.planned.Endpoint, "auth_endpoint": uc.planned.AuthEndpoint, "encryption_key": uc.planned.EncryptionKey,
			"credential_id": uc.planned.CredentialId, "jwt_path": uc.planned.JwtPath, "role": uc.planned.Role,
			"federation_idp": uc.planned.FederationIdp, "federation_protocol": uc.planned.FederationProtocol,
			"project_id": uc.planned.ProjectId, "token_path": uc.planned.TokenPath, "certificate_path": uc.planned.CertificatePath,
			"certificate_key_path": uc.planned.CertificateKeyPath, "auth_mount": uc.planned.AuthMount,
		} {
			if v, sent := body[field]; sent && v != planned.ValueString() {
				t.Errorf("%s: %s %v, want the planned one", uc.name, field, v)
			}
		}
		if v, sent := body["credential"]; sent && v != uc.planned.Credential.ValueString() {
			t.Errorf("%s: credential %v, want the configured one", uc.name, v)
		}
		for field, planned := range map[string]types.Int64{
			"cache_ttl_secs": uc.planned.CacheTtlSecs, "poll_interval_secs": uc.planned.PollIntervalSecs,
		} {
			if v, sent := body[field]; sent && v != float64(planned.ValueInt64()) {
				t.Errorf("%s: %s %v, want the planned one", uc.name, field, v)
			}
		}
		if v, sent := body["clear_credential"]; sent && v != true {
			t.Errorf("%s: clear_credential %v", uc.name, v)
		}
	}

	// And through Update: the body reaches Core as built, and the
	// state keeps the credential Core never returns.
	fake.reset()
	out, diags := runUpdate(t, r, vault, renamed(vault))
	if diags.HasError() {
		t.Fatal(diags)
	}
	if keys := keysOf(fake.sent("/write/UpdateProvider")); keys != "id,name" {
		t.Errorf("rename sent %s", keys)
	}
	if out.Credential.ValueString() != "token" || out.EncryptionKey.ValueString() != "enckey_1" {
		t.Errorf("state: %+v", out)
	}

	// A config Core would refuse fails before any request.
	fake.reset()
	withoutCredential := cicada
	withoutCredential.Credential, withoutCredential.EncryptionKey = types.StringNull(), types.StringNull()
	_, diags = runUpdate(t, r, cicada, withoutCredential)
	if !errorsContain(diags, "Missing credential") || len(fake.paths()) != 0 {
		t.Errorf("cicada without a credential: %v, sent %v", diags, fake.paths())
	}
}

// TestProviderUpdateClearsDroppedFields checks an `OvhKms` credential
// part or file path removed from the config is sent as "", which Core
// clears, and an unchanged path stays out (setting or changing one
// takes an admin). Null means unchanged there: the dropped path
// would stay in effect (and read back into state, failing the apply as
// inconsistent), and a dropped `OvhKms` token / certificate would be
// merged back from the stored credential. The inline parts are never
// read back, so whenever the inline credential travels (a part or the
// bootstrap key changed), an `OvhKms` part the config leaves out is
// sent as "".
func TestProviderUpdateClearsDroppedFields(t *testing.T) {
	fake, c := newFakeCore(t, map[string]fakeHandler{
		"/write/UpdateProvider": respond(providerRecord("OvhKms", "okms", "https://eu-west-rbx.okms.ovh.net")),
	})
	r := &providerResource{baseResource{client: c}}
	token, cert := ptr("token"), ptr("-----BEGIN CERTIFICATE-----")
	tokenPath, certPath, keyPath := ptr("/run/okms-token"), ptr("/run/okms.pem"), ptr("/run/okms.key")
	cleared := ptr("")
	cases := []struct {
		name           string
		prior, planned providerResourceModel
		// want is the expected value of each listed body field (nil =
		// left out or sent as null, both meaning unchanged).
		want map[string]*string
	}{
		{
			"token path dropped (mTLS only)",
			ovhProviderValue(nil, nil, tokenPath, certPath, nil),
			ovhProviderValue(nil, nil, nil, certPath, nil),
			map[string]*string{"token_path": cleared, "certificate_path": nil, "certificate_key_path": nil},
		},
		{
			"key path dropped (combined PEM)",
			ovhProviderValue(nil, nil, nil, certPath, keyPath),
			ovhProviderValue(nil, nil, nil, certPath, nil),
			map[string]*string{"token_path": nil, "certificate_path": nil, "certificate_key_path": cleared},
		},
		{
			"certificate paths dropped (token only)",
			ovhProviderValue(nil, nil, tokenPath, certPath, keyPath),
			ovhProviderValue(nil, nil, tokenPath, nil, nil),
			map[string]*string{"token_path": nil, "certificate_path": cleared, "certificate_key_path": cleared},
		},
		{
			"paths unchanged",
			ovhProviderValue(nil, nil, tokenPath, certPath, keyPath),
			ovhProviderValue(nil, nil, tokenPath, certPath, keyPath),
			map[string]*string{"token_path": nil, "certificate_path": nil, "certificate_key_path": nil},
		},
		{
			"token path moved",
			ovhProviderValue(nil, nil, tokenPath, certPath, keyPath),
			ovhProviderValue(nil, nil, ptr("/run/okms-token-2"), certPath, keyPath),
			map[string]*string{"token_path": ptr("/run/okms-token-2"), "certificate_path": nil, "certificate_key_path": nil},
		},
		{
			"inline certificate dropped",
			ovhProviderValue(token, cert, nil, nil, nil),
			ovhProviderValue(token, nil, nil, nil, nil),
			map[string]*string{"credential": token, "certificate": cleared},
		},
		{
			"inline token dropped",
			ovhProviderValue(token, cert, nil, nil, nil),
			ovhProviderValue(nil, cert, nil, nil, nil),
			map[string]*string{"credential": cleared, "certificate": cert},
		},
		{
			// State holds no write-only part after an import, yet Core
			// may store a certificate: the part the config leaves out is
			// cleared all the same, not merged back.
			"inline after an import",
			ovhProviderValue(nil, nil, nil, nil, nil),
			ovhProviderValue(token, nil, nil, nil, nil),
			map[string]*string{"credential": token, "certificate": cleared},
		},
		{
			// Unchanged, the inline credential stays out altogether.
			"inline token only, unchanged",
			ovhProviderValue(token, nil, nil, nil, nil),
			ovhProviderValue(token, nil, nil, nil, nil),
			map[string]*string{"credential": nil, "certificate": nil, "encryption_key": nil},
		},
		{
			"inline token and certificate, unchanged",
			ovhProviderValue(token, cert, nil, nil, nil),
			ovhProviderValue(token, cert, nil, nil, nil),
			map[string]*string{"credential": nil, "certificate": nil, "encryption_key": nil},
		},
		{
			"inline certificate added",
			ovhProviderValue(token, nil, nil, nil, nil),
			ovhProviderValue(token, cert, nil, nil, nil),
			map[string]*string{"credential": token, "certificate": cert, "encryption_key": ptr("enckey_1")},
		},
		{
			// A new bootstrap key with a changed part sends the whole
			// configured credential under it (a new key alone moves the
			// stored one, TestProviderCredentialKeyMoves).
			"inline certificate dropped, other bootstrap key",
			ovhProviderValue(token, cert, nil, nil, nil),
			withEncryptionKey(ovhProviderValue(token, nil, nil, nil, nil), "enckey_2"),
			map[string]*string{"credential": token, "certificate": cleared, "encryption_key": ptr("enckey_2")},
		},
		{
			// The inline credential is dropped by the switch to files
			// itself, not by a clear.
			"inline to files",
			ovhProviderValue(token, cert, nil, nil, nil),
			ovhProviderValue(nil, nil, nil, certPath, nil),
			map[string]*string{"token_path": nil, "certificate_path": certPath, "certificate_key_path": nil},
		},
		{
			// Switching to inline clears every path server side.
			"files to inline",
			ovhProviderValue(nil, nil, tokenPath, certPath, nil),
			ovhProviderValue(token, nil, nil, nil, nil),
			map[string]*string{"credential": token, "certificate": cleared},
		},
	}
	for _, uc := range cases {
		fake.reset()
		if _, diags := runUpdate(t, r, uc.prior, uc.planned); diags.HasError() {
			t.Fatalf("%s: %v", uc.name, diags)
		}
		body := fake.sent("/write/UpdateProvider")
		for field, want := range uc.want {
			got, sent := body[field]
			if !sent {
				if want != nil {
					t.Errorf("%s: %s not sent: %v", uc.name, field, body)
				}
				continue
			}
			switch {
			case want == nil && got != nil:
				t.Errorf("%s: %s = %q, want null", uc.name, field, got)
			case want != nil && got != *want:
				t.Errorf("%s: %s = %v, want %q", uc.name, field, got, *want)
			}
		}
		// An unchanged path stays out, unless the update switches off a
		// stored inline credential (state holds its bootstrap key).
		if uc.prior.EncryptionKey.IsNull() {
			for field, paths := range map[string][2]types.String{
				"token_path":           {uc.prior.TokenPath, uc.planned.TokenPath},
				"certificate_path":     {uc.prior.CertificatePath, uc.planned.CertificatePath},
				"certificate_key_path": {uc.prior.CertificateKeyPath, uc.planned.CertificateKeyPath},
			} {
				if _, sent := body[field]; sent && paths[0].Equal(paths[1]) {
					t.Errorf("%s: unchanged %s sent: %v", uc.name, field, body)
				}
			}
		}
		// Only one credential source travels.
		inline := uc.planned.Credential.ValueString() != "" || uc.planned.Certificate.ValueString() != ""
		for _, field := range []string{"credential", "certificate", "token_path", "certificate_path", "certificate_key_path"} {
			_, sent := body[field]
			isInline := field == "credential" || field == "certificate"
			if sent && isInline != inline {
				t.Errorf("%s: %s sent alongside the other credential source: %v", uc.name, field, body)
			}
		}
	}
}

// TestProviderUpdateNeverClearsForOtherKinds checks `certificate` /
// the certificate paths are never sent for a `Vault` provider (they
// only apply to `OvhKms`), and a dropped `Vault` inline token is only
// replaced by the switch to its token file.
func TestProviderUpdateNeverClearsForOtherKinds(t *testing.T) {
	fake, c := newFakeCore(t, map[string]fakeHandler{
		"/write/UpdateProvider": respond(providerRecord("Vault", "vault", "https://vault.example.com")),
	})
	r := &providerResource{baseResource{client: c}}
	inline, files := vaultProviderValue(nil), vaultFileValue("/etc/vault-token")
	for _, uc := range []struct {
		name           string
		prior, planned providerResourceModel
	}{
		{"inline", inline, inline},
		{"inline to files", inline, files},
		{"files to inline", files, inline},
	} {
		fake.reset()
		if _, diags := runUpdate(t, r, uc.prior, uc.planned); diags.HasError() {
			t.Fatalf("%s: %v", uc.name, diags)
		}
		body := fake.sent("/write/UpdateProvider")
		for field, value := range body {
			if value == "" {
				t.Errorf("%s: %s sent as \"\": %v", uc.name, field, body)
			}
		}
		for _, field := range []string{"certificate", "certificate_key", "certificate_path", "certificate_key_path"} {
			if _, sent := body[field]; sent {
				t.Errorf("%s: %s sent for a Vault provider: %v", uc.name, field, body)
			}
		}
	}
}

// TestProviderUpdateResendsCredentialOnNewEndpoint checks an `OvhKms`
// update moving `endpoint` carries the complete configured credential:
// every configured path with its value, even unchanged (a path the
// config dropped is cleared), or exactly the configured inline parts.
// Core refuses a new endpoint otherwise, so the stored credential never
// reaches it.
func TestProviderUpdateResendsCredentialOnNewEndpoint(t *testing.T) {
	fake, c := newFakeCore(t, map[string]fakeHandler{
		"/write/UpdateProvider": respond(providerRecord("OvhKms", "okms", "https://eu-west-gra.okms.ovh.net")),
	})
	r := &providerResource{baseResource{client: c}}
	token, cert := ptr("token"), ptr("-----BEGIN CERTIFICATE-----")
	tokenPath, certPath, keyPath := ptr("/run/okms-token"), ptr("/run/okms.pem"), ptr("/run/okms.key")
	cleared := ptr("")
	moved := func(v providerResourceModel) providerResourceModel {
		v.Endpoint = types.StringValue("https://eu-west-gra.okms.ovh.net")
		return v
	}
	cases := []struct {
		name           string
		prior, planned providerResourceModel
		// want is the expected value of each listed body field (nil =
		// sent as null, meaning unchanged); unlisted credential fields
		// must stay out.
		want map[string]*string
	}{
		{
			"files unchanged",
			ovhProviderValue(nil, nil, tokenPath, certPath, keyPath),
			moved(ovhProviderValue(nil, nil, tokenPath, certPath, keyPath)),
			map[string]*string{"token_path": tokenPath, "certificate_path": certPath, "certificate_key_path": keyPath},
		},
		{
			"certificate file only",
			ovhProviderValue(nil, nil, nil, certPath, nil),
			moved(ovhProviderValue(nil, nil, nil, certPath, nil)),
			map[string]*string{"token_path": nil, "certificate_path": certPath, "certificate_key_path": nil},
		},
		{
			"token file dropped",
			ovhProviderValue(nil, nil, tokenPath, certPath, nil),
			moved(ovhProviderValue(nil, nil, nil, certPath, nil)),
			map[string]*string{"token_path": cleared, "certificate_path": certPath, "certificate_key_path": nil},
		},
		{
			"inline token",
			ovhProviderValue(token, nil, nil, nil, nil),
			moved(ovhProviderValue(token, nil, nil, nil, nil)),
			map[string]*string{"credential": token, "certificate": cleared, "certificate_key": nil, "encryption_key": ptr("enckey_1")},
		},
		{
			"inline token and certificate",
			ovhProviderValue(token, cert, nil, nil, nil),
			moved(ovhProviderValue(token, cert, nil, nil, nil)),
			map[string]*string{"credential": token, "certificate": cert, "certificate_key": nil, "encryption_key": ptr("enckey_1")},
		},
		{
			// The way to repoint a file-based provider without an admin key.
			"files to inline",
			ovhProviderValue(nil, nil, tokenPath, nil, nil),
			moved(ovhProviderValue(token, nil, nil, nil, nil)),
			map[string]*string{"credential": token, "certificate": cleared, "certificate_key": nil, "encryption_key": ptr("enckey_1")},
		},
	}
	credentialFields := []string{"credential", "certificate", "certificate_key", "encryption_key", "token_path", "certificate_path", "certificate_key_path"}
	for _, uc := range cases {
		fake.reset()
		if _, diags := runUpdate(t, r, uc.prior, uc.planned); diags.HasError() {
			t.Fatalf("%s: %v", uc.name, diags)
		}
		body := fake.sent("/write/UpdateProvider")
		if body["endpoint"] != uc.planned.Endpoint.ValueString() {
			t.Errorf("%s: endpoint %v", uc.name, body["endpoint"])
		}
		for _, field := range credentialFields {
			got, sent := body[field]
			want, listed := uc.want[field]
			switch {
			case !listed && sent:
				t.Errorf("%s: %s sent alongside the other credential source: %v", uc.name, field, body)
			case listed && !sent:
				t.Errorf("%s: %s not sent: %v", uc.name, field, body)
			case listed && want == nil && got != nil:
				t.Errorf("%s: %s = %q, want null", uc.name, field, got)
			case listed && want != nil && got != *want:
				t.Errorf("%s: %s = %v, want %q", uc.name, field, got, *want)
			}
		}
	}
}

// TestProviderRenameNeedsNoElevation runs updates against a Core that
// refuses (403) any connection or credential field on the provider, as
// it does for a caller without `encryption_key:custody` on the keys
// living on it (the field changing; any sent inline part counts), or
// without admin on one the app key loads through (the field sent at
// all): a rename of every kind and credential source goes through, and
// so do a new per-resource setting and a new bootstrap key for an
// inline credential (moved by UpdateProviderEncryptionKey, which takes
// `provider:update` and `encryption_key:attach` alone on a provider
// keys live on), while a new endpoint is refused.
func TestProviderRenameNeedsNoElevation(t *testing.T) {
	guarded := []string{
		"endpoint", "auth_endpoint", "credential_id", "credential", "certificate", "certificate_key",
		"encryption_key", "token_path", "certificate_path", "certificate_key_path",
		"jwt_path", "role", "federation_idp", "federation_protocol", "project_id", "namespace", "kv_mount", "auth_mount",
	}
	_, c := newFakeCore(t, map[string]fakeHandler{
		"/write/UpdateProvider": func(params map[string]any) (int, any) {
			for _, field := range guarded {
				// Null deserializes as absent.
				if v, sent := params[field]; sent && v != nil {
					return http.StatusForbidden, map[string]any{"error": "Permission denied: changing the endpoint, credential, credential files or Vault namespace / mounts of provider 'okms' needs 'encryption_key:custody' on every key living on it (archived ones included)"}
				}
			}
			record := providerRecord("Vault", params["name"].(string), "https://vault.example.com")
			return http.StatusOK, record
		},
		"/write/UpdateProviderEncryptionKey": func(params map[string]any) (int, any) {
			key := params["encryption_key"].(string)
			record := providerRecord("Vault", "renamed", "https://vault.example.com")
			record.CredentialSet, record.EncryptionKey = true, &key
			return http.StatusOK, record
		},
	})
	r := &providerResource{baseResource{client: c}}
	token, cert := ptr("token"), ptr("-----BEGIN CERTIFICATE-----")
	jwt := "/var/run/secrets/kubernetes.io/serviceaccount/token"
	ovhAccount := ovhProviderValue(token, nil, nil, nil, nil)
	ovhAccount.CredentialId = types.StringValue("client-id")
	for name, prior := range map[string]providerResourceModel{
		"ovh inline token":          ovhProviderValue(token, nil, nil, nil, nil),
		"ovh inline token and cert": ovhProviderValue(token, cert, nil, nil, nil),
		"ovh files":                 ovhProviderValue(nil, nil, ptr("/run/okms-token"), ptr("/run/okms.pem"), ptr("/run/okms.key")),
		"ovh service account":       ovhAccount,
		"barbican inline":           barbicanProviderValue(),
		"barbican files":            barbicanFileValue(),
		"barbican identity":         withIdentity(barbicanProviderValue(), jwt),
		"vault inline":              vaultProviderValue(nil),
		"vault approle":             vaultProviderValue(ptr("role")),
		"vault files":               vaultFileValue("/etc/vault-token"),
		"vault identity":            withIdentity(vaultProviderValue(nil), jwt),
		"cicada inline":             cicadaProviderValue(ptr("K_a_K"), "S_a_S"),
		"cicada files":              cicadaFileValue(ptr("K_a_K")),
		"cicada identity":           withIdentity(cicadaProviderValue(nil, ""), jwt),
		"git token":                 gitProviderValue(ptr("ghp_1"), ptr("enckey_1"), nil),
		"git public":                gitProviderValue(nil, nil, nil),
	} {
		planned := prior
		planned.Name = types.StringValue("renamed")
		if _, diags := runUpdate(t, r, prior, planned); diags.HasError() {
			t.Errorf("%s: rename refused: %v", name, diags)
		}
		settings := prior
		if kindServes(prior.Kind.ValueString(), servesSecrets) {
			settings.CacheTtlSecs = types.Int64Value(60)
		}
		if kindServes(prior.Kind.ValueString(), servesFilesystems) {
			settings.PollIntervalSecs = types.Int64Value(60)
		}
		if _, diags := runUpdate(t, r, prior, settings); diags.HasError() {
			t.Errorf("%s: new settings refused: %v", name, diags)
		}
		if !prior.EncryptionKey.IsNull() {
			rekeyed := prior
			rekeyed.EncryptionKey = types.StringValue("enckey_2")
			if out, diags := runUpdate(t, r, prior, rekeyed); diags.HasError() || out.EncryptionKey != rekeyed.EncryptionKey {
				t.Errorf("%s: a new bootstrap key refused: %v (state %v)", name, diags, out.EncryptionKey)
			}
		}
		if _, diags := runUpdate(t, r, prior, repointed(planned)); !diags.HasError() {
			t.Errorf("%s: a new endpoint went through the guard", name)
		}
	}
}

// TestProviderCreateBody checks a create sends every configured
// attribute as the API takes it: the per-resource settings only for a
// kind serving the resource (unknown, their default, left out), and the
// record read back fills `serves`, the settings and the timestamps
// while the inline credential stays as configured.
func TestProviderCreateBody(t *testing.T) {
	fake, c := newFakeCore(t, map[string]fakeHandler{
		"/write/CreateProvider": func(params map[string]any) (int, any) {
			record := providerRecord(params["kind"].(string), params["name"].(string), params["endpoint"].(string))
			record.CredentialSet, record.EncryptionKey = params["credential"] != nil, nil
			// An inline credential is sealed under the configured key,
			// else the default one.
			if key, ok := params["encryption_key"].(string); ok {
				record.EncryptionKey = &key
			} else if record.CredentialSet {
				record.EncryptionKey = ptr("enckey_default")
			}
			return http.StatusOK, record
		},
	})
	r := &providerResource{baseResource{client: c}}
	planned := func(m providerResourceModel) providerResourceModel {
		m.Id, m.Serves, m.CreatedAt, m.UpdatedAt = types.StringUnknown(), types.ListUnknown(types.StringType),
			types.StringUnknown(), types.StringUnknown()
		m.CacheTtlSecs, m.PollIntervalSecs = types.Int64Unknown(), types.Int64Unknown()
		return m
	}
	// underDefault is m with its inline credential left to the default
	// key: `encryption_key` unknown in the plan.
	underDefault := func(m providerResourceModel) providerResourceModel {
		m.EncryptionKey = types.StringUnknown()
		return m
	}
	for _, c := range []struct {
		name       string
		plan       providerResourceModel
		keys       string
		credential bool
		// key is the bootstrap key the state records ("" for null).
		key string
	}{
		{"git", planned(gitProviderValue(ptr("ghp_1"), ptr("enckey_1"), nil)),
			"auth_endpoint,auth_mount,certificate,certificate_key,certificate_key_path,certificate_path,credential," +
				"credential_id,encryption_key,endpoint,federation_idp,federation_protocol,jwt_path,kind,kms_id,kv_mount," +
				"name,namespace,poll_interval_secs,project_id,role,token_path", true, "enckey_1"},
		{"git under the default key", planned(underDefault(gitProviderValue(ptr("ghp_1"), nil, nil))),
			"auth_endpoint,auth_mount,certificate,certificate_key,certificate_key_path,certificate_path,credential," +
				"credential_id,encryption_key,endpoint,federation_idp,federation_protocol,jwt_path,kind,kms_id,kv_mount," +
				"name,namespace,poll_interval_secs,project_id,role,token_path", true, "enckey_default"},
		{"vault", planned(vaultProviderValue(nil)),
			"auth_endpoint,auth_mount,cache_ttl_secs,certificate,certificate_key,certificate_key_path,certificate_path," +
				"credential,credential_id,encryption_key,endpoint,federation_idp,federation_protocol,jwt_path,kind,kms_id," +
				"kv_mount,name,namespace,project_id,role,token_path", true, "enckey_1"},
		{"cicada", planned(cicadaProviderValue(ptr("K_a_K"), "S_a_S")),
			"auth_endpoint,auth_mount,cache_ttl_secs,certificate,certificate_key,certificate_key_path,certificate_path," +
				"credential,credential_id,encryption_key,endpoint,federation_idp,federation_protocol,jwt_path,kind,kms_id," +
				"kv_mount,name,namespace,poll_interval_secs,project_id,role,token_path", true, "enckey_1"},
		{"ovh files", planned(ovhProviderValue(nil, nil, ptr("/run/okms-token"), nil, nil)),
			"auth_endpoint,auth_mount,certificate,certificate_key,certificate_key_path,certificate_path,credential," +
				"credential_id,encryption_key,endpoint,federation_idp,federation_protocol,jwt_path,kind,kms_id,kv_mount," +
				"name,namespace,project_id,role,token_path", false, ""},
	} {
		fake.reset()
		out, stored, diags := runCreate(t, r, c.plan)
		if diags.HasError() || !stored {
			t.Fatalf("%s: stored=%v %v", c.name, stored, diags)
		}
		body := fake.sent("/write/CreateProvider")
		if keys := keysOf(body); keys != c.keys {
			t.Errorf("%s: body keys %s, want %s", c.name, keys, c.keys)
		}
		if body["cache_ttl_secs"] != nil || body["poll_interval_secs"] != nil {
			t.Errorf("%s: a setting left to Core's default was sent: %v", c.name, body)
		}
		if (body["credential"] != nil) != c.credential {
			t.Errorf("%s: credential sent %v", c.name, body["credential"])
		}
		kind := c.plan.Kind.ValueString()
		if !out.Serves.Equal(servesValue(providerServes[kind])) || out.CacheTtlSecs.ValueInt64() != 120 ||
			out.PollIntervalSecs.ValueInt64() != 300 || out.Id.ValueString() != "prov_1" {
			t.Errorf("%s: state %+v", c.name, out)
		}
		if !out.Credential.Equal(c.plan.Credential) || out.EncryptionKey.ValueString() != c.key || out.EncryptionKey.IsNull() != (c.key == "") {
			t.Errorf("%s: state credential %v under %v, want key %q", c.name, out.Credential, out.EncryptionKey, c.key)
		}
		if sent, ok := body["encryption_key"]; c.plan.EncryptionKey.IsUnknown() && ok && sent != nil {
			t.Errorf("%s: a key left to Core was sent: %v", c.name, sent)
		}
	}

	// A configured setting travels.
	fake.reset()
	git := planned(gitProviderValue(nil, nil, nil))
	git.PollIntervalSecs = types.Int64Value(60)
	if _, _, diags := runCreate(t, r, git); diags.HasError() {
		t.Fatal(diags)
	}
	if v := fake.sent("/write/CreateProvider")["poll_interval_secs"]; v != float64(60) {
		t.Errorf("poll_interval_secs sent %v", v)
	}
}

// TestProviderDataSource checks the data source reads a provider by id
// or name, exposing `serves`, `credential_set`, the settings and
// `last_sync` the resource leaves out, and refuses an archived one.
func TestProviderDataSource(t *testing.T) {
	record := providerRecord("Cicada", "remote", "https://cicada.example.com")
	record.CredentialSet, record.EncryptionKey = true, ptr("enckey_1")
	record.CredentialId, record.LastSync = ptr("K_a_K"), ptr("2026-01-02T00:00:00Z")
	_, c := newFakeCore(t, map[string]fakeHandler{
		"/read/GetProvider": respond(record),
		"/read/ListProviders": func(params map[string]any) (int, any) {
			return http.StatusOK, []client.Provider{record}
		},
	})
	for _, lookup := range []map[string]tftypes.Value{{"id": tfString("prov_1")}, {"name": tfString("remote")}} {
		state, diags := runDataSource(t, &providerDataSource{baseDataSource{client: c}}, lookup)
		if diags.HasError() {
			t.Fatal(diags)
		}
		var serves types.List
		if diags := state.GetAttribute(t.Context(), path.Root("serves"), &serves); diags.HasError() {
			t.Fatal(diags)
		}
		if !serves.Equal(servesValue(providerServes["Cicada"])) || stringAt(t, state, "kind").ValueString() != "Cicada" ||
			stringAt(t, state, "credential_id").ValueString() != "K_a_K" || stringAt(t, state, "last_sync").ValueString() != "2026-01-02T00:00:00Z" ||
			stringAt(t, state, "encryption_key").ValueString() != "enckey_1" {
			t.Errorf("data source state: serves %v, kind %v", serves, stringAt(t, state, "kind"))
		}
	}
	archived := record
	archived.Archived = ptr("2026-01-03T00:00:00Z")
	_, c = newFakeCore(t, map[string]fakeHandler{"/read/GetProvider": respond(archived)})
	if _, diags := runDataSource(t, &providerDataSource{baseDataSource{client: c}}, map[string]tftypes.Value{"id": tfString("prov_1")}); !errorsContain(diags, "archived") {
		t.Errorf("an archived provider read as live: %v", diags)
	}
}
