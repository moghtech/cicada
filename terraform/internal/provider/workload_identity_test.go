package provider

import (
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	"github.com/moghtech/terraform-provider-cicada/internal/client"
)

// The workload identity (`jwt_path`) of the secret, key and filesystem
// providers: a JWT the platform issues and rotates, in a file on the
// Core host, in place of a credential. Its schema rules run through the
// provider server here (ValidateConfig alone runs no attribute
// validator): the conflicts with the credential attributes, the
// companions requiring the token file, and the token file standing in
// for the credential wherever one is required.

// identityConfigs are minimal configurations of each provider resource
// on a workload identity.
func identityConfigs() (vault, barbican, cicada, filesystem map[string]tftypes.Value) {
	jwt := tfString("/var/run/secrets/kubernetes.io/serviceaccount/token")
	vault = map[string]tftypes.Value{
		"name": tfString("vault"), "kind": tfString("Vault"), "endpoint": tfString("https://vault.example.com"),
		"jwt_path": jwt, "role": tfString("cicada"),
	}
	barbican = map[string]tftypes.Value{
		"name": tfString("barbican"), "kind": tfString("Barbican"), "endpoint": tfString("https://keymanager.example.com"),
		"auth_endpoint": tfString("https://keystone.example.com"), "jwt_path": jwt,
		"federation_idp": tfString("keycloak"), "project_id": tfString("0b5e7f2e-0000-0000-0000-000000000001"),
	}
	cicada = map[string]tftypes.Value{
		"name": tfString("remote"), "kind": tfString("Cicada"), "endpoint": tfString("https://cicada.example.com"),
		"jwt_path": jwt,
	}
	filesystem = map[string]tftypes.Value{
		"name": tfString("remote"), "kind": tfString("Cicada"), "endpoint": tfString("https://cicada.example.com"),
		"jwt_path": jwt,
	}
	return
}

// TestWorkloadIdentityValidateConfig checks, through the provider
// server, that a workload identity stands in for the credential on each
// provider (no credential, bootstrap key or `credential_id` required
// alongside), conflicts with every credential attribute and with
// `credential_id`, that each companion requires `jwt_path`, and that
// the secret provider's exactly-one-of rule counts it as the one
// credential source.
func TestWorkloadIdentityValidateConfig(t *testing.T) {
	vault, barbican, cicada, filesystem := identityConfigs()
	twin := map[string]tftypes.Value{"credential_wo": tfString("token"), "credential_wo_version": tfInt(1)}
	for _, c := range []struct {
		name, typeName string
		r              resource.Resource
		set            map[string]tftypes.Value
		// refused is the attribute an error is on ("" accepted, "*" any).
		refused string
	}{
		{"secret vault identity", "cicada_secret_provider", &secretProviderResource{}, vault, ""},
		{"secret barbican identity", "cicada_secret_provider", &secretProviderResource{}, barbican, ""},
		{"secret cicada identity", "cicada_secret_provider", &secretProviderResource{}, cicada, ""},
		{"secret identity and credential", "cicada_secret_provider", &secretProviderResource{},
			merge(vault, map[string]tftypes.Value{"credential": tfString("token")}), "jwt_path"},
		{"secret identity and twin", "cicada_secret_provider", &secretProviderResource{}, merge(vault, twin), "jwt_path"},
		{"secret identity and token file", "cicada_secret_provider", &secretProviderResource{},
			merge(vault, map[string]tftypes.Value{"token_path": tfString("/t")}), "jwt_path"},
		{"secret identity and encryption key", "cicada_secret_provider", &secretProviderResource{},
			merge(vault, map[string]tftypes.Value{"encryption_key": tfString("enckey_1")}), "jwt_path"},
		{"secret identity and approle", "cicada_secret_provider", &secretProviderResource{},
			merge(vault, map[string]tftypes.Value{"credential_id": tfString("role")}), "jwt_path"},
		{"secret cicada identity and api key", "cicada_secret_provider", &secretProviderResource{},
			merge(cicada, map[string]tftypes.Value{"credential_id": tfString("K_remote_key_K")}), "jwt_path"},
		{"secret role without identity", "cicada_secret_provider", &secretProviderResource{},
			merge(vault, map[string]tftypes.Value{"jwt_path": omit, "credential": tfString("token")}), "role"},
		{"secret federation without identity", "cicada_secret_provider", &secretProviderResource{},
			merge(barbican, map[string]tftypes.Value{"jwt_path": omit, "credential_id": tfString("app"), "credential": tfString("secret")}), "federation_idp"},
		{"secret protocol without identity", "cicada_secret_provider", &secretProviderResource{}, merge(barbican, map[string]tftypes.Value{
			"jwt_path": omit, "credential_id": tfString("app"), "credential": tfString("secret"),
			"federation_idp": omit, "project_id": omit, "federation_protocol": tfString("openid"),
		}), "federation_protocol"},
		{"secret identity, padded token file", "cicada_secret_provider", &secretProviderResource{},
			merge(vault, map[string]tftypes.Value{"jwt_path": tfString(" /t")}), "jwt_path"},
		{"secret identity, empty role", "cicada_secret_provider", &secretProviderResource{},
			merge(vault, map[string]tftypes.Value{"role": tfString("")}), "role"},
		{"key vault identity", "cicada_key_provider", &keyProviderResource{}, vault, ""},
		{"key barbican identity", "cicada_key_provider", &keyProviderResource{}, barbican, ""},
		{"key cicada identity", "cicada_key_provider", &keyProviderResource{}, cicada, ""},
		{"key identity and credential", "cicada_key_provider", &keyProviderResource{},
			merge(vault, map[string]tftypes.Value{"credential": tfString("token"), "encryption_key": tfString("enckey_1")}), "jwt_path"},
		{"key identity and twin", "cicada_key_provider", &keyProviderResource{},
			merge(merge(vault, twin), map[string]tftypes.Value{"encryption_key": tfString("enckey_1")}), "jwt_path"},
		{"key identity and token file", "cicada_key_provider", &keyProviderResource{},
			merge(vault, map[string]tftypes.Value{"token_path": tfString("/t")}), "jwt_path"},
		{"key identity and certificate file", "cicada_key_provider", &keyProviderResource{},
			merge(vault, map[string]tftypes.Value{"certificate_path": tfString("/c.pem")}), "jwt_path"},
		{"key identity and certificate twin", "cicada_key_provider", &keyProviderResource{}, merge(vault, map[string]tftypes.Value{
			"certificate_wo": tfString("cert"), "certificate_wo_version": tfInt(1), "encryption_key": tfString("enckey_1"),
		}), "jwt_path"},
		{"key identity and bootstrap key", "cicada_key_provider", &keyProviderResource{},
			merge(vault, map[string]tftypes.Value{"encryption_key": tfString("enckey_1")}), "jwt_path"},
		{"key identity and approle", "cicada_key_provider", &keyProviderResource{},
			merge(vault, map[string]tftypes.Value{"credential_id": tfString("role")}), "jwt_path"},
		{"key barbican identity and application credential", "cicada_key_provider", &keyProviderResource{},
			merge(barbican, map[string]tftypes.Value{"credential_id": tfString("app")}), "jwt_path"},
		{"key role without identity", "cicada_key_provider", &keyProviderResource{},
			merge(vault, map[string]tftypes.Value{"jwt_path": omit, "credential": tfString("token"), "encryption_key": tfString("enckey_1")}), "role"},
		{"key project without identity", "cicada_key_provider", &keyProviderResource{}, merge(barbican, map[string]tftypes.Value{
			"jwt_path": omit, "credential_id": tfString("app"), "credential": tfString("secret"), "encryption_key": tfString("enckey_1"),
			"federation_idp": omit,
		}), "project_id"},
		{"key ovh identity", "cicada_key_provider", &keyProviderResource{}, map[string]tftypes.Value{
			"name": tfString("okms"), "kind": tfString("OvhKms"), "endpoint": tfString("https://eu-west-rbx.okms.ovh.net"),
			"kms_id": tfString("kms"), "jwt_path": tfString("/t"),
		}, "jwt_path"},
		{"filesystem cicada identity", "cicada_filesystem_provider", &filesystemProviderResource{}, filesystem, ""},
		{"filesystem identity and credential", "cicada_filesystem_provider", &filesystemProviderResource{},
			merge(filesystem, map[string]tftypes.Value{"credential": tfString(testSigningKey)}), "jwt_path"},
		{"filesystem identity and twin", "cicada_filesystem_provider", &filesystemProviderResource{},
			merge(filesystem, map[string]tftypes.Value{"credential_wo": tfString(testSigningKey), "credential_wo_version": tfInt(1)}), "jwt_path"},
		{"filesystem identity and token file", "cicada_filesystem_provider", &filesystemProviderResource{},
			merge(filesystem, map[string]tftypes.Value{"token_path": tfString("/t")}), "jwt_path"},
		{"filesystem identity and encryption key", "cicada_filesystem_provider", &filesystemProviderResource{},
			merge(filesystem, map[string]tftypes.Value{"encryption_key": tfString("enckey_1")}), "jwt_path"},
		{"filesystem identity and api key", "cicada_filesystem_provider", &filesystemProviderResource{},
			merge(filesystem, map[string]tftypes.Value{"credential_id": tfString("K_remote_key_K")}), "jwt_path"},
		{"filesystem git identity", "cicada_filesystem_provider", &filesystemProviderResource{},
			merge(filesystem, map[string]tftypes.Value{"kind": tfString("Git"), "endpoint": tfString("https://github.com")}), "jwt_path"},
	} {
		var errs []string
		on := map[string]bool{}
		for _, d := range validateDiags(t, c.typeName, c.r, c.set, true) {
			if d.Severity == tfprotov6.DiagnosticSeverityError {
				errs = append(errs, attributeName(d.Attribute)+": "+d.Summary+": "+d.Detail)
				on[attributeName(d.Attribute)] = true
			}
		}
		switch {
		case c.refused == "" && len(errs) > 0:
			t.Errorf("%s: refused: %v", c.name, errs)
		case c.refused == "*" && len(errs) == 0, c.refused != "" && c.refused != "*" && !on[c.refused]:
			t.Errorf("%s: want a refusal on %s, got %v", c.name, c.refused, errs)
		}
	}
}

// TestWorkloadIdentityRoundTrip checks a provider on a workload identity
// creates with the token file and the companions in the body (no
// credential, no bootstrap key), reads the record back into state
// (`credential_set` false, `encryption_key` null), and that the data
// sources expose the identity fields.
func TestWorkloadIdentityRoundTrip(t *testing.T) {
	str := types.StringValue
	jwt := "/var/run/secrets/kubernetes.io/serviceaccount/token"
	secretRecord := client.SecretProvider{
		Id: "secprov_1", Name: "vault", Kind: "Vault", Endpoint: "https://vault.example.com", CacheTtlSecs: 120,
		JwtPath: ptr(jwt), Role: ptr("cicada"), AuthMount: ptr("auth/jwt"), CreatedAt: testTime, UpdatedAt: testTime,
	}
	keyRecord := client.KeyProvider{
		Id: "keyprov_1", Name: "barbican", Kind: "Barbican", Endpoint: "https://keymanager.example.com",
		AuthEndpoint: ptr("https://keystone.example.com"), JwtPath: ptr(jwt), FederationIdp: ptr("keycloak"),
		FederationProtocol: ptr("oidc"), ProjectId: ptr("proj"), CreatedAt: testTime, UpdatedAt: testTime,
	}
	filesystemRecord := client.FilesystemProvider{
		Id: "fsprov_1", Name: "remote", Kind: "Cicada", Endpoint: "https://cicada.example.com", PollIntervalSecs: 300,
		JwtPath: ptr(jwt), CreatedAt: testTime, UpdatedAt: testTime,
	}
	fake, c := newFakeCore(t, map[string]fakeHandler{
		"/write/CreateSecretProvider": respond(secretRecord), "/read/GetSecretProvider": respond(secretRecord),
		"/write/CreateKeyProvider": respond(keyRecord), "/read/GetKeyProvider": respond(keyRecord),
		"/write/CreateFilesystemProvider": respond(filesystemRecord), "/read/GetFilesystemProvider": respond(filesystemRecord),
	})

	// cicada_secret_provider
	secret := secretProviderModel{
		Id: types.StringUnknown(), Name: str("vault"), Kind: str("Vault"), Endpoint: str("https://vault.example.com"),
		EncryptionKey: types.StringNull(), CacheTtlSecs: types.Int64Unknown(), JwtPath: str(jwt), Role: str("cicada"),
		AuthMount: str("auth/jwt"), CreatedAt: types.StringUnknown(), UpdatedAt: types.StringUnknown(),
	}
	out, _, diags := runCreate(t, &secretProviderResource{baseResource{client: c}}, secret)
	if diags.HasError() {
		t.Fatal(diags)
	}
	body := fake.sent("/write/CreateSecretProvider")
	if body["jwt_path"] != jwt || body["role"] != "cicada" || body["auth_mount"] != "auth/jwt" ||
		body["credential"] != nil || body["encryption_key"] != nil || body["token_path"] != nil || body["credential_id"] != nil {
		t.Errorf("secret provider create body %v", body)
	}
	if out.JwtPath != str(jwt) || out.Role != str("cicada") || !out.EncryptionKey.IsNull() || !out.Credential.IsNull() {
		t.Errorf("secret provider state %+v", out)
	}

	// cicada_key_provider
	key := keyProviderModel{
		Id: types.StringUnknown(), Name: str("barbican"), Kind: str("Barbican"), Endpoint: str("https://keymanager.example.com"),
		AuthEndpoint: str("https://keystone.example.com"), JwtPath: str(jwt), FederationIdp: str("keycloak"),
		FederationProtocol: str("oidc"), ProjectId: str("proj"), CreatedAt: types.StringUnknown(), UpdatedAt: types.StringUnknown(),
	}
	outKey, _, diags := runCreate(t, &keyProviderResource{baseResource{client: c}}, key)
	if diags.HasError() {
		t.Fatal(diags)
	}
	body = fake.sent("/write/CreateKeyProvider")
	if body["jwt_path"] != jwt || body["federation_idp"] != "keycloak" || body["federation_protocol"] != "oidc" ||
		body["project_id"] != "proj" || body["role"] != nil || body["credential"] != nil || body["encryption_key"] != nil ||
		body["credential_id"] != nil {
		t.Errorf("key provider create body %v", body)
	}
	if outKey.JwtPath != str(jwt) || outKey.ProjectId != str("proj") || !outKey.EncryptionKey.IsNull() || !outKey.CredentialId.IsNull() {
		t.Errorf("key provider state %+v", outKey)
	}

	// cicada_filesystem_provider
	filesystem := filesystemProviderModel{
		Id: types.StringUnknown(), Name: str("remote"), Kind: str("Cicada"), Endpoint: str("https://cicada.example.com"),
		PollIntervalSecs: types.Int64Unknown(), EncryptionKey: types.StringNull(), JwtPath: str(jwt),
		CreatedAt: types.StringUnknown(), UpdatedAt: types.StringUnknown(),
	}
	outFs, _, diags := runCreate(t, &filesystemProviderResource{baseResource{client: c}}, filesystem)
	if diags.HasError() {
		t.Fatal(diags)
	}
	body = fake.sent("/write/CreateFilesystemProvider")
	if body["jwt_path"] != jwt || body["credential"] != nil || body["token_path"] != nil || body["credential_id"] != nil {
		t.Errorf("filesystem provider create body %v", body)
	}
	if outFs.JwtPath != str(jwt) || !outFs.EncryptionKey.IsNull() || !outFs.TokenPath.IsNull() {
		t.Errorf("filesystem provider state %+v", outFs)
	}

	// The data sources.
	state, diags := runDataSource(t, &secretProviderDataSource{baseDataSource{client: c}}, map[string]tftypes.Value{"id": tfString("secprov_1")})
	if diags.HasError() {
		t.Fatal(diags)
	}
	if stringAt(t, state, "jwt_path").ValueString() != jwt || stringAt(t, state, "role").ValueString() != "cicada" ||
		!stringAt(t, state, "federation_idp").IsNull() || !stringAt(t, state, "token_path").IsNull() {
		t.Errorf("secret provider data source %v %v", stringAt(t, state, "jwt_path"), stringAt(t, state, "role"))
	}
	state, diags = runDataSource(t, &keyProviderDataSource{baseDataSource{client: c}}, map[string]tftypes.Value{"id": tfString("keyprov_1")})
	if diags.HasError() {
		t.Fatal(diags)
	}
	if stringAt(t, state, "jwt_path").ValueString() != jwt || stringAt(t, state, "federation_idp").ValueString() != "keycloak" ||
		stringAt(t, state, "federation_protocol").ValueString() != "oidc" || stringAt(t, state, "project_id").ValueString() != "proj" ||
		!stringAt(t, state, "role").IsNull() {
		t.Errorf("key provider data source %v %v", stringAt(t, state, "jwt_path"), stringAt(t, state, "project_id"))
	}
	state, diags = runDataSource(t, &filesystemProviderDataSource{baseDataSource{client: c}}, map[string]tftypes.Value{"id": tfString("fsprov_1")})
	if diags.HasError() {
		t.Fatal(diags)
	}
	if stringAt(t, state, "jwt_path").ValueString() != jwt || !stringAt(t, state, "credential_id").IsNull() {
		t.Errorf("filesystem provider data source %v", stringAt(t, state, "jwt_path"))
	}
}

// TestWorkloadIdentityDescriptions pins what the attribute descriptions
// say about the workload identity and the renamed auth mount: the
// super-admin rule of `jwt_path`, the two logins the mount serves, and
// the OvhKms service account on `credential_id` / `auth_endpoint`.
func TestWorkloadIdentityDescriptions(t *testing.T) {
	for _, c := range []struct {
		r          resource.Resource
		attr, says string
	}{
		{&secretProviderResource{}, "jwt_path", "needs a **super-admin** key"},
		{&secretProviderResource{}, "jwt_path", "cannot be combined with `credential` / `credential_wo`, `token_path`, `encryption_key` or `credential_id`"},
		{&secretProviderResource{}, "auth_mount", "AppRole login (with `credential_id`) or the JWT login (with `jwt_path`)"},
		{&secretProviderResource{}, "role", "`Vault` kind only, with `jwt_path`"},
		{&secretProviderResource{}, "federation_protocol", "Unset, `openid`"},
		{&keyProviderResource{}, "jwt_path", "Changing it needs a **super-admin** key while encryption keys live on the provider"},
		{&keyProviderResource{}, "jwt_path", "Refused for `OvhKms`"},
		{&keyProviderResource{}, "role", "while encryption keys live on the provider"},
		{&keyProviderResource{}, "auth_mount", "`auth/approle` for AppRole, `auth/kubernetes` for a JWT"},
		{&keyProviderResource{}, "credential_id", "`OvhKms` kind (optional): the OAuth2 client id of a service account"},
		{&keyProviderResource{}, "auth_endpoint", "`https://www.ovh.com/auth/oauth2/token`"},
		{&filesystemProviderResource{}, "jwt_path", "`Cicada` kind only"},
	} {
		attr := resourceSchemaOf(t, c.r).Attributes[c.attr]
		if attr == nil {
			t.Errorf("%T: no attribute %s", c.r, c.attr)
			continue
		}
		if !strings.Contains(attr.GetMarkdownDescription(), c.says) {
			t.Errorf("%T.%s: description does not say %q", c.r, c.attr, c.says)
		}
	}
}
