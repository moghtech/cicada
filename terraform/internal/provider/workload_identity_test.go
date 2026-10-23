package provider

import (
	"net/http"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	"github.com/moghtech/terraform-provider-cicada/internal/client"
)

// The workload identity (`jwt_path`) of a provider: a JWT the platform
// issues and rotates, in a file on the Core host, in place of a
// credential. Its schema rules run through the provider server here
// (ValidateConfig alone runs no attribute validator): the conflicts
// with the credential attributes, the companions requiring the token
// file, and the token file standing in for the credential wherever one
// is required.

// identityConfigs are minimal configurations of a provider of each
// kind taking a workload identity.
func identityConfigs() (vault, barbican, cicada map[string]tftypes.Value) {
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
	return
}

// TestWorkloadIdentityValidateConfig checks, through the provider
// server, that a workload identity stands in for the credential on each
// kind taking one (no credential, bootstrap key or `credential_id`
// required alongside), conflicts with every credential attribute and
// with `credential_id`, that each companion requires `jwt_path`, and
// that the kinds without a login for it (`OvhKms`, `Git`) refuse it.
func TestWorkloadIdentityValidateConfig(t *testing.T) {
	vault, barbican, cicada := identityConfigs()
	twin := map[string]tftypes.Value{"credential_wo": tfString("token"), "credential_wo_version": tfInt(1)}
	keyed := map[string]tftypes.Value{"encryption_key": tfString("enckey_1")}
	for _, c := range []struct {
		name string
		set  map[string]tftypes.Value
		// refused is the attribute an error is on ("" accepted, "*" any).
		refused string
	}{
		{"vault identity", vault, ""},
		{"barbican identity", barbican, ""},
		{"cicada identity", cicada, ""},
		{"identity and credential", merge(merge(vault, keyed), map[string]tftypes.Value{"credential": tfString("token")}), "jwt_path"},
		{"identity and twin", merge(merge(vault, twin), keyed), "jwt_path"},
		{"identity and token file", merge(vault, map[string]tftypes.Value{"token_path": tfString("/t")}), "jwt_path"},
		{"identity and certificate file", merge(vault, map[string]tftypes.Value{"certificate_path": tfString("/c.pem")}), "jwt_path"},
		{"identity and certificate twin", merge(merge(vault, keyed), map[string]tftypes.Value{
			"certificate_wo": tfString("cert"), "certificate_wo_version": tfInt(1),
		}), "jwt_path"},
		{"identity and bootstrap key", merge(vault, keyed), "jwt_path"},
		{"identity and approle", merge(vault, map[string]tftypes.Value{"credential_id": tfString("role")}), "jwt_path"},
		{"barbican identity and application credential", merge(barbican, map[string]tftypes.Value{"credential_id": tfString("app")}), "jwt_path"},
		{"cicada identity and api key", merge(cicada, map[string]tftypes.Value{"credential_id": tfString("K_remote_key_K")}), "jwt_path"},
		{"role without identity", merge(merge(vault, keyed), map[string]tftypes.Value{"jwt_path": omit, "credential": tfString("token")}), "role"},
		{"federation without identity", merge(merge(barbican, keyed), map[string]tftypes.Value{
			"jwt_path": omit, "credential_id": tfString("app"), "credential": tfString("secret"),
		}), "federation_idp"},
		{"protocol without identity", merge(merge(barbican, keyed), map[string]tftypes.Value{
			"jwt_path": omit, "credential_id": tfString("app"), "credential": tfString("secret"),
			"federation_idp": omit, "project_id": omit, "federation_protocol": tfString("openid"),
		}), "federation_protocol"},
		{"project without identity", merge(merge(barbican, keyed), map[string]tftypes.Value{
			"jwt_path": omit, "credential_id": tfString("app"), "credential": tfString("secret"), "federation_idp": omit,
		}), "project_id"},
		{"identity, padded token file", merge(vault, map[string]tftypes.Value{"jwt_path": tfString(" /t")}), "jwt_path"},
		{"identity, empty role", merge(vault, map[string]tftypes.Value{"role": tfString("")}), "role"},
		{"ovh identity", map[string]tftypes.Value{
			"name": tfString("okms"), "kind": tfString("OvhKms"), "endpoint": tfString("https://eu-west-rbx.okms.ovh.net"),
			"kms_id": tfString("kms"), "jwt_path": tfString("/t"),
		}, "jwt_path"},
		{"git identity", map[string]tftypes.Value{
			"name": tfString("github"), "kind": tfString("Git"), "endpoint": tfString("https://github.com"), "jwt_path": tfString("/t"),
		}, "jwt_path"},
	} {
		var errs []string
		on := map[string]bool{}
		for _, d := range validateDiags(t, "cicada_provider", &providerResource{}, c.set, true) {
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
// (`encryption_key` null), and that the data source exposes the
// identity fields.
func TestWorkloadIdentityRoundTrip(t *testing.T) {
	str := types.StringValue
	jwt := "/var/run/secrets/kubernetes.io/serviceaccount/token"
	unknown := func(m providerResourceModel) providerResourceModel {
		m.Id, m.Serves, m.CreatedAt, m.UpdatedAt = types.StringUnknown(), types.ListUnknown(types.StringType),
			types.StringUnknown(), types.StringUnknown()
		m.CacheTtlSecs, m.PollIntervalSecs = types.Int64Unknown(), types.Int64Unknown()
		return m
	}
	vaultRecord := providerRecord("Vault", "vault", "https://vault.example.com")
	vaultRecord.JwtPath, vaultRecord.Role, vaultRecord.AuthMount = ptr(jwt), ptr("cicada"), ptr("auth/jwt")
	barbicanRecord := providerRecord("Barbican", "barbican", "https://keymanager.example.com")
	barbicanRecord.AuthEndpoint, barbicanRecord.JwtPath = ptr("https://keystone.example.com"), ptr(jwt)
	barbicanRecord.FederationIdp, barbicanRecord.FederationProtocol, barbicanRecord.ProjectId = ptr("keycloak"), ptr("oidc"), ptr("proj")
	cicadaRecord := providerRecord("Cicada", "remote", "https://cicada.example.com")
	cicadaRecord.JwtPath = ptr(jwt)
	records := map[string]client.Provider{"Vault": vaultRecord, "Barbican": barbicanRecord, "Cicada": cicadaRecord}
	fake, c := newFakeCore(t, map[string]fakeHandler{
		"/write/CreateProvider": func(params map[string]any) (int, any) {
			return http.StatusOK, records[params["kind"].(string)]
		},
	})
	r := &providerResource{baseResource{client: c}}

	vault := withIdentity(vaultProviderValue(nil), jwt)
	vault.AuthMount = str("auth/jwt")
	out, _, diags := runCreate(t, r, unknown(vault))
	if diags.HasError() {
		t.Fatal(diags)
	}
	body := fake.sent("/write/CreateProvider")
	if body["jwt_path"] != jwt || body["role"] != "cicada" || body["auth_mount"] != "auth/jwt" ||
		body["credential"] != nil || body["encryption_key"] != nil || body["token_path"] != nil || body["credential_id"] != nil {
		t.Errorf("vault create body %v", body)
	}
	if out.JwtPath != str(jwt) || out.Role != str("cicada") || !out.EncryptionKey.IsNull() || !out.Credential.IsNull() {
		t.Errorf("vault state %+v", out)
	}

	barbican := withIdentity(barbicanProviderValue(), jwt)
	barbican.FederationProtocol, barbican.ProjectId = str("oidc"), str("proj")
	out, _, diags = runCreate(t, r, unknown(barbican))
	if diags.HasError() {
		t.Fatal(diags)
	}
	body = fake.sent("/write/CreateProvider")
	if body["jwt_path"] != jwt || body["federation_idp"] != "keycloak" || body["federation_protocol"] != "oidc" ||
		body["project_id"] != "proj" || body["role"] != nil || body["credential"] != nil || body["encryption_key"] != nil ||
		body["credential_id"] != nil {
		t.Errorf("barbican create body %v", body)
	}
	if out.JwtPath != str(jwt) || out.ProjectId != str("proj") || !out.EncryptionKey.IsNull() || !out.CredentialId.IsNull() {
		t.Errorf("barbican state %+v", out)
	}

	cicada := withIdentity(cicadaProviderValue(nil, ""), jwt)
	out, _, diags = runCreate(t, r, unknown(cicada))
	if diags.HasError() {
		t.Fatal(diags)
	}
	body = fake.sent("/write/CreateProvider")
	if body["jwt_path"] != jwt || body["credential"] != nil || body["token_path"] != nil || body["credential_id"] != nil {
		t.Errorf("cicada create body %v", body)
	}
	if out.JwtPath != str(jwt) || !out.EncryptionKey.IsNull() || !out.TokenPath.IsNull() {
		t.Errorf("cicada state %+v", out)
	}

	// The data source.
	for kind, record := range records {
		_, c := newFakeCore(t, map[string]fakeHandler{"/read/GetProvider": respond(record)})
		state, diags := runDataSource(t, &providerDataSource{baseDataSource{client: c}}, map[string]tftypes.Value{"id": tfString("prov_1")})
		if diags.HasError() {
			t.Fatal(diags)
		}
		at := func(name string) types.String { return stringAt(t, state, name) }
		if at("jwt_path").ValueString() != jwt || !at("token_path").IsNull() || !at("credential_id").IsNull() {
			t.Errorf("%s data source %v", kind, at("jwt_path"))
		}
		switch kind {
		case "Vault":
			if at("role").ValueString() != "cicada" || !at("federation_idp").IsNull() {
				t.Errorf("vault data source %v %v", at("role"), at("federation_idp"))
			}
		case "Barbican":
			if at("federation_idp").ValueString() != "keycloak" || at("federation_protocol").ValueString() != "oidc" ||
				at("project_id").ValueString() != "proj" || !at("role").IsNull() {
				t.Errorf("barbican data source %v %v", at("federation_idp"), at("project_id"))
			}
		}
	}
}

// TestWorkloadIdentityDescriptions pins what the attribute descriptions
// say about the workload identity and the auth mount: the admin rule
// of `jwt_path` (a file on the Core host), the custody rule while keys
// live on the provider, the kinds refusing it, the two logins the
// mount serves, and the OvhKms service account on `credential_id` /
// `auth_endpoint`.
func TestWorkloadIdentityDescriptions(t *testing.T) {
	for _, c := range []struct {
		r          resource.Resource
		attr, says string
	}{
		{&providerResource{}, "jwt_path", "Setting or changing it needs an **admin** key"},
		{&providerResource{}, "jwt_path", "cannot be combined with the inline credential parts (`credential`, `certificate`, `certificate_key`, or their twins), the credential file paths, `encryption_key` or `credential_id`"},
		{&providerResource{}, "jwt_path", "Refused for `OvhKms` and `Git`"},
		{&providerResource{}, "jwt_path", "Changing it needs `encryption_key:custody` on the encryption keys living on the provider"},
		{&providerResource{}, "auth_mount", "AppRole login (with `credential_id`) or the JWT login (with `jwt_path`)"},
		{&providerResource{}, "auth_mount", "`auth/approle` for AppRole, `auth/kubernetes` for a JWT"},
		{&providerResource{}, "role", "`Vault` kind only, with `jwt_path`"},
		{&providerResource{}, "role", "`encryption_key:custody` on the encryption keys living on the provider"},
		{&providerResource{}, "federation_protocol", "Unset, `openid`"},
		{&providerResource{}, "credential_id", "`OvhKms` kind (optional): the OAuth2 client id of a service account"},
		{&providerResource{}, "auth_endpoint", "`https://www.ovh.com/auth/oauth2/token`"},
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
