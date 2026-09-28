package provider

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework-validators/setvalidator"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/providerserver"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
)

// A signing key pair (X25519, `openssl genpkey -algorithm X25519`) as
// a `Cicada` provider credential takes it: the private key as base64
// PKCS#8 der or PEM, next to its public key's forms, which Core
// refuses as a credential.
const (
	testSigningKey    = "MC4CAQAwBQYDK2VuBCIEIHiKozYUfIJZLjktdb8oFGLWWSuMqDr64Tou7wM4FZ58"
	testSigningKeyPem = "-----BEGIN PRIVATE KEY-----\n" + testSigningKey + "\n-----END PRIVATE KEY-----\n"
	testPublicKey     = "MCowBQYDK2VuAyEA7iGTq9YKZ/6+/SUBMX59qy16Zz16P2hJH9QuMzcpRz8="
	testPublicKeyPem  = "-----BEGIN PUBLIC KEY-----\n" + testPublicKey + "\n-----END PUBLIC KEY-----\n"
)

// validateCase is one ValidateConfig run: the configured attributes
// (every other one omitted, null as Terraform hands it over — schema
// defaults do not apply yet) and whether the config must be accepted.
type validateCase struct {
	name string
	set  map[string]tftypes.Value
	ok   bool
}

// runValidateConfig checks r's ValidateConfig against each case.
func runValidateConfig(t *testing.T, r resource.ResourceWithValidateConfig, cases []validateCase) {
	t.Helper()
	s := resourceSchemaOf(t, r)
	for _, c := range cases {
		var res resource.ValidateConfigResponse
		r.ValidateConfig(context.Background(), resource.ValidateConfigRequest{Config: configOf(t, s, c.set)}, &res)
		if res.Diagnostics.HasError() == c.ok {
			t.Errorf("%s: diagnostics = %v, want ok = %v", c.name, res.Diagnostics, c.ok)
		}
	}
}

// merge copies base and applies the overrides (a nil value drops the
// attribute, back to omitted).
func merge(base map[string]tftypes.Value, overrides map[string]tftypes.Value) map[string]tftypes.Value {
	out := make(map[string]tftypes.Value, len(base)+len(overrides))
	for k, v := range base {
		out[k] = v
	}
	for k, v := range overrides {
		if v.Type() == nil {
			delete(out, k)
		} else {
			out[k] = v
		}
	}
	return out
}

// omit is merge's "drop the attribute" value.
var omit = tftypes.Value{}

// TestTrustedIssuerValidateConfig checks the key source rules at plan
// time, on a config that omits the defaulted `keys_source`: the
// default (Discovery) must be what the check assumes, so the shipped
// example (no `keys_source`, no `keys`) validates.
func TestTrustedIssuerValidateConfig(t *testing.T) {
	base := map[string]tftypes.Value{
		"name":       tfString("CI"),
		"issuer_url": tfString("https://token.actions.githubusercontent.com"),
		"audiences":  tfStringSet("https://cicada.example.com"),
	}
	runValidateConfig(t, &trustedIssuerResource{}, []validateCase{
		{"keys_source omitted (Discovery)", base, true},
		{"keys with keys_source omitted", merge(base, map[string]tftypes.Value{"keys": tfString("https://x/jwks")}), false},
		{"explicit Discovery", merge(base, map[string]tftypes.Value{"keys_source": tfString("Discovery")}), true},
		{"JwksUri without keys", merge(base, map[string]tftypes.Value{"keys_source": tfString("JwksUri")}), false},
		{"JwksUri with keys", merge(base, map[string]tftypes.Value{"keys_source": tfString("JwksUri"), "keys": tfString("https://x/jwks")}), true},
		{"Static with empty keys", merge(base, map[string]tftypes.Value{"keys_source": tfString("Static"), "keys": tfString("")}), false},
		{"unknown keys_source", merge(base, map[string]tftypes.Value{"keys_source": tfUnknownString(), "keys": tfString("x")}), true},
	})
}

// TestLoginProviderValidateConfig checks the kind-dependent rules at
// plan time, on configs that omit the defaulted attributes: an
// omitted `enabled` is the default `true`, so an OAuth provider
// without a secret is refused at plan time, not first at apply.
func TestLoginProviderValidateConfig(t *testing.T) {
	github := map[string]tftypes.Value{
		"name":          tfString("GitHub"),
		"kind":          tfString("Github"),
		"client_id":     tfString("client"),
		"client_secret": tfString("secret"),
	}
	oidc := map[string]tftypes.Value{
		"name":         tfString("SSO"),
		"kind":         tfString("Oidc"),
		"client_id":    tfString("client"),
		"provider_url": tfString("https://sso.example.com"),
	}
	runValidateConfig(t, &loginProviderResource{}, []validateCase{
		{"github minimal", github, true},
		{"github without secret, enabled omitted", merge(github, map[string]tftypes.Value{"client_secret": omit}), false},
		{"github without secret, enabled", merge(github, map[string]tftypes.Value{"client_secret": omit, "enabled": tfBool(true)}), false},
		{"github without secret, disabled", merge(github, map[string]tftypes.Value{"client_secret": omit, "enabled": tfBool(false)}), true},
		{"github with an unknown secret", merge(github, map[string]tftypes.Value{"client_secret": tfUnknownString()}), true},
		{"github with oidc config", merge(github, map[string]tftypes.Value{"groups_claim": tfString("groups")}), false},
		{"github token exchange", merge(github, map[string]tftypes.Value{"token_exchange_enabled": tfBool(true)}), false},
		{"oidc without secret (PKCE)", oidc, true},
		{"oidc without provider_url", merge(oidc, map[string]tftypes.Value{"provider_url": omit}), false},
		{"oidc with an unknown provider_url", merge(oidc, map[string]tftypes.Value{"provider_url": tfUnknownString()}), true},
		{"unknown kind", merge(github, map[string]tftypes.Value{"kind": tfUnknownString(), "client_secret": omit}), true},
	})
}

// TestSecretProviderValidateConfig checks the kind-dependent rules on
// minimal configs.
func TestSecretProviderValidateConfig(t *testing.T) {
	vault := map[string]tftypes.Value{
		"name":       tfString("vault"),
		"kind":       tfString("Vault"),
		"endpoint":   tfString("https://vault.example.com:8200"),
		"token_path": tfString("/etc/cicada/vault-token"),
	}
	barbican := map[string]tftypes.Value{
		"name":          tfString("barbican"),
		"kind":          tfString("Barbican"),
		"endpoint":      tfString("https://keymanager.example.com:9311"),
		"auth_endpoint": tfString("https://keystone.example.com:5000"),
		"credential_id": tfString("0b5e7f2e-0000-0000-0000-000000000000"),
		"credential":    tfString("secret"),
	}
	cicada := map[string]tftypes.Value{
		"name":          tfString("remote"),
		"kind":          tfString("Cicada"),
		"endpoint":      tfString("https://cicada.example.com"),
		"credential_id": tfString("K_remote_key_K"),
		"credential":    tfString("S_remote_secret_S"),
	}
	// signing is cicada in signing key mode, with credential.
	signing := func(credential tftypes.Value) map[string]tftypes.Value {
		return merge(cicada, map[string]tftypes.Value{"credential_id": omit, "credential": credential})
	}
	runValidateConfig(t, &secretProviderResource{}, []validateCase{
		{"vault minimal", vault, true},
		{"vault approle", merge(vault, map[string]tftypes.Value{"credential_id": tfString("role")}), true},
		{"vault with auth_endpoint", merge(vault, map[string]tftypes.Value{"auth_endpoint": tfString("https://keystone")}), false},
		{"barbican minimal", barbican, true},
		{"barbican without auth_endpoint", merge(barbican, map[string]tftypes.Value{"auth_endpoint": omit}), false},
		{"barbican without credential_id", merge(barbican, map[string]tftypes.Value{"credential_id": omit}), false},
		{"cicada api key", cicada, true},
		{"cicada api key file", merge(cicada, map[string]tftypes.Value{"credential": omit, "token_path": tfString("/etc/cicada/remote-secret")}), true},
		{"cicada signing key", signing(tfString(testSigningKey)), true},
		{"cicada signing key pem", signing(tfString(testSigningKeyPem)), true},
		{"cicada signing key one line pem", signing(tfString(strings.ReplaceAll(testSigningKeyPem, "\n", ""))), true},
		{"cicada signing key file", merge(signing(omit), map[string]tftypes.Value{"token_path": tfString("/etc/cicada/remote.key")}), true},
		{"cicada over http", merge(cicada, map[string]tftypes.Value{"endpoint": tfString("http://cicada.internal:9120")}), true},
		{"cicada behind a path prefix", merge(cicada, map[string]tftypes.Value{"endpoint": tfString("https://example.com/cicada")}), true},
		{"cicada unknown credential", merge(cicada, map[string]tftypes.Value{"credential": tfUnknownString()}), true},
		{"cicada unknown credential_id", merge(cicada, map[string]tftypes.Value{"credential_id": tfUnknownString()}), true},
		{"cicada unknown endpoint", merge(cicada, map[string]tftypes.Value{"endpoint": tfUnknownString()}), true},
		{"cicada with auth_endpoint", merge(cicada, map[string]tftypes.Value{"auth_endpoint": tfString("https://keystone")}), false},
		{"cicada vault role id", merge(cicada, map[string]tftypes.Value{"credential_id": tfString("role")}), false},
		{"cicada combined key and secret", merge(cicada, map[string]tftypes.Value{"credential": tfString("K_remote_key_K:S_remote_secret_S")}), false},
		{"cicada key id as the secret", merge(cicada, map[string]tftypes.Value{"credential": tfString("K_remote_key_K")}), false},
		{"cicada signing key with a key id", merge(cicada, map[string]tftypes.Value{"credential": tfString(testSigningKey)}), false},
		{"cicada api secret without a key id", signing(tfString("S_remote_secret_S")), false},
		{"cicada public key pem", signing(tfString(testPublicKeyPem)), false},
		{"cicada public key spki", signing(tfString(testPublicKey)), false},
		{"cicada raw key", signing(tfString("0123456789abcdef0123456789abcdef")), false},
		{"cicada ec key", signing(tfString("-----BEGIN EC PRIVATE KEY-----\nMHcCAQEEIIrYSSNQFaA2Hwf1duRSxKtLYX5CB04fSeQ6tF1aY/PuoAoGCCqGSM49\n-----END EC PRIVATE KEY-----")), false},
		{"cicada file endpoint", merge(cicada, map[string]tftypes.Value{"endpoint": tfString("file:///srv/cicada")}), false},
		{"cicada local endpoint", merge(cicada, map[string]tftypes.Value{"endpoint": tfString("/srv/cicada")}), false},
		{"cicada endpoint with a query", merge(cicada, map[string]tftypes.Value{"endpoint": tfString("https://cicada.example.com/?x=1")}), false},
		{"cicada endpoint with a fragment", merge(cicada, map[string]tftypes.Value{"endpoint": tfString("https://cicada.example.com/#f")}), false},
		{"cicada endpoint with userinfo", merge(cicada, map[string]tftypes.Value{"endpoint": tfString("https://user:pass@cicada.example.com")}), false},
		{"cicada endpoint without a host", merge(cicada, map[string]tftypes.Value{"endpoint": tfString("https://")}), false},
	})
}

// TestCicadaSecretProviderHttpWarning checks a `Cicada` secret provider
// over plain http plans with a warning (not an error), and https or
// another kind over http without one.
func TestCicadaSecretProviderHttpWarning(t *testing.T) {
	r := &secretProviderResource{}
	s := resourceSchemaOf(t, r)
	base := map[string]tftypes.Value{
		"name":          tfString("remote"),
		"kind":          tfString("Cicada"),
		"endpoint":      tfString("HTTP://cicada.internal:9120"),
		"credential_id": tfString("K_remote_key_K"),
		"credential":    tfString("S_remote_secret_S"),
	}
	for _, c := range []struct {
		name string
		set  map[string]tftypes.Value
		warn bool
	}{
		{"cicada over http", base, true},
		{"cicada over https", merge(base, map[string]tftypes.Value{"endpoint": tfString("https://cicada.example.com")}), false},
		{"vault over http", merge(base, map[string]tftypes.Value{"kind": tfString("Vault"), "credential_id": omit}), false},
	} {
		var res resource.ValidateConfigResponse
		r.ValidateConfig(context.Background(), resource.ValidateConfigRequest{Config: configOf(t, s, c.set)}, &res)
		if res.Diagnostics.HasError() || (res.Diagnostics.WarningsCount() > 0) != c.warn {
			t.Errorf("%s: diagnostics = %v, want warning = %v", c.name, res.Diagnostics, c.warn)
		}
	}
}

// TestCicadaFilesystemProviderHttpWarning checks a `Cicada` filesystem
// provider over plain http plans with a warning (not an error), and
// https or a `Git` provider over http without one.
func TestCicadaFilesystemProviderHttpWarning(t *testing.T) {
	r := &filesystemProviderResource{}
	s := resourceSchemaOf(t, r)
	base := map[string]tftypes.Value{
		"name":       tfString("remote"),
		"kind":       tfString("Cicada"),
		"endpoint":   tfString("HTTP://cicada.internal:9120"),
		"token_path": tfString("/etc/cicada/remote.key"),
	}
	for _, c := range []struct {
		name string
		set  map[string]tftypes.Value
		warn bool
	}{
		{"cicada over http", base, true},
		{"cicada over https", merge(base, map[string]tftypes.Value{"endpoint": tfString("https://cicada.example.com")}), false},
		{"cicada unknown endpoint", merge(base, map[string]tftypes.Value{"endpoint": tfUnknownString()}), false},
		{"git over http", merge(base, map[string]tftypes.Value{"kind": tfString("Git"), "token_path": omit}), false},
		{"git over http, kind omitted", merge(base, map[string]tftypes.Value{"kind": omit, "token_path": omit}), false},
	} {
		var res resource.ValidateConfigResponse
		r.ValidateConfig(context.Background(), resource.ValidateConfigRequest{Config: configOf(t, s, c.set)}, &res)
		if res.Diagnostics.HasError() || (res.Diagnostics.WarningsCount() > 0) != c.warn {
			t.Errorf("%s: diagnostics = %v, want warning = %v", c.name, res.Diagnostics, c.warn)
		}
	}
}

// TestFilesystemProviderValidateConfig checks the kind-dependent rules
// on minimal configs: an omitted `kind` is the `Git` default, and only
// `Cicada` providers take a `credential_id`, need a credential and an
// http(s) endpoint naming a host.
func TestFilesystemProviderValidateConfig(t *testing.T) {
	git := map[string]tftypes.Value{
		"name":     tfString("github"),
		"endpoint": tfString("https://github.com"),
	}
	cicada := map[string]tftypes.Value{
		"name":       tfString("remote"),
		"kind":       tfString("Cicada"),
		"endpoint":   tfString("https://cicada.example.com"),
		"token_path": tfString("/etc/cicada/remote.key"),
	}
	apiKey := merge(cicada, map[string]tftypes.Value{
		"token_path": omit, "credential_id": tfString("K_remote_key_K"), "credential": tfString("S_remote_secret_S"),
	})
	runValidateConfig(t, &filesystemProviderResource{}, []validateCase{
		{"git minimal, kind omitted", git, true},
		{"git with a token", merge(git, map[string]tftypes.Value{"credential": tfString("ghp_1")}), true},
		{"git local endpoint", merge(git, map[string]tftypes.Value{"endpoint": tfString("/srv/git")}), true},
		{"git with credential_id, kind omitted", merge(git, map[string]tftypes.Value{"credential_id": tfString("K_remote_key_K")}), false},
		{"git with credential_id", merge(git, map[string]tftypes.Value{"kind": tfString("Git"), "credential_id": tfString("K_remote_key_K")}), false},
		{"git with an unknown credential_id", merge(git, map[string]tftypes.Value{"credential_id": tfUnknownString()}), true},
		{"cicada signing key file", cicada, true},
		{"cicada api key file", merge(cicada, map[string]tftypes.Value{"credential_id": tfString("K_remote_key_K")}), true},
		{"cicada api key", apiKey, true},
		{"cicada signing key", merge(cicada, map[string]tftypes.Value{"token_path": omit, "credential": tfString(testSigningKeyPem)}), true},
		{"cicada unknown credential", merge(cicada, map[string]tftypes.Value{"token_path": omit, "credential": tfUnknownString()}), true},
		{"cicada unknown token_path", merge(cicada, map[string]tftypes.Value{"token_path": tfUnknownString()}), true},
		{"cicada without a credential", merge(cicada, map[string]tftypes.Value{"token_path": omit}), false},
		{"cicada over http", merge(cicada, map[string]tftypes.Value{"endpoint": tfString("http://cicada.internal:9120")}), true},
		{"cicada over uppercase http", merge(cicada, map[string]tftypes.Value{"endpoint": tfString("HTTP://cicada.internal:9120")}), true},
		{"cicada unknown endpoint", merge(cicada, map[string]tftypes.Value{"endpoint": tfUnknownString()}), true},
		{"cicada ftp endpoint", merge(cicada, map[string]tftypes.Value{"endpoint": tfString("ftp://cicada.internal")}), false},
		{"cicada endpoint with userinfo", merge(cicada, map[string]tftypes.Value{"endpoint": tfString("http://user:pass@cicada.internal:9120")}), false},
		{"cicada endpoint with a query", merge(cicada, map[string]tftypes.Value{"endpoint": tfString("http://cicada.internal:9120?x=1")}), false},
		{"cicada local endpoint", merge(cicada, map[string]tftypes.Value{"endpoint": tfString("/srv/cicada")}), false},
		{"cicada file endpoint", merge(cicada, map[string]tftypes.Value{"endpoint": tfString("file:///srv/cicada")}), false},
		{"cicada bad key id", merge(apiKey, map[string]tftypes.Value{"credential_id": tfString("role")}), false},
		{"cicada api secret without a key id", merge(apiKey, map[string]tftypes.Value{"credential_id": omit}), false},
		{"unknown kind", merge(git, map[string]tftypes.Value{"kind": tfUnknownString(), "credential_id": tfString("x")}), true},
	})
}

// TestCicadaAuthNeverEchoesTheCredential checks every refusal of a
// `Cicada` credential (a sensitive attribute) names the problem
// without repeating the value.
func TestCicadaAuthNeverEchoesTheCredential(t *testing.T) {
	cases := []struct {
		credentialId types.String
		credential   string
	}{
		{types.StringValue("K_remote_key_K"), "K_remote_key_K:S_hunter2secret_S"},
		{types.StringValue("K_remote_key_K"), "hunter2-not-a-secret"},
		{types.StringValue("K_remote_key_K"), testSigningKey},
		{types.StringNull(), "S_hunter2secret_S"},
		{types.StringNull(), "hunter2hunter2"},
		{types.StringNull(), testPublicKey},
		{types.StringNull(), testPublicKeyPem},
		{types.StringNull(), "-----BEGIN RSA PRIVATE KEY-----hunter2-----END RSA PRIVATE KEY-----"},
	}
	for _, c := range cases {
		var diags diag.Diagnostics
		validateCicadaAuth(c.credentialId, types.StringValue(c.credential), &diags)
		if !diags.HasError() {
			t.Errorf("%q (credential_id %v) accepted", c.credential, c.credentialId)
		}
		for _, d := range diags {
			for _, text := range []string{d.Summary(), d.Detail()} {
				if strings.Contains(text, c.credential) || strings.Contains(text, "hunter2") {
					t.Errorf("the refusal of %q repeats it: %s", c.credential, text)
				}
			}
		}
	}
}

// TestFilesystemSourceEnvironments runs the framework's config
// validation of `source_environments`: non-empty entries without
// surrounding slashes / whitespace, unique, at most 32, and only on a
// provider sourced filesystem without `git_ref` — while an empty list
// (the raw default) is accepted anywhere.
func TestFilesystemSourceEnvironments(t *testing.T) {
	ctx := context.Background()
	typ := resourceSchemaOf(t, &filesystemResource{}).Type().TerraformType(ctx)
	server := providerserver.NewProtocol6(New("test")())()
	source := map[string]tftypes.Value{
		"name":                tfString("mirror"),
		"filesystem_provider": tfString("fsprov_1"),
		"repo":                tfString("fs_1"),
	}
	many := make([]string, maxSourceEnvironments+1)
	for i := range many {
		many[i] = fmt.Sprintf("env_%d", i)
	}
	cases := []struct {
		name string
		set  map[string]tftypes.Value
		ok   bool
	}{
		{"raw (omitted)", source, true},
		{"rendered", merge(source, map[string]tftypes.Value{"source_environments": tfStringList("env_01j9zq3v6sk2m8f4d0c7b5a3e1", "app/prod")}), true},
		{"at most 32", merge(source, map[string]tftypes.Value{"source_environments": tfStringList(many[:maxSourceEnvironments]...)}), true},
		{"unknown", merge(source, map[string]tftypes.Value{"source_environments": tftypes.NewValue(tftypes.List{ElementType: tftypes.String}, tftypes.UnknownValue)}), true},
		{"empty on a local filesystem", map[string]tftypes.Value{"name": tfString("local"), "source_environments": tfStringList()}, true},
		{"empty with git_ref", merge(source, map[string]tftypes.Value{"git_ref": tfString("main"), "source_environments": tfStringList()}), true},
		{"on a local filesystem", map[string]tftypes.Value{"name": tfString("local"), "source_environments": tfStringList("app/prod")}, false},
		{"with git_ref", merge(source, map[string]tftypes.Value{"git_ref": tfString("main"), "source_environments": tfStringList("app/prod")}), false},
		{"listed twice", merge(source, map[string]tftypes.Value{"source_environments": tfStringList("app/prod", "app/prod")}), false},
		{"more than 32", merge(source, map[string]tftypes.Value{"source_environments": tfStringList(many...)}), false},
		{"leading slash", merge(source, map[string]tftypes.Value{"source_environments": tfStringList("/app/prod")}), false},
		{"trailing slash", merge(source, map[string]tftypes.Value{"source_environments": tfStringList("app/prod/")}), false},
		{"padded", merge(source, map[string]tftypes.Value{"source_environments": tfStringList(" app")}), false},
		{"empty entry", merge(source, map[string]tftypes.Value{"source_environments": tfStringList("")}), false},
	}
	for _, c := range cases {
		config, err := tfprotov6.NewDynamicValue(typ, rawObject(t, typ, c.set))
		if err != nil {
			t.Fatal(err)
		}
		res, err := server.ValidateResourceConfig(ctx, &tfprotov6.ValidateResourceConfigRequest{
			TypeName: "cicada_filesystem",
			Config:   &config,
		})
		if err != nil {
			t.Fatal(err)
		}
		failed := false
		for _, d := range res.Diagnostics {
			failed = failed || d.Severity == tfprotov6.DiagnosticSeverityError
		}
		if failed == c.ok {
			for _, d := range res.Diagnostics {
				t.Logf("%s: %s: %s", c.name, d.Summary, d.Detail)
			}
			t.Errorf("%s: failed = %v, want ok = %v", c.name, failed, c.ok)
		}
	}
}

// TestKeyProviderValidateConfig checks the credential / bootstrap key
// pairing and the kind-dependent rules on minimal configs: a `Cicada`
// provider takes no `kms_id` / `auth_endpoint` / certificates, and its
// endpoint and credential pair are checked like a `Cicada` secret
// provider's.
func TestKeyProviderValidateConfig(t *testing.T) {
	vault := map[string]tftypes.Value{
		"name":           tfString("vault"),
		"kind":           tfString("Vault"),
		"endpoint":       tfString("https://vault.example.com:8200"),
		"credential":     tfString("token"),
		"encryption_key": tfString("enckey_1"),
	}
	ovh := map[string]tftypes.Value{
		"name":       tfString("ovh"),
		"kind":       tfString("OvhKms"),
		"endpoint":   tfString("https://eu-west-rbx.okms.ovh.net"),
		"kms_id":     tfString("0b5e7f2e-0000-0000-0000-000000000000"),
		"token_path": tfString("/etc/cicada/okms-token"),
	}
	cicada := map[string]tftypes.Value{
		"name":           tfString("remote"),
		"kind":           tfString("Cicada"),
		"endpoint":       tfString("https://cicada.example.com"),
		"credential_id":  tfString("K_remote_key_K"),
		"credential":     tfString("S_remote_secret_S"),
		"encryption_key": tfString("enckey_1"),
	}
	// signing is cicada in signing key mode, with credential.
	signing := func(credential tftypes.Value) map[string]tftypes.Value {
		return merge(cicada, map[string]tftypes.Value{"credential_id": omit, "credential": credential})
	}
	runValidateConfig(t, &keyProviderResource{}, []validateCase{
		{"vault inline", vault, true},
		{"vault from a file", merge(vault, map[string]tftypes.Value{"credential": omit, "encryption_key": omit, "token_path": tfString("/etc/cicada/vault-token")}), true},
		{"no credential", merge(vault, map[string]tftypes.Value{"credential": omit, "encryption_key": omit}), false},
		{"inline without a bootstrap key", merge(vault, map[string]tftypes.Value{"encryption_key": omit}), false},
		{"bootstrap key without inline credential", merge(vault, map[string]tftypes.Value{"credential": omit, "token_path": tfString("/x")}), false},
		{"vault with kms_id", merge(vault, map[string]tftypes.Value{"kms_id": tfString("x")}), false},
		{"ovh minimal", ovh, true},
		{"ovh without kms_id", merge(ovh, map[string]tftypes.Value{"kms_id": omit}), false},
		{"ovh with credential_id", merge(ovh, map[string]tftypes.Value{"credential_id": tfString("x")}), false},
		{"cicada api key", cicada, true},
		{"cicada api key file", merge(cicada, map[string]tftypes.Value{"credential": omit, "encryption_key": omit, "token_path": tfString("/etc/cicada/remote-secret")}), true},
		{"cicada signing key", signing(tfString(testSigningKey)), true},
		{"cicada signing key pem", signing(tfString(testSigningKeyPem)), true},
		{"cicada signing key file", merge(signing(omit), map[string]tftypes.Value{"encryption_key": omit, "token_path": tfString("/etc/cicada/remote.key")}), true},
		{"cicada over http", merge(cicada, map[string]tftypes.Value{"endpoint": tfString("http://cicada.internal:9120")}), true},
		{"cicada without a credential", merge(cicada, map[string]tftypes.Value{"credential": omit, "encryption_key": omit}), false},
		{"cicada with kms_id", merge(cicada, map[string]tftypes.Value{"kms_id": tfString("x")}), false},
		{"cicada with auth_endpoint", merge(cicada, map[string]tftypes.Value{"auth_endpoint": tfString("https://keystone")}), false},
		{"cicada with a certificate", merge(cicada, map[string]tftypes.Value{"certificate": tfString("-----BEGIN CERTIFICATE-----")}), false},
		{"cicada with a certificate path", merge(cicada, map[string]tftypes.Value{"credential": omit, "encryption_key": omit, "token_path": tfString("/x"), "certificate_path": tfString("/x.pem")}), false},
		{"cicada bad key id", merge(cicada, map[string]tftypes.Value{"credential_id": tfString("role")}), false},
		{"cicada key id as the secret", merge(cicada, map[string]tftypes.Value{"credential": tfString("K_remote_key_K")}), false},
		{"cicada api secret without a key id", signing(tfString("S_remote_secret_S")), false},
		{"cicada public key pem", signing(tfString(testPublicKeyPem)), false},
		{"cicada local endpoint", merge(cicada, map[string]tftypes.Value{"endpoint": tfString("/srv/cicada")}), false},
		{"cicada endpoint with userinfo", merge(cicada, map[string]tftypes.Value{"endpoint": tfString("https://user:pass@cicada.example.com")}), false},
		{"cicada endpoint with a query", merge(cicada, map[string]tftypes.Value{"endpoint": tfString("https://cicada.example.com/?x=1")}), false},
		{"cicada unknown credential", merge(cicada, map[string]tftypes.Value{"credential": tfUnknownString()}), true},
		{"cicada unknown credential_id", merge(cicada, map[string]tftypes.Value{"credential_id": tfUnknownString()}), true},
		{"cicada unknown endpoint", merge(cicada, map[string]tftypes.Value{"endpoint": tfUnknownString()}), true},
	})
}

// TestCicadaKeyProviderHttpWarning checks a `Cicada` key provider over
// plain http plans with a warning (not an error), and https or another
// kind over http without one.
func TestCicadaKeyProviderHttpWarning(t *testing.T) {
	r := &keyProviderResource{}
	s := resourceSchemaOf(t, r)
	base := map[string]tftypes.Value{
		"name":           tfString("remote"),
		"kind":           tfString("Cicada"),
		"endpoint":       tfString("HTTP://cicada.internal:9120"),
		"credential_id":  tfString("K_remote_key_K"),
		"credential":     tfString("S_remote_secret_S"),
		"encryption_key": tfString("enckey_1"),
	}
	for _, c := range []struct {
		name string
		set  map[string]tftypes.Value
		warn bool
	}{
		{"cicada over http", base, true},
		{"cicada over https", merge(base, map[string]tftypes.Value{"endpoint": tfString("https://cicada.example.com")}), false},
		{"cicada unknown endpoint", merge(base, map[string]tftypes.Value{"endpoint": tfUnknownString()}), false},
		{"vault over http", merge(base, map[string]tftypes.Value{"kind": tfString("Vault"), "credential_id": omit}), false},
	} {
		var res resource.ValidateConfigResponse
		r.ValidateConfig(context.Background(), resource.ValidateConfigRequest{Config: configOf(t, s, c.set)}, &res)
		if res.Diagnostics.HasError() || (res.Diagnostics.WarningsCount() > 0) != c.warn {
			t.Errorf("%s: diagnostics = %v, want warning = %v", c.name, res.Diagnostics, c.warn)
		}
	}
}

// TestNormalizedValueValidators checks the validators guarding the
// attributes Core normalizes (trims, strips a trailing slash) or
// resolves to another spelling (an environment path to its id): a
// value it would change must fail at plan time, or the applied state
// would not match the plan ("inconsistent result after apply", then a
// replacement on every apply).
func TestNormalizedValueValidators(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name      string
		validator validator.String
		value     string
		ok        bool
	}{
		{"endpoint", noSurroundingSpaceOrTrailingSlash, "https://github.com", true},
		{"endpoint with a port", noSurroundingSpaceOrTrailingSlash, "https://git.example.com:8443", true},
		{"endpoint with a trailing slash", noSurroundingSpaceOrTrailingSlash, "https://github.com/", false},
		{"endpoint with two trailing slashes", noSurroundingSpaceOrTrailingSlash, "https://github.com//", false},
		{"endpoint with a trailing space", noSurroundingSpaceOrTrailingSlash, "https://github.com ", false},
		{"endpoint slash only", noSurroundingSpaceOrTrailingSlash, "/", false},
		{"empty endpoint", noSurroundingSpaceOrTrailingSlash, "", false},
		{"id", noSurroundingSpace, "role-id", true},
		{"id with a newline (file())", noSurroundingSpace, "role-id\n", false},
		{"empty id", noSurroundingSpace, "", false},
		{"empty path", emptyOrNoSurroundingSpace, "", true},
		{"path", emptyOrNoSurroundingSpace, "secret/app", true},
		{"padded path", emptyOrNoSurroundingSpace, " secret/app", false},
		{"environment id", environmentId, "env_01j9zq3v6sk2m8f4d0c7b5a3e1", true},
		{"environment path", environmentId, "app/prod", false},
		{"environment root name", environmentId, "app", false},
		{"padded environment id", environmentId, "env_01j9 ", false},
	}
	for _, c := range cases {
		var res validator.StringResponse
		c.validator.ValidateString(ctx, validator.StringRequest{
			Path:        path.Root("attr"),
			ConfigValue: types.StringValue(c.value),
		}, &res)
		if res.Diagnostics.HasError() == c.ok {
			t.Errorf("%s (%q): diagnostics = %v, want ok = %v", c.name, c.value, res.Diagnostics, c.ok)
		}
	}
	// References still plan: an unknown value is validated once known.
	var res validator.StringResponse
	environmentId.ValidateString(ctx, validator.StringRequest{Path: path.Root("parent"), ConfigValue: types.StringUnknown()}, &res)
	if res.Diagnostics.HasError() {
		t.Errorf("unknown environment id refused: %v", res.Diagnostics)
	}
}

// TestNormalizedAttributesAreGuarded checks the attributes Core trims
// (or resolves to another spelling) carry the guard for exactly that
// normalization, so the validators above actually run on them: an
// attribute keeping some other validator (eg. AlsoRequires) or a
// weaker guard (a filesystem provider endpoint without the trailing
// slash check) fails.
func TestNormalizedAttributesAreGuarded(t *testing.T) {
	ctx := context.Background()
	space, emptyOk, endpoint, envId := noSurroundingSpace, emptyOrNoSurroundingSpace, noSurroundingSpaceOrTrailingSlash, environmentId
	guarded := map[resource.Resource]map[string]validator.String{
		&secretProviderResource{}: {"endpoint": space, "auth_endpoint": space, "credential_id": space, "token_path": space},
		&keyProviderResource{}: {
			"endpoint": space, "auth_endpoint": space, "kms_id": space, "credential_id": space,
			"token_path": space, "certificate_path": space, "certificate_key_path": space,
		},
		&filesystemProviderResource{}: {"endpoint": endpoint, "credential_id": space, "token_path": space},
		&encryptionKeyResource{}:      {"path": space, "key_id": space},
		&secretMappingResource{}:      {"environment": envId, "path": emptyOk, "field": space},
		&filesystemResource{}:         {"name": space},
		&nodeResource{}:               {"name": space},
		&secretResource{}:             {"name": space, "environment": envId},
		&environmentResource{}:        {"name": space, "parent": envId},
	}
	for r, attrs := range guarded {
		s := resourceSchemaOf(t, r)
		for name, want := range attrs {
			attr, ok := s.Attributes[name]
			if !ok {
				t.Errorf("%T: no attribute %s", r, name)
				continue
			}
			sa, ok := attr.(interface{ StringValidators() []validator.String })
			if !ok || !hasValidator(ctx, sa.StringValidators(), want) {
				t.Errorf("%T.%s: not guarded by %q", r, name, want.Description(ctx))
			}
		}
	}

	// A set of environment ids guards each element.
	want := setvalidator.ValueStringsAre(environmentId)
	attr := resourceSchemaOf(t, &policyResource{}).Attributes["environments"]
	sa, ok := attr.(interface{ SetValidators() []validator.Set })
	if !ok || !hasValidator(ctx, sa.SetValidators(), want) {
		t.Errorf("policy environments: not guarded by %q", want.Description(ctx))
	}
}

// hasValidator reports whether validators hold one describing itself
// as want does (validators are not comparable, their descriptions
// are).
func hasValidator[V validator.Describer](ctx context.Context, validators []V, want V) bool {
	for _, v := range validators {
		if v.Description(ctx) == want.Description(ctx) {
			return true
		}
	}
	return false
}

// TestBoundedIntegersAreGuarded runs the schema's own validators of the
// integer attributes Core bounds, so an out of range value fails at
// plan time instead of mid-apply (400): the filesystem provider poll
// interval (0 = manual only, up to 100 years, past which the poller's
// interval arithmetic overflows) and the values Core stores as signed
// 64 bit integers (never negative).
func TestBoundedIntegersAreGuarded(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		r     resource.Resource
		attr  string
		value int64
		ok    bool
	}{
		{&filesystemProviderResource{}, "poll_interval_secs", 0, true},
		{&filesystemProviderResource{}, "poll_interval_secs", 300, true},
		{&filesystemProviderResource{}, "poll_interval_secs", 3153600000, true},
		{&filesystemProviderResource{}, "poll_interval_secs", 3153600001, false},
		{&filesystemProviderResource{}, "poll_interval_secs", 210000000000, false},
		{&filesystemProviderResource{}, "poll_interval_secs", -1, false},
		{&secretProviderResource{}, "cache_ttl_secs", 0, true},
		{&secretProviderResource{}, "cache_ttl_secs", 9223372036854775807, true},
		{&secretProviderResource{}, "cache_ttl_secs", -1, false},
		{&secretMappingResource{}, "position", 0, true},
		{&secretMappingResource{}, "position", 9223372036854775807, true},
		{&secretMappingResource{}, "position", -1, false},
	}
	for _, c := range cases {
		attr, ok := resourceSchemaOf(t, c.r).Attributes[c.attr]
		if !ok {
			t.Fatalf("%T: no attribute %s", c.r, c.attr)
		}
		ia, ok := attr.(interface{ Int64Validators() []validator.Int64 })
		if !ok {
			t.Fatalf("%T.%s: not an int64 attribute", c.r, c.attr)
		}
		var res validator.Int64Response
		for _, v := range ia.Int64Validators() {
			v.ValidateInt64(ctx, validator.Int64Request{Path: path.Root(c.attr), ConfigValue: types.Int64Value(c.value)}, &res)
		}
		if res.Diagnostics.HasError() == c.ok {
			t.Errorf("%T.%s = %d: diagnostics = %v, want ok = %v", c.r, c.attr, c.value, res.Diagnostics, c.ok)
		}
	}
}
