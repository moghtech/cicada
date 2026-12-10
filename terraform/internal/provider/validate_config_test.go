package provider

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"regexp"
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

// A signing key pair (Ed25519, `openssl genpkey -algorithm ed25519`) as
// a `Cicada` provider credential takes it: the private key as base64
// PKCS#8 der or PEM, next to its public key's forms, which Core
// refuses as a credential.
const (
	testSigningKey    = "MC4CAQAwBQYDK2VwBCIEIMP0CHOHjtxyYsaISW3b/zqGbuuXiEgBmOlp/DDYvEwe"
	testSigningKeyPem = "-----BEGIN PRIVATE KEY-----\n" + testSigningKey + "\n-----END PRIVATE KEY-----\n"
	testPublicKey     = "MCowBQYDK2VwAyEAAN3B9sZ5v7ussOgISaovUbjsJvIqUBpy+0PmEnC7Cd0="
	testPublicKeyPem  = "-----BEGIN PUBLIC KEY-----\n" + testPublicKey + "\n-----END PUBLIC KEY-----\n"
	// The fingerprint of the ML-DSA-65 key derived from it, and its
	// registration string, as the commands of the docs print them
	// (https://docs.mogh.tech/cicada/docs/integrations/api#signing-keys).
	testPostQuantum  = "mjqsgd66SfzDoHGibxB/FilA4zrEeTMGPHKiguJwerQ="
	testRegistration = testPublicKey + "." + testPostQuantum
)

// An X25519 key pair (`openssl genpkey -algorithm X25519`): keys, of
// another algorithm than a signing key or a device key has.
const (
	testX25519SigningKey    = "MC4CAQAwBQYDK2VuBCIEIHiKozYUfIJZLjktdb8oFGLWWSuMqDr64Tou7wM4FZ58"
	testX25519SigningKeyPem = "-----BEGIN PRIVATE KEY-----\n" + testX25519SigningKey + "\n-----END PRIVATE KEY-----\n"
	testX25519PublicKey     = "MCowBQYDK2VuAyEA7iGTq9YKZ/6+/SUBMX59qy16Zz16P2hJH9QuMzcpRz8="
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
		{"TokenReview direct", merge(base, map[string]tftypes.Value{"keys_source": tfString("TokenReview"), "review_url": tfString("https://10.0.0.1:6443"), "review_token": tfString("reviewer")}), true},
		{"TokenReview through a device", merge(base, map[string]tftypes.Value{"keys_source": tfString("TokenReview"), "review_device": tfString("dev_123")}), true},
		{"TokenReview with neither target", merge(base, map[string]tftypes.Value{"keys_source": tfString("TokenReview")}), false},
		{"TokenReview with both targets", merge(base, map[string]tftypes.Value{"keys_source": tfString("TokenReview"), "review_url": tfString("https://10.0.0.1:6443"), "review_token": tfString("reviewer"), "review_device": tfString("dev_123")}), false},
		{"TokenReview with keys", merge(base, map[string]tftypes.Value{"keys_source": tfString("TokenReview"), "review_device": tfString("dev_123"), "keys": tfString("x")}), false},
		{"a device with a token", merge(base, map[string]tftypes.Value{"keys_source": tfString("TokenReview"), "review_device": tfString("dev_123"), "review_token": tfString("reviewer")}), false},
		{"TokenReview in Cicada's own cluster", merge(base, map[string]tftypes.Value{"keys_source": tfString("TokenReview"), "review_in_cluster": tfBool(true)}), true},
		{"review_in_cluster false picks no target", merge(base, map[string]tftypes.Value{"keys_source": tfString("TokenReview"), "review_in_cluster": tfBool(false)}), false},
		{"in_cluster with a url", merge(base, map[string]tftypes.Value{"keys_source": tfString("TokenReview"), "review_in_cluster": tfBool(true), "review_url": tfString("https://10.0.0.1:6443"), "review_token": tfString("reviewer")}), false},
		{"in_cluster with a device", merge(base, map[string]tftypes.Value{"keys_source": tfString("TokenReview"), "review_in_cluster": tfBool(true), "review_device": tfString("dev_123")}), false},
		{"in_cluster with a token", merge(base, map[string]tftypes.Value{"keys_source": tfString("TokenReview"), "review_in_cluster": tfBool(true), "review_token": tfString("reviewer")}), false},
		{"in_cluster with a ca", merge(base, map[string]tftypes.Value{"keys_source": tfString("TokenReview"), "review_in_cluster": tfBool(true), "review_ca": tfString("pem")}), false},
		{"review attributes off TokenReview", merge(base, map[string]tftypes.Value{"review_url": tfString("https://10.0.0.1:6443")}), false},
		{"review token off TokenReview", merge(base, map[string]tftypes.Value{"review_token": tfString("reviewer")}), false},
		{"review_in_cluster off TokenReview", merge(base, map[string]tftypes.Value{"review_in_cluster": tfBool(true)}), false},
	})
}

// TestOnboardingKeyValidateConfig checks the binding rules at plan
// time, before a partial change could plan a replacement: `issuer_id`
// only with `rule_id` (which alone binds the key, its issuer taken
// from the rule), and no `private_key` with them.
func TestOnboardingKeyValidateConfig(t *testing.T) {
	base := map[string]tftypes.Value{"name": tfString("pods")}
	runValidateConfig(t, &onboardingKeyResource{}, []validateCase{
		{"key pair", base, true},
		{"key pair with a key", merge(base, map[string]tftypes.Value{"private_key": tfString(testSigningKey)}), true},
		{"bound", merge(base, map[string]tftypes.Value{"issuer_id": tfString("k8s"), "rule_id": tfString("periphery")}), true},
		{"issuer only", merge(base, map[string]tftypes.Value{"issuer_id": tfString("k8s")}), false},
		{"rule only", merge(base, map[string]tftypes.Value{"rule_id": tfString("periphery")}), true},
		{"bound with a key", merge(base, map[string]tftypes.Value{"issuer_id": tfString("k8s"), "rule_id": tfString("periphery"), "private_key": tfString(testSigningKey)}), false},
		{"bound to an issuer of the same apply", merge(base, map[string]tftypes.Value{"issuer_id": tfUnknownString(), "rule_id": tfUnknownString()}), true},
		{"unknown issuer without a rule", merge(base, map[string]tftypes.Value{"issuer_id": tfUnknownString()}), false},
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

// TestProviderValidateConfig checks the bootstrap key going only with
// an inline credential (which may leave it to the default key) and the
// kind-dependent rules on minimal configs of every
// kind: a `Cicada` provider's endpoint and credential pair are checked
// against the auth mode; a workload identity (`jwt_path`) stands in for
// the credential on `Vault`, `Barbican` and `Cicada`, with the
// companions its login takes; an `OvhKms` service account
// (`credential_id`) logs in with a token credential, never a
// certificate, and alone takes the token endpoint; a `Git` host takes
// no `credential_id` and may hold no credential; and the fields of one
// kind are refused on the others (`kms_id` and the certificates on
// `OvhKms` alone, `auth_endpoint` on `Barbican` and `OvhKms`, the Vault
// settings on `Vault`, `cache_ttl_secs` / `poll_interval_secs` on the
// kinds serving secrets / filesystems).
func TestProviderValidateConfig(t *testing.T) {
	vault := map[string]tftypes.Value{
		"name":           tfString("vault"),
		"kind":           tfString("Vault"),
		"endpoint":       tfString("https://vault.example.com:8200"),
		"credential":     tfString("token"),
		"encryption_key": tfString("enckey_1"),
	}
	noInline := map[string]tftypes.Value{"credential": omit, "encryption_key": omit}
	vaultFile := merge(merge(vault, noInline), map[string]tftypes.Value{"token_path": tfString("/etc/cicada/vault-token")})
	ovh := map[string]tftypes.Value{
		"name":       tfString("ovh"),
		"kind":       tfString("OvhKms"),
		"endpoint":   tfString("https://eu-west-rbx.okms.ovh.net"),
		"kms_id":     tfString("0b5e7f2e-0000-0000-0000-000000000000"),
		"token_path": tfString("/etc/cicada/okms-token"),
	}
	barbican := map[string]tftypes.Value{
		"name":           tfString("barbican"),
		"kind":           tfString("Barbican"),
		"endpoint":       tfString("https://keymanager.example.com:9311"),
		"auth_endpoint":  tfString("https://keystone.example.com:5000"),
		"credential_id":  tfString("0b5e7f2e-0000-0000-0000-000000000000"),
		"credential":     tfString("secret"),
		"encryption_key": tfString("enckey_1"),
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
	git := map[string]tftypes.Value{
		"name":     tfString("github"),
		"kind":     tfString("Git"),
		"endpoint": tfString("https://github.com"),
	}
	// Each kind on a workload identity: the token file in place of the
	// credential (and its bootstrap key), with the companions the
	// kind's login takes.
	jwt := tfString("/var/run/secrets/kubernetes.io/serviceaccount/token")
	vaultIdentity := merge(merge(vault, noInline), map[string]tftypes.Value{"jwt_path": jwt, "role": tfString("cicada")})
	barbicanIdentity := merge(merge(barbican, noInline), map[string]tftypes.Value{
		"credential_id": omit, "jwt_path": jwt,
		"federation_idp": tfString("keycloak"), "project_id": tfString("0b5e7f2e-0000-0000-0000-000000000001"),
	})
	cicadaIdentity := merge(merge(cicada, noInline), map[string]tftypes.Value{"credential_id": omit, "jwt_path": jwt})
	// An OvhKms service account: `credential_id` is the OAuth2 client
	// id, the credential (a token, inline or in a file) its secret.
	ovhAccount := merge(ovh, map[string]tftypes.Value{"credential_id": tfString("client-id")})
	ovhAccountInline := merge(ovhAccount, map[string]tftypes.Value{
		"token_path": omit, "credential": tfString("client-secret"), "encryption_key": tfString("enckey_1"),
	})
	ttl := map[string]tftypes.Value{"cache_ttl_secs": tftypes.NewValue(tftypes.Number, 60)}
	poll := map[string]tftypes.Value{"poll_interval_secs": tftypes.NewValue(tftypes.Number, 60)}
	runValidateConfig(t, &providerResource{}, []validateCase{
		// Vault.
		{"vault inline", vault, true},
		{"vault from a file", vaultFile, true},
		{"vault no credential", merge(vault, noInline), false},
		{"vault inline under the default key", merge(vault, map[string]tftypes.Value{"encryption_key": omit}), true},
		{"vault bootstrap key without inline credential", merge(vaultFile, map[string]tftypes.Value{"encryption_key": tfString("enckey_1")}), false},
		{"vault approle", merge(vault, map[string]tftypes.Value{"credential_id": tfString("role")}), true},
		{"vault with kms_id", merge(vault, map[string]tftypes.Value{"kms_id": tfString("x")}), false},
		{"vault with auth_endpoint", merge(vault, map[string]tftypes.Value{"auth_endpoint": tfString("https://keystone")}), false},
		{"vault with a certificate", merge(vault, map[string]tftypes.Value{"certificate": tfString("-----BEGIN CERTIFICATE-----")}), false},
		{"vault with a certificate path", merge(vaultFile, map[string]tftypes.Value{"certificate_path": tfString("/x.pem")}), false},
		{"vault with a certificate key path", merge(vaultFile, map[string]tftypes.Value{"certificate_key_path": tfString("/x.key")}), false},
		{"vault identity", vaultIdentity, true},
		{"vault identity with a mount", merge(vaultIdentity, map[string]tftypes.Value{"auth_mount": tfString("auth/jwt")}), true},
		{"vault identity without role", merge(vaultIdentity, map[string]tftypes.Value{"role": omit}), false},
		{"vault identity with an unknown role", merge(vaultIdentity, map[string]tftypes.Value{"role": tfUnknownString()}), true},
		{"vault identity with a bootstrap key", merge(vaultIdentity, map[string]tftypes.Value{"encryption_key": tfString("enckey_1")}), false},
		{"vault identity with federation", merge(vaultIdentity, map[string]tftypes.Value{"federation_idp": tfString("keycloak")}), false},
		{"vault with role alone", merge(vault, map[string]tftypes.Value{"role": tfString("cicada")}), true},
		{"vault with project_id", merge(vault, map[string]tftypes.Value{"project_id": tfString("x")}), false},
		{"vault with cache ttl", merge(vault, ttl), true},
		{"vault with poll interval", merge(vault, poll), false},
		// OvhKms.
		{"ovh minimal", ovh, true},
		{"ovh without kms_id", merge(ovh, map[string]tftypes.Value{"kms_id": omit}), false},
		{"ovh no credential", merge(ovh, map[string]tftypes.Value{"token_path": omit}), false},
		{"ovh certificate file", merge(ovh, map[string]tftypes.Value{"token_path": omit, "certificate_path": tfString("/x.pem")}), true},
		{"ovh service account, secret file", ovhAccount, true},
		{"ovh service account, inline secret", ovhAccountInline, true},
		{"ovh service account with a token endpoint", merge(ovhAccount, map[string]tftypes.Value{"auth_endpoint": tfString("https://ca.ovh.com/auth/oauth2/token")}), true},
		{"ovh token endpoint without a service account", merge(ovh, map[string]tftypes.Value{"auth_endpoint": tfString("https://ca.ovh.com/auth/oauth2/token")}), false},
		{"ovh service account with a certificate file", merge(ovhAccount, map[string]tftypes.Value{"certificate_path": tfString("/x.pem")}), false},
		{"ovh service account with an inline certificate", merge(ovhAccountInline, map[string]tftypes.Value{"certificate": tfString("-----BEGIN CERTIFICATE-----")}), false},
		{"ovh service account with an unknown client id", merge(ovh, map[string]tftypes.Value{"credential_id": tfUnknownString()}), true},
		{"ovh identity", merge(ovh, map[string]tftypes.Value{"token_path": omit, "jwt_path": jwt}), false},
		{"ovh with role", merge(ovh, map[string]tftypes.Value{"role": tfString("cicada")}), false},
		{"ovh with namespace", merge(ovh, map[string]tftypes.Value{"namespace": tfString("admin")}), false},
		{"ovh with cache ttl", merge(ovh, ttl), false},
		{"ovh with poll interval", merge(ovh, poll), false},
		// Barbican.
		{"barbican inline", barbican, true},
		{"barbican from a file", merge(merge(barbican, noInline), map[string]tftypes.Value{"token_path": tfString("/etc/app-secret")}), true},
		{"barbican without auth_endpoint", merge(barbican, map[string]tftypes.Value{"auth_endpoint": omit}), false},
		{"barbican without credential_id", merge(barbican, map[string]tftypes.Value{"credential_id": omit}), false},
		{"barbican identity", barbicanIdentity, true},
		{"barbican identity with a protocol", merge(barbicanIdentity, map[string]tftypes.Value{"federation_protocol": tfString("oidc")}), true},
		{"barbican identity without federation_idp", merge(barbicanIdentity, map[string]tftypes.Value{"federation_idp": omit}), false},
		{"barbican identity without project_id", merge(barbicanIdentity, map[string]tftypes.Value{"project_id": omit}), false},
		{"barbican identity without auth_endpoint", merge(barbicanIdentity, map[string]tftypes.Value{"auth_endpoint": omit}), false},
		{"barbican identity with role", merge(barbicanIdentity, map[string]tftypes.Value{"role": tfString("cicada")}), false},
		{"barbican with federation_idp alone", merge(barbican, map[string]tftypes.Value{"federation_idp": tfString("keycloak")}), true},
		{"barbican with kms_id", merge(barbican, map[string]tftypes.Value{"kms_id": tfString("x")}), false},
		{"barbican with kv_mount", merge(barbican, map[string]tftypes.Value{"kv_mount": tfString("teams/a")}), false},
		{"barbican with cache ttl", merge(barbican, ttl), true},
		{"barbican with poll interval", merge(barbican, poll), false},
		// Cicada.
		{"cicada api key", cicada, true},
		{"cicada identity", cicadaIdentity, true},
		{"cicada identity over http", merge(cicadaIdentity, map[string]tftypes.Value{"endpoint": tfString("http://cicada.internal:9120")}), true},
		{"cicada identity with role", merge(cicadaIdentity, map[string]tftypes.Value{"role": tfString("cicada")}), false},
		{"cicada identity with project_id", merge(cicadaIdentity, map[string]tftypes.Value{"project_id": tfString("x")}), false},
		{"cicada identity with a bootstrap key", merge(cicadaIdentity, map[string]tftypes.Value{"encryption_key": tfString("enckey_1")}), false},
		{"cicada identity with a local endpoint", merge(cicadaIdentity, map[string]tftypes.Value{"endpoint": tfString("/srv/cicada")}), false},
		{"cicada api key file", merge(merge(cicada, noInline), map[string]tftypes.Value{"token_path": tfString("/etc/cicada/remote-secret")}), true},
		{"cicada signing key", signing(tfString(testSigningKey)), true},
		{"cicada signing key pem", signing(tfString(testSigningKeyPem)), true},
		{"cicada signing key one line pem", signing(tfString(strings.ReplaceAll(testSigningKeyPem, "\n", ""))), true},
		{"cicada signing key file", merge(signing(omit), map[string]tftypes.Value{"encryption_key": omit, "token_path": tfString("/etc/cicada/remote.key")}), true},
		{"cicada over http", merge(cicada, map[string]tftypes.Value{"endpoint": tfString("http://cicada.internal:9120")}), true},
		{"cicada behind a path prefix", merge(cicada, map[string]tftypes.Value{"endpoint": tfString("https://example.com/cicada")}), true},
		{"cicada unknown credential", merge(cicada, map[string]tftypes.Value{"credential": tfUnknownString()}), true},
		{"cicada unknown credential_id", merge(cicada, map[string]tftypes.Value{"credential_id": tfUnknownString()}), true},
		{"cicada unknown endpoint", merge(cicada, map[string]tftypes.Value{"endpoint": tfUnknownString()}), true},
		{"cicada without a credential", merge(cicada, noInline), false},
		{"cicada with auth_endpoint", merge(cicada, map[string]tftypes.Value{"auth_endpoint": tfString("https://keystone")}), false},
		{"cicada with kms_id", merge(cicada, map[string]tftypes.Value{"kms_id": tfString("x")}), false},
		{"cicada with a certificate", merge(cicada, map[string]tftypes.Value{"certificate": tfString("-----BEGIN CERTIFICATE-----")}), false},
		{"cicada with a certificate path", merge(merge(cicada, noInline), map[string]tftypes.Value{"token_path": tfString("/x"), "certificate_path": tfString("/x.pem")}), false},
		{"cicada with namespace", merge(cicada, map[string]tftypes.Value{"namespace": tfString("admin")}), false},
		{"cicada with cache ttl and poll interval", merge(merge(cicada, ttl), poll), true},
		{"cicada vault role id", merge(cicada, map[string]tftypes.Value{"credential_id": tfString("role")}), false},
		{"cicada combined key and secret", merge(cicada, map[string]tftypes.Value{"credential": tfString("K_remote_key_K:S_remote_secret_S")}), false},
		{"cicada key id as the secret", merge(cicada, map[string]tftypes.Value{"credential": tfString("K_remote_key_K")}), false},
		{"cicada signing key with a key id", merge(cicada, map[string]tftypes.Value{"credential": tfString(testSigningKey)}), false},
		{"cicada api secret without a key id", signing(tfString("S_remote_secret_S")), false},
		{"cicada public key pem", signing(tfString(testPublicKeyPem)), false},
		{"cicada public key spki", signing(tfString(testPublicKey)), false},
		{"cicada x25519 signing key", signing(tfString(testX25519SigningKey)), false},
		{"cicada x25519 signing key pem", signing(tfString(testX25519SigningKeyPem)), false},
		{"cicada x25519 signing key one line pem", signing(tfString(strings.ReplaceAll(testX25519SigningKeyPem, "\n", ""))), false},
		{"cicada x25519 public key spki", signing(tfString(testX25519PublicKey)), false},
		{"cicada raw key", signing(tfString("0123456789abcdef0123456789abcdef")), false},
		{"cicada ec key", signing(tfString("-----BEGIN EC PRIVATE KEY-----\nMHcCAQEEIIrYSSNQFaA2Hwf1duRSxKtLYX5CB04fSeQ6tF1aY/PuoAoGCCqGSM49\n-----END EC PRIVATE KEY-----")), false},
		// Longer than a raw key, and no key: what `signing_key` refuses.
		{"cicada password as the signing key", signing(tfString("x9-Tr0ub4dor-3-Zx81-Qwfp-Gjluy-Arst-Dhneio")), false},
		{"cicada truncated signing key", signing(tfString(testSigningKey[:60])), false},
		{"cicada signing key with a tail", signing(tfString(testSigningKey + "AAAA")), false},
		{"cicada file endpoint", merge(cicada, map[string]tftypes.Value{"endpoint": tfString("file:///srv/cicada")}), false},
		{"cicada local endpoint", merge(cicada, map[string]tftypes.Value{"endpoint": tfString("/srv/cicada")}), false},
		{"cicada ftp endpoint", merge(cicada, map[string]tftypes.Value{"endpoint": tfString("ftp://cicada.internal")}), false},
		{"cicada endpoint with a query", merge(cicada, map[string]tftypes.Value{"endpoint": tfString("https://cicada.example.com/?x=1")}), false},
		{"cicada endpoint with a fragment", merge(cicada, map[string]tftypes.Value{"endpoint": tfString("https://cicada.example.com/#f")}), false},
		{"cicada endpoint with userinfo", merge(cicada, map[string]tftypes.Value{"endpoint": tfString("https://user:pass@cicada.example.com")}), false},
		{"cicada endpoint without a host", merge(cicada, map[string]tftypes.Value{"endpoint": tfString("https://")}), false},
		// Git.
		{"git minimal (public)", git, true},
		{"git with a token", merge(git, map[string]tftypes.Value{"credential": tfString("ghp_1"), "encryption_key": tfString("enckey_1")}), true},
		{"git with a token under the default key", merge(git, map[string]tftypes.Value{"credential": tfString("ghp_1")}), true},
		{"git with a token file", merge(git, map[string]tftypes.Value{"token_path": tfString("/etc/github-token")}), true},
		{"git with jwt_path", merge(git, map[string]tftypes.Value{"jwt_path": tfString("/t")}), false},
		{"git local endpoint", merge(git, map[string]tftypes.Value{"endpoint": tfString("/srv/git")}), true},
		{"git file endpoint", merge(git, map[string]tftypes.Value{"endpoint": tfString("file:///srv/git")}), true},
		{"git over http", merge(git, map[string]tftypes.Value{"endpoint": tfString("http://git.internal")}), false},
		{"git over uppercase http", merge(git, map[string]tftypes.Value{"endpoint": tfString("HTTP://git.internal")}), false},
		{"git unknown endpoint", merge(git, map[string]tftypes.Value{"endpoint": tfUnknownString()}), true},
		{"git with credential_id", merge(git, map[string]tftypes.Value{"credential_id": tfString("K_remote_key_K")}), false},
		{"git with an unknown credential_id", merge(git, map[string]tftypes.Value{"credential_id": tfUnknownString()}), true},
		{"git with auth_endpoint", merge(git, map[string]tftypes.Value{"auth_endpoint": tfString("https://keystone")}), false},
		{"git with kms_id", merge(git, map[string]tftypes.Value{"kms_id": tfString("x")}), false},
		{"git with a certificate path", merge(git, map[string]tftypes.Value{"certificate_path": tfString("/x.pem")}), false},
		{"git with auth_mount", merge(git, map[string]tftypes.Value{"auth_mount": tfString("auth/approle")}), false},
		{"git with role", merge(git, map[string]tftypes.Value{"role": tfString("cicada")}), false},
		{"git with cache ttl", merge(git, ttl), false},
		{"git with poll interval", merge(git, poll), true},
		// A kind known only at apply is checked then.
		{"unknown kind", merge(git, map[string]tftypes.Value{"kind": tfUnknownString(), "credential_id": tfString("x")}), true},
	})
}

// TestProviderValidateConfigMessages pins the summary and the attribute
// of each refusal of the per-kind rules, one per rule family.
func TestProviderValidateConfigMessages(t *testing.T) {
	vault := map[string]tftypes.Value{
		"name": tfString("vault"), "kind": tfString("Vault"), "endpoint": tfString("https://vault.example.com"),
		"credential": tfString("token"), "encryption_key": tfString("enckey_1"),
	}
	git := map[string]tftypes.Value{"name": tfString("github"), "kind": tfString("Git"), "endpoint": tfString("https://github.com")}
	ovh := map[string]tftypes.Value{
		"name": tfString("ovh"), "kind": tfString("OvhKms"), "endpoint": tfString("https://eu-west-rbx.okms.ovh.net"),
		"kms_id": tfString("kms"), "token_path": tfString("/etc/okms-token"),
	}
	s := resourceSchemaOf(t, &providerResource{})
	for _, c := range []struct {
		name            string
		set             map[string]tftypes.Value
		attribute, says string
	}{
		{"missing credential", merge(vault, map[string]tftypes.Value{"credential": omit, "encryption_key": omit}),
			"credential", "Missing credential"},
		{"bootstrap key without an inline credential", merge(git, map[string]tftypes.Value{"encryption_key": tfString("enckey_1")}),
			"encryption_key", "Bootstrap key only applies to inline credentials"},
		{"kms_id off OvhKms", merge(vault, map[string]tftypes.Value{"kms_id": tfString("x")}),
			"kms_id", "Config is only valid for OvhKms providers"},
		{"certificate off OvhKms", merge(vault, map[string]tftypes.Value{"certificate": tfString("cert")}),
			"certificate", "Config is only valid for OvhKms providers"},
		{"certificate twin off OvhKms", merge(vault, map[string]tftypes.Value{"certificate_wo": tfString("cert"), "certificate_wo_version": tfInt(1)}),
			"certificate_wo", "Config is only valid for OvhKms providers"},
		{"certificate path off OvhKms", merge(git, map[string]tftypes.Value{"certificate_path": tfString("/c.pem")}),
			"certificate_path", "Config is only valid for OvhKms providers"},
		{"kms_id missing", merge(ovh, map[string]tftypes.Value{"kms_id": omit}),
			"kms_id", "Missing OvhKms connection config"},
		{"auth_endpoint off Barbican / OvhKms", merge(vault, map[string]tftypes.Value{"auth_endpoint": tfString("https://keystone")}),
			"auth_endpoint", "Config is only valid for Barbican and OvhKms providers"},
		{"vault setting off Vault", merge(git, map[string]tftypes.Value{"kv_mount": tfString("teams/a")}),
			"kv_mount", "Config is only valid for Vault providers"},
		{"role off Vault", merge(git, map[string]tftypes.Value{"role": tfString("cicada")}),
			"role", "Config is only valid for Vault providers"},
		{"federation off Barbican", merge(vault, map[string]tftypes.Value{"federation_idp": tfString("keycloak")}),
			"federation_idp", "Config is only valid for Barbican providers"},
		{"jwt_path on Git", merge(git, map[string]tftypes.Value{"jwt_path": tfString("/t")}),
			"jwt_path", "Config is not valid for Git providers"},
		{"jwt_path on OvhKms", merge(ovh, map[string]tftypes.Value{"token_path": omit, "jwt_path": tfString("/t")}),
			"jwt_path", "Config is not valid for OvhKms providers"},
		{"credential_id on Git", merge(git, map[string]tftypes.Value{"credential_id": tfString("x")}),
			"credential_id", "Config is not valid for Git providers"},
		{"cleartext git endpoint", merge(git, map[string]tftypes.Value{"endpoint": tfString("http://git.internal")}),
			"endpoint", "Cleartext http endpoint"},
		{"cache ttl off the kinds serving secrets", merge(git, map[string]tftypes.Value{"cache_ttl_secs": tftypes.NewValue(tftypes.Number, 60)}),
			"cache_ttl_secs", "Config is only valid for providers serving secrets"},
		{"poll interval off the kinds serving filesystems", merge(vault, map[string]tftypes.Value{"poll_interval_secs": tftypes.NewValue(tftypes.Number, 60)}),
			"poll_interval_secs", "Config is only valid for providers serving filesystems"},
		{"barbican connection", map[string]tftypes.Value{
			"name": tfString("barbican"), "kind": tfString("Barbican"), "endpoint": tfString("https://keymanager.example.com"),
			"credential_id": tfString("app"), "credential": tfString("secret"), "encryption_key": tfString("enckey_1"),
		}, "kind", "Missing Barbican connection config"},
		{"ovh token endpoint without a service account", merge(ovh, map[string]tftypes.Value{"auth_endpoint": tfString("https://ca.ovh.com/auth/oauth2/token")}),
			"auth_endpoint", "Token endpoint without a service account"},
		{"ovh service account with a certificate", merge(ovh, map[string]tftypes.Value{"credential_id": tfString("client-id"), "certificate_path": tfString("/c.pem")}),
			"credential_id", "Service account with an mTLS certificate"},
	} {
		var res resource.ValidateConfigResponse
		(&providerResource{}).ValidateConfig(context.Background(), resource.ValidateConfigRequest{Config: configOf(t, s, c.set)}, &res)
		found := false
		for _, d := range res.Diagnostics.Errors() {
			if d.Summary() == c.says {
				found = true
				if p, ok := d.(diag.DiagnosticWithPath); !ok || p.Path().String() != c.attribute {
					t.Errorf("%s: %q reported on %v, want %s", c.name, c.says, d, c.attribute)
				}
			}
		}
		if !found {
			t.Errorf("%s: no error saying %q: %v", c.name, c.says, res.Diagnostics)
		}
	}
}

// TestCicadaProviderHttpWarning checks a `Cicada` provider over plain
// http plans with a warning (not an error), https or another kind over
// http without one, and a `Git` host over http with an error.
func TestCicadaProviderHttpWarning(t *testing.T) {
	r := &providerResource{}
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
		name      string
		set       map[string]tftypes.Value
		warn, err bool
	}{
		{"cicada over http", base, true, false},
		{"cicada over https", merge(base, map[string]tftypes.Value{"endpoint": tfString("https://cicada.example.com")}), false, false},
		{"cicada unknown endpoint", merge(base, map[string]tftypes.Value{"endpoint": tfUnknownString()}), false, false},
		{"cicada identity over http", merge(base, map[string]tftypes.Value{
			"credential_id": omit, "credential": omit, "encryption_key": omit, "jwt_path": tfString("/etc/cicada/token"),
		}), true, false},
		{"vault over http", merge(base, map[string]tftypes.Value{"kind": tfString("Vault"), "credential_id": omit}), false, false},
		{"git over http", merge(base, map[string]tftypes.Value{"kind": tfString("Git"), "credential_id": omit}), false, true},
	} {
		var res resource.ValidateConfigResponse
		r.ValidateConfig(context.Background(), resource.ValidateConfigRequest{Config: configOf(t, s, c.set)}, &res)
		if res.Diagnostics.HasError() != c.err || (res.Diagnostics.WarningsCount() > 0) != c.warn {
			t.Errorf("%s: diagnostics = %v, want warning = %v, error = %v", c.name, res.Diagnostics, c.warn, c.err)
		}
	}
}

// pemArmor is a BEGIN / END line of a PEM, which a refusal may well
// name: what it must not repeat is the key between them.
var pemArmor = regexp.MustCompile(`-----[A-Z ]+-----`)

// repeats reports whether text has any run of 6 characters of the key
// in value (fewer would be met by chance, in a key made for the test):
// value without its PEM armor, and without the start every Ed25519
// public key shares, which refusals name.
func repeats(text, value string) bool {
	key := strings.TrimPrefix(strings.TrimSpace(pemArmor.ReplaceAllString(value, "")), ed25519SpkiPrefix)
	for i := 0; i+6 <= len(key); i++ {
		if strings.Contains(text, key[i:i+6]) {
			return true
		}
	}
	return false
}

// pkcs8Der is key as base64 PKCS#8 der, the form a signing key's
// private key has.
func pkcs8Der(t *testing.T, key any) string {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(der)
}

// notSigningKeys are credentials which are no signing key, each with
// what its refusal says: keys of other algorithms, secrets of other
// kinds, and Ed25519 keys nothing may be signed with.
func notSigningKeys(t *testing.T) map[string][2]string {
	t.Helper()
	const notEd25519 = "is not a PKCS#8 Ed25519 private key"
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	// PKCS#8 of an Ed448 key (1.3.101.113), and of the all zero Ed25519
	// seed (a key anyone can sign with).
	ed448 := append([]byte{0x30, 0x47, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x71, 0x04, 0x3b, 0x04, 0x39}, bytes.Repeat([]byte{0x5a}, 57)...)
	zero := append([]byte{0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20}, make([]byte, 32)...)
	return map[string][2]string{
		"x25519 private key":     {testX25519SigningKey, "`credential` is an X25519 key: a signing key is an Ed25519 key. Set the private key of a signing key of the remote user."},
		"x25519 private key pem": {testX25519SigningKeyPem, "`credential` is an X25519 key: a signing key is an Ed25519 key. Set the private key of a signing key of the remote user."},
		"x25519 public key":      {testX25519PublicKey, "is a public key"},
		"ed25519 public key":     {testPublicKey, "is a public key"},
		"ed25519 public key pem": {testPublicKeyPem, "is a public key"},
		"rsa private key":        {pkcs8Der(t, rsaKey), notEd25519 + " (the private key is not an Ed25519 key)"},
		"ec private key":         {pkcs8Der(t, ecKey), notEd25519 + " (the private key is not an Ed25519 key)"},
		"ed448 private key":      {base64.StdEncoding.EncodeToString(ed448), notEd25519 + " (the private key is not an Ed25519 key)"},
		"all zero seed":          {base64.StdEncoding.EncodeToString(zero), notEd25519 + " (the private key is all zero, a publicly known key)"},
		"truncated key":          {testSigningKey[:60], notEd25519 + " (the private key is not pkcs8 der)"},
		"key with a tail":        {testSigningKey + "AAAA", notEd25519 + " (the private key has trailing data after its pkcs8 der)"},
		"long password":          {"x9-Tr0ub4dor-3-Zx81-Qwfp-Gjluy-Arst-Dhneio", notEd25519},
		"base64 of a password":   {base64.StdEncoding.EncodeToString([]byte("x9-Tr0ub4dor-3-Zx81-Qwfp-Gjluy-Arst-Dhneio")), notEd25519 + " (the private key is not pkcs8 der)"},
		"jwt":                    {"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ0ZXJyYWZvcm0ifQ.c2lnbmF0dXJlLW9mLXRoaXJ0eS10d28tYnl0ZXMtLi4u", notEd25519},
		"hex seed":               {strings.Repeat("c4a1f09e", 8), notEd25519},
		"raw key":                {"0123456789abcdef0123456789abcdef", "A raw key is not accepted"},
		"api secret":             {"S_hunter2hunter2_S", "looks like an api key"},
		"rsa pem":                {"-----BEGIN RSA PRIVATE KEY-----\nhunter2hunter2hunter2hunter2hunter2hunter2\n-----END RSA PRIVATE KEY-----", notEd25519},
	}
}

// TestCicadaAuthNeverEchoesTheCredential checks every refusal of a
// `Cicada` credential (a sensitive attribute) names the problem
// without repeating the value, or any run of it.
func TestCicadaAuthNeverEchoesTheCredential(t *testing.T) {
	type refused struct {
		credentialId types.String
		credential   string
	}
	cases := []refused{
		{types.StringValue("K_remote_key_K"), "K_abc123_K:S_hunter2hunter2_S"},
		{types.StringValue("K_remote_key_K"), "hunter2-hunter2-hunter2"},
		{types.StringValue("K_remote_key_K"), testSigningKey},
	}
	for _, c := range notSigningKeys(t) {
		cases = append(cases, refused{types.StringNull(), c[0]})
	}
	for _, c := range cases {
		var diags diag.Diagnostics
		validateCicadaAuth(c.credentialId, types.StringNull(), plainCredential(c.credential), &diags)
		if !diags.HasError() {
			t.Errorf("%q (credential_id %v) accepted", c.credential, c.credentialId)
		}
		for _, d := range diags {
			for _, text := range []string{d.Summary(), d.Detail()} {
				if repeats(text, c.credential) || strings.Contains(text, "hunter2") {
					t.Errorf("the refusal of %q repeats it: %s", c.credential, text)
				}
			}
		}
	}
}

// plainCredential is a provider credential configured as the plain
// `credential` attribute.
func plainCredential(value string) secretInput {
	return secretInput{name: "credential", value: types.StringValue(value)}
}

// TestCicadaAuthSigningKey checks the credential of signing key mode is
// what the provider's own `signing_key` takes, an Ed25519 private key,
// and which refusal anything else gets: a key of another algorithm is
// told apart from what is no key, an X25519 key and a public key by
// name.
func TestCicadaAuthSigningKey(t *testing.T) {
	for name, c := range notSigningKeys(t) {
		var diags diag.Diagnostics
		validateCicadaAuth(types.StringNull(), types.StringNull(), plainCredential(c[0]), &diags)
		if !errorsContain(diags, c[1]) || diags.ErrorsCount() != 1 {
			t.Errorf("%s: diagnostics = %v, want one saying %q", name, diags, c[1])
		}
	}
	// An Ed25519 private key is the credential, in each form.
	oneLine := strings.ReplaceAll(testSigningKeyPem, "\n", "")
	for _, credential := range []string{testSigningKey, testSigningKeyPem, " " + testSigningKey + "\n", oneLine} {
		var diags diag.Diagnostics
		validateCicadaAuth(types.StringNull(), types.StringNull(), plainCredential(credential), &diags)
		if diags.HasError() {
			t.Errorf("an Ed25519 signing key refused: %v", diags)
		}
	}
	// Core reads the key without ASCII whitespace alone: any other
	// space in it is part of what Core refuses (400), so it is refused
	// at plan time too.
	half := len(testSigningKey) / 2
	for _, space := range []string{"\u00a0", "\u2028", "\u000b", "\u3000"} {
		var diags diag.Diagnostics
		credential := testSigningKey[:half] + space + testSigningKey[half:]
		validateCicadaAuth(types.StringNull(), types.StringNull(), plainCredential(credential), &diags)
		if !diags.HasError() {
			t.Errorf("a signing key with %q in it accepted", space)
		}
	}
	for _, space := range []string{" ", "\t", "\n", "\r\n", "\f"} {
		var diags diag.Diagnostics
		credential := testSigningKey[:half] + space + testSigningKey[half:]
		validateCicadaAuth(types.StringNull(), types.StringNull(), plainCredential(credential), &diags)
		if diags.HasError() {
			t.Errorf("a signing key with %q in it refused: %v", space, diags)
		}
	}
}

// TestDevicePublicKeys checks the elements of a device's `public_keys`
// at plan time: an Ed25519 public key in the one form Core stores it
// in (the base64 of its SPKI der), so the applied set is the planned
// one, and what Core answers with 400 never reaches it. No refusal
// repeats the value, which may be a private key given by mistake.
func TestDevicePublicKeys(t *testing.T) {
	ctx := context.Background()
	raw := func(key string) string { return strings.TrimSuffix(key, "=") }
	urlSafe := strings.NewReplacer("+", "-", "/", "_").Replace(testPublicKey)
	if urlSafe == testPublicKey {
		t.Fatal("the test key has no character of the standard alphabet alone")
	}
	const registration, fingerprint = testRegistration, testPostQuantum
	const notAFingerprint = "not the fingerprint of a post-quantum key"
	for name, c := range map[string]struct {
		key  string
		says string // empty: accepted
	}{
		"ed25519 public key":   {testPublicKey, ""},
		"registration string":  {registration, ""},
		"another fingerprint":  {testPublicKey + ".LGZTg0UHCkNViPgfYef7dxuKnwTCAN2hye+H65uG+LM=", ""},
		"an empty fingerprint": {testPublicKey + ".", notAFingerprint},
		"a dot alone":          {".", notAFingerprint},
		"fingerprint unpadded": {raw(registration), notAFingerprint},
		"fingerprint of 31 bytes": {testPublicKey + "." + base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 31)),
			notAFingerprint},
		"fingerprint in hex":                               {testPublicKey + "." + strings.Repeat("0a", 32), notAFingerprint},
		"fingerprint of nothing":                           {testPublicKey + ".47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=", "the SHA-256 of nothing"},
		"fingerprint url safe":                             {testPublicKey + ".LGZTg0UHCkNViPgfYef7dxuKnwTCAN2hye-H65uG-LM=", notAFingerprint},
		"the fingerprint first":                            {fingerprint + "." + testPublicKey, notAFingerprint},
		"two fingerprints":                                 {registration + "." + fingerprint, "60 characters starting `MCowBQYDK2VwAyEA`"},
		"space before the dot":                             {testPublicKey + " ." + fingerprint, "60 characters starting `MCowBQYDK2VwAyEA`"},
		"pem with a fingerprint":                           {testPublicKeyPem + "." + fingerprint, "given as PEM: set the base64 line"},
		"x25519 with a fingerprint":                        {testX25519PublicKey + "." + fingerprint, "It is an X25519 key"},
		"private key with a fingerprint":                   {testSigningKey + "." + fingerprint, "It is a private key"},
		"registration string with a line break at the end": {registration + "\n", "leading or trailing whitespace"},
		"pem":                    {testPublicKeyPem[:len(testPublicKeyPem)-1], "given as PEM: set the base64 line"},
		"pem without its breaks": {strings.ReplaceAll(testPublicKeyPem, "\n", ""), "given as PEM: set the base64 line"},
		"x25519 public key":      {testX25519PublicKey, "It is an X25519 key: a device key is an Ed25519 key"},
		"private key":            {testSigningKey, "It is a private key"},
		"private key pem":        {testSigningKeyPem[:len(testSigningKeyPem)-1], "It is a private key"},
		"x25519 private key":     {testX25519SigningKey, "It is a private key"},
		"without padding":        {raw(testPublicKey), "60 characters starting `MCowBQYDK2VwAyEA`"},
		"truncated":              {testPublicKey[:56], "60 characters starting `MCowBQYDK2VwAyEA`"},
		"with a tail":            {raw(testPublicKey) + "AAA=", "60 characters starting `MCowBQYDK2VwAyEA`"},
		"with a line break":      {testPublicKey[:30] + "\n" + testPublicKey[30:], "60 characters starting `MCowBQYDK2VwAyEA`"},
		"url safe alphabet":      {urlSafe, "60 characters starting `MCowBQYDK2VwAyEA`"},
		"another last character": {testPublicKey[:58] + "1=", "60 characters starting `MCowBQYDK2VwAyEA`"},
		"the raw key":            {base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32)), "60 characters starting `MCowBQYDK2VwAyEA`"},
		"44 other bytes":         {base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 44)), "60 characters starting `MCowBQYDK2VwAyEA`"},
		"hex":                    {strings.Repeat("0a", 32), "60 characters starting `MCowBQYDK2VwAyEA`"},
		"not a key":              {"n0t-a-k3y", "60 characters starting `MCowBQYDK2VwAyEA`"},
		"empty":                  {"", "60 characters starting `MCowBQYDK2VwAyEA`"},
		// As `file()` reads a key: what it is goes first.
		"with a line break at the end":    {testPublicKey + "\n", "leading or trailing whitespace"},
		"private key with a line break":   {testSigningKey + "\n", "It is a private key"},
		"x25519 key with a line break":    {" " + testX25519PublicKey, "It is an X25519 key"},
		"pem with its line break":         {testPublicKeyPem, "given as PEM: set the base64 line"},
		"private key pem with line break": {testSigningKeyPem, "It is a private key"},
	} {
		var res validator.StringResponse
		devicePublicKey{}.ValidateString(ctx, validator.StringRequest{
			Path:        path.Root("public_keys"),
			ConfigValue: types.StringValue(c.key),
		}, &res)
		if c.says == "" {
			if res.Diagnostics.HasError() {
				t.Errorf("%s: diagnostics = %v, want none", name, res.Diagnostics)
			}
			continue
		}
		if !errorsContain(res.Diagnostics, c.says) || res.Diagnostics.ErrorsCount() != 1 {
			t.Errorf("%s: diagnostics = %v, want one saying %q", name, res.Diagnostics, c.says)
		}
		for _, d := range res.Diagnostics {
			if repeats(d.Summary()+d.Detail(), c.key) {
				t.Errorf("%s: the refusal repeats the value: %s", name, d.Detail())
			}
		}
	}
	// A reference still plans: an unknown value is validated once known.
	for _, v := range []types.String{types.StringNull(), types.StringUnknown()} {
		var res validator.StringResponse
		devicePublicKey{}.ValidateString(ctx, validator.StringRequest{Path: path.Root("public_keys"), ConfigValue: v}, &res)
		if res.Diagnostics.HasError() {
			t.Errorf("%v: diagnostics = %v, want none", v, res.Diagnostics)
		}
	}

	// The resource runs it on each element: one error for one bad
	// element, which does not repeat it.
	typ := resourceSchemaOf(t, &deviceResource{}).Type().TerraformType(ctx)
	server := providerserver.NewProtocol6(New("test")())()
	unknownKeys := tftypes.NewValue(tftypes.Set{ElementType: tftypes.String}, tftypes.UnknownValue)
	withUnknown := tftypes.NewValue(tftypes.Set{ElementType: tftypes.String}, []tftypes.Value{tfString(testPublicKey), tfUnknownString()})
	for name, c := range map[string]struct {
		keys   tftypes.Value
		errors int
	}{
		"one key":               {tfStringSet(testPublicKey), 0},
		"a registration string": {tfStringSet(registration), 0},
		"two registration strings": {tfStringSet(registration,
			"MCowBQYDK2VwAyEAguc/Q4Sb3wR0JOhnLUH/b2HzO4FcCJ4Q5Ewv2meJyN4=."+fingerprint), 0},
		"a key and its registration string": {tfStringSet(testPublicKey, registration), 1},
		"a key with two fingerprints":       {tfStringSet(registration, testPublicKey+".LGZTg0UHCkNViPgfYef7dxuKnwTCAN2hye+H65uG+LM="), 1},
		"a bad fingerprint":                 {tfStringSet(testPublicKey + ".AAAA"), 1},
		"two keys":                          {tfStringSet(testPublicKey, "MCowBQYDK2VwAyEAguc/Q4Sb3wR0JOhnLUH/b2HzO4FcCJ4Q5Ewv2meJyN4="), 0},
		"an unknown key":                    {withUnknown, 0},
		"unknown keys":                      {unknownKeys, 0},
		"a pem":                             {tfStringSet(testPublicKeyPem[:len(testPublicKeyPem)-1]), 1},
		"a padded key":                      {tfStringSet(testPublicKey + "\n"), 1},
		"an x25519 key":                     {tfStringSet(testPublicKey, testX25519PublicKey), 1},
		"a private key":                     {tfStringSet(testSigningKey), 1},
		"a key and a comment":               {tfStringSet(testPublicKey + " device"), 1},
		"two bad keys":                      {tfStringSet(testX25519PublicKey, "n0t-a-k3y"), 2},
		"an empty entry":                    {tfStringSet(""), 1},
		"no key":                            {tfStringSet(), 1},
	} {
		config, err := tfprotov6.NewDynamicValue(typ, rawObject(t, typ, map[string]tftypes.Value{"name": tfString("device"), "public_keys": c.keys}))
		if err != nil {
			t.Fatal(err)
		}
		res, err := server.ValidateResourceConfig(ctx, &tfprotov6.ValidateResourceConfigRequest{TypeName: "cicada_device", Config: &config})
		if err != nil {
			t.Fatal(err)
		}
		failed := 0
		for _, d := range res.Diagnostics {
			if d.Severity == tfprotov6.DiagnosticSeverityError {
				failed++
			}
			if strings.Contains(d.Detail, testSigningKey) {
				t.Errorf("%s: the refusal repeats the private key: %s", name, d.Detail)
			}
		}
		if failed != c.errors {
			for _, d := range res.Diagnostics {
				t.Logf("%s: %s: %s", name, d.Summary, d.Detail)
			}
			t.Errorf("%s: %d errors, want %d", name, failed, c.errors)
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
		"name":        tfString("mirror"),
		"provider_id": tfString("prov_1"),
		"repo":        tfString("fs_1"),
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
		// Core reads an id back in lowercase.
		{"environment id in capitals", environmentId, "env_01J9ZQ3V6SK2M8F4D0C7B5A3E1", false},
		// A path under a root named like an id.
		{"environment path under env_", environmentId, "env_app/prod", false},
		// Only a policy's `environments` take subtree entries
		// (TestPolicyScopeEntries).
		{"environment subtree entry", environmentId, "env_01j9zq3v6sk2m8f4d0c7b5a3e1/*", false},
		{"filesystem id", filesystemId, "fs_01j9zq3v6sk2m8f4d0c7b5a3e1", true},
		{"filesystem subtree entry", filesystemId, "fs_01j9zq3v6sk2m8f4d0c7b5a3e1/*", false},
		// A path entry is a policy's `filesystems` entry (scopeEntry,
		// TestPolicyScopeEntries), never a filesystem id.
		{"filesystem path entry", filesystemId, "fs_01j9zq3v6sk2m8f4d0c7b5a3e1/certs/*", false},
		{"encryption key id", encryptionKeyId, "enckey_01j9zq3v6sk2m8f4d0c7b5a3e1", true},
		{"encryption key name", encryptionKeyId, "main", false},
		{"encryption key subtree entry", encryptionKeyId, "enckey_01j9zq3v6sk2m8f4d0c7b5a3e1/*", false},
		{"provider id", cicadaProviderId, "prov_01j9zq3v6sk2m8f4d0c7b5a3e1", true},
		{"provider name", cicadaProviderId, "vault", false},
		{"provider subtree entry", cicadaProviderId, "prov_01j9zq3v6sk2m8f4d0c7b5a3e1/*", false},
		// Every id Core reads back in lowercase refuses capitals, the
		// prefix's included (Core refuses those outright).
		{"filesystem id in capitals", filesystemId, "fs_01J9ZQ3V6SK2M8F4D0C7B5A3E1", false},
		{"filesystem prefix in capitals", filesystemId, "FS_01j9zq3v6sk2m8f4d0c7b5a3e1", false},
		{"encryption key id in capitals", encryptionKeyId, "enckey_01J9ZQ3V6SK2M8F4D0C7B5A3E1", false},
		{"provider id in capitals", cicadaProviderId, "prov_01J9ZQ3V6SK2M8F4D0C7B5A3E1", false},
		{"padded provider id (file())", cicadaProviderId, "prov_01j9zq3v6sk2m8f4d0c7b5a3e1\n", false},
		{"device id", deviceId, "dev_01j9zq3v6sk2m8f4d0c7b5a3e1", true},
		{"device id in capitals", deviceId, "dev_01J9ZQ3V6SK2M8F4D0C7B5A3E1", false},
		{"device name", deviceId, "cluster-periphery", false},
		{"padded device id", deviceId, " dev_01j9zq3v6sk2m8f4d0c7b5a3e1", false},
		// A policy's roles: built-in roles by name, custom ones by an id
		// in lowercase. Other spellings are Core's to refuse.
		{"built-in role", roleReference{}, "writer", true},
		{"custom role id", roleReference{}, "role_01j9zq3v6sk2m8f4d0c7b5a3e1", true},
		{"custom role id in capitals", roleReference{}, "role_01J9ZQ3V6SK2M8F4D0C7B5A3E1", false},
		{"custom role prefix in capitals", roleReference{}, "ROLE_01j9zq3v6sk2m8f4d0c7b5a3e1", false},
		{"role name with capitals", roleReference{}, "Release-Manager", true},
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
	// An id in capitals is told apart from a name, and the error spells
	// the id as Core does.
	var recased validator.StringResponse
	deviceId.ValidateString(ctx, validator.StringRequest{
		Path: path.Root("review_device"), ConfigValue: types.StringValue("dev_01J9ZQ"),
	}, &recased)
	if !errorsContain(recased.Diagnostics, "Id not in lowercase") || !errorsContain(recased.Diagnostics, `"dev_01j9zq"`) {
		t.Errorf("an id in capitals: %v", recased.Diagnostics)
	}
	var name validator.StringResponse
	deviceId.ValidateString(ctx, validator.StringRequest{
		Path: path.Root("review_device"), ConfigValue: types.StringValue("cluster-periphery"),
	}, &name)
	if !errorsContain(name.Diagnostics, "Invalid device id") || !errorsContain(name.Diagnostics, "not a name") {
		t.Errorf("a name: %v", name.Diagnostics)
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
// weaker guard (a provider endpoint without the trailing slash check)
// fails.
func TestNormalizedAttributesAreGuarded(t *testing.T) {
	ctx := context.Background()
	space, emptyOk, endpoint, envId := noSurroundingSpace, emptyOrNoSurroundingSpace, noSurroundingSpaceOrTrailingSlash, environmentId
	// Core refuses (rather than trims) a Vault setting's surrounding
	// slashes or whitespace, as part of its rule (TestVaultSettingRules).
	namespace, kvMount, authMount := vaultSettingRules["namespace"], vaultSettingRules["kv_mount"],
		vaultSettingRules["auth_mount"]
	fsId, keyId, provId := filesystemId, encryptionKeyId, cicadaProviderId
	guarded := map[resource.Resource]map[string]validator.String{
		&providerResource{}: {
			"endpoint": endpoint, "auth_endpoint": space, "kms_id": space, "credential_id": space,
			"token_path": space, "certificate_path": space, "certificate_key_path": space,
			"jwt_path": space, "role": space, "federation_idp": space, "federation_protocol": space, "project_id": space,
			"namespace": namespace, "kv_mount": kvMount, "auth_mount": authMount,
		},
		&encryptionKeyResource{}: {"path": space, "key_id": space, "provider_id": provId},
		&secretMappingResource{}: {
			"name": space, "environment": envId, "path": emptyOk, "field": space, "provider_id": provId,
		},
		&filesystemResource{}:  {"name": space, "encryption_key": keyId, "provider_id": provId},
		&nodeResource{}:        {"name": space, "filesystem": fsId},
		&secretResource{}:      {"name": space, "environment": envId},
		&environmentResource{}: {"name": space, "parent": envId, "encryption_key": keyId},
		// Core stores the review device by its row's id, in lowercase.
		&trustedIssuerResource{}: {"review_device": deviceId},
		&deviceResource{}:        {"name": space},
		&onboardingKeyResource{}: {"name": space},
		&policyResource{}:        {"name": space},
		&roleResource{}:          {"name": space},
		&builtinRoleResource{}:   {"name": space},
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

	// A policy scope of environment ids guards each element (`"*"`
	// and the subtree entries aside), and the filesystem scope each
	// element (`"*"` and the path entries aside).
	want := setvalidator.ValueStringsAre(scopeEntry{id: envId, subtrees: true})
	attr := resourceSchemaOf(t, &policyResource{}).Attributes["environments"]
	sa, ok := attr.(interface{ SetValidators() []validator.Set })
	if !ok || !hasValidator(ctx, sa.SetValidators(), want) {
		t.Errorf("policy environments: not guarded by %q", want.Description(ctx))
	}
	want = setvalidator.ValueStringsAre(scopeEntry{id: filesystemId, paths: true})
	attr = resourceSchemaOf(t, &policyResource{}).Attributes["filesystems"]
	sa, ok = attr.(interface{ SetValidators() []validator.Set })
	if !ok || !hasValidator(ctx, sa.SetValidators(), want) {
		t.Errorf("policy filesystems: not guarded by %q", want.Description(ctx))
	}
	// So do the other scopes of ids, which take neither.
	for name, id := range map[string]validator.String{
		"encryption_keys": encryptionKeyId, "providers": cicadaProviderId,
	} {
		want := setvalidator.ValueStringsAre(scopeEntry{id: id})
		attr := resourceSchemaOf(t, &policyResource{}).Attributes[name]
		sa, ok := attr.(interface{ SetValidators() []validator.Set })
		if !ok || !hasValidator(ctx, sa.SetValidators(), want) {
			t.Errorf("policy %s: not guarded by %q", name, want.Description(ctx))
		}
	}
	// And a Split key's parts, ids Core reports back in lowercase.
	want = setvalidator.ValueStringsAre(encryptionKeyId)
	attr = resourceSchemaOf(t, &encryptionKeyResource{}).Attributes["parts"]
	sa, ok = attr.(interface{ SetValidators() []validator.Set })
	if !ok || !hasValidator(ctx, sa.SetValidators(), want) {
		t.Errorf("encryption key parts: not guarded by %q", want.Description(ctx))
	}

	// So does every set of groups, which Core trims.
	want = setvalidator.ValueStringsAre(space)
	for _, r := range []resource.Resource{&userResource{}, &deviceResource{}, &policyResource{}, &onboardingKeyResource{}} {
		attr := resourceSchemaOf(t, r).Attributes["groups"]
		sa, ok := attr.(interface{ SetValidators() []validator.Set })
		if !ok || !hasValidator(ctx, sa.SetValidators(), want) {
			t.Errorf("%T.groups: not guarded by %q", r, want.Description(ctx))
		}
	}
	attr = resourceSchemaOf(t, &policyResource{}).Attributes["managed_groups"]
	sa, ok = attr.(interface{ SetValidators() []validator.Set })
	if !ok || !hasValidator(ctx, sa.SetValidators(), want) {
		t.Errorf("policy managed_groups: not guarded by %q", want.Description(ctx))
	}
	// Principal groups refuse the policy scope spellings (`*`,
	// `<prefix>/*`), a policy's groups the prefix entries, and
	// managed_groups the bare `/*`.
	want = setvalidator.ValueStringsAre(principalGroupName{})
	for _, r := range []resource.Resource{&userResource{}, &deviceResource{}, &onboardingKeyResource{}} {
		attr := resourceSchemaOf(t, r).Attributes["groups"]
		sa, ok := attr.(interface{ SetValidators() []validator.Set })
		if !ok || !hasValidator(ctx, sa.SetValidators(), want) {
			t.Errorf("%T.groups: not guarded by %q", r, want.Description(ctx))
		}
	}
	want = setvalidator.ValueStringsAre(plainGroupEntry{})
	attr = resourceSchemaOf(t, &policyResource{}).Attributes["groups"]
	sa, ok = attr.(interface{ SetValidators() []validator.Set })
	if !ok || !hasValidator(ctx, sa.SetValidators(), want) {
		t.Errorf("policy groups: not guarded by %q", want.Description(ctx))
	}
	want = setvalidator.ValueStringsAre(namedPrefixEntry{})
	attr = resourceSchemaOf(t, &policyResource{}).Attributes["managed_groups"]
	sa, ok = attr.(interface{ SetValidators() []validator.Set })
	if !ok || !hasValidator(ctx, sa.SetValidators(), want) {
		t.Errorf("policy managed_groups: not guarded by %q", want.Description(ctx))
	}
	// And a policy's roles, which Core trims before resolving them,
	// and whose custom role ids it reads back in lowercase.
	for _, want := range []validator.Set{setvalidator.ValueStringsAre(space), setvalidator.ValueStringsAre(roleReference{})} {
		attr = resourceSchemaOf(t, &policyResource{}).Attributes["roles"]
		sa, ok = attr.(interface{ SetValidators() []validator.Set })
		if !ok || !hasValidator(ctx, sa.SetValidators(), want) {
			t.Errorf("policy roles: not guarded by %q", want.Description(ctx))
		}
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
// plan time instead of mid-apply (400): a provider's poll interval
// (0 = manual only, up to 100 years, past which the poller's
// interval arithmetic overflows), the values Core stores as signed
// 64 bit integers (never negative) and the checkpoint retentions (0
// to 100000, the range Core's schema checks).
func TestBoundedIntegersAreGuarded(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		r     resource.Resource
		attr  string
		value int64
		ok    bool
	}{
		{&providerResource{}, "poll_interval_secs", 0, true},
		{&providerResource{}, "poll_interval_secs", 300, true},
		{&providerResource{}, "poll_interval_secs", 3153600000, true},
		{&providerResource{}, "poll_interval_secs", 3153600001, false},
		{&providerResource{}, "poll_interval_secs", 210000000000, false},
		{&providerResource{}, "poll_interval_secs", -1, false},
		{&providerResource{}, "cache_ttl_secs", 0, true},
		{&providerResource{}, "cache_ttl_secs", 9223372036854775807, true},
		{&providerResource{}, "cache_ttl_secs", -1, false},
		{&secretMappingResource{}, "position", 0, true},
		{&secretMappingResource{}, "position", 9223372036854775807, true},
		{&secretMappingResource{}, "position", -1, false},
	}
	// A checkpoint retention: 0 (keep every checkpoint) up to
	// `MAX_CHECKPOINT_RETENTION`, on each resource that has one.
	for _, r := range []resource.Resource{&secretResource{}, &environmentResource{}, &nodeResource{}, &filesystemResource{}} {
		cases = append(cases, []struct {
			r     resource.Resource
			attr  string
			value int64
			ok    bool
		}{
			{r, "checkpoint_retention", 0, true},
			{r, "checkpoint_retention", 10, true},
			{r, "checkpoint_retention", 100000, true},
			{r, "checkpoint_retention", 100001, false},
			{r, "checkpoint_retention", 4294967295, false},
			{r, "checkpoint_retention", -1, false},
		}...)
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
