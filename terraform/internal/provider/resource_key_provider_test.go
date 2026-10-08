package provider

import (
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/moghtech/terraform-provider-cicada/internal/client"
)

// keyProviderValue is an `OvhKms` key provider with the given inline
// credential parts and credential file paths (nil = unset).
func keyProviderValue(credential, certificate, tokenPath, certificatePath, certificateKeyPath *string) keyProviderModel {
	m := keyProviderModel{
		Id:                 types.StringValue("keyprov_1"),
		Name:               types.StringValue("okms"),
		Kind:               types.StringValue("OvhKms"),
		Endpoint:           types.StringValue("https://eu-west-rbx.okms.ovh.net"),
		KmsId:              types.StringValue("kms"),
		Credential:         types.StringPointerValue(credential),
		Certificate:        types.StringPointerValue(certificate),
		TokenPath:          types.StringPointerValue(tokenPath),
		CertificatePath:    types.StringPointerValue(certificatePath),
		CertificateKeyPath: types.StringPointerValue(certificateKeyPath),
		CreatedAt:          types.StringValue(testTime),
		UpdatedAt:          types.StringValue(testTime),
	}
	if credential != nil || certificate != nil {
		m.EncryptionKey = types.StringValue("enckey_1")
	}
	return m
}

// TestKeyProviderUpdateClearsDroppedFields checks a credential part or
// file path removed from the config is sent as "", which Core clears,
// and an unchanged path stays out (setting or changing one takes a
// super admin).
// Null means unchanged there: the dropped path would stay in effect
// (and read back into state, failing the apply as inconsistent), and a
// dropped `OvhKms` token / certificate would be merged back from the
// stored credential. The inline parts are never read back, so whenever
// the inline credential travels (a part or the bootstrap key changed),
// an `OvhKms` part the config leaves out is sent as "".
func TestKeyProviderUpdateClearsDroppedFields(t *testing.T) {
	fake, c := newFakeCore(t, map[string]fakeHandler{
		"/write/UpdateKeyProvider": respond(client.KeyProvider{
			Id: "keyprov_1", Name: "okms", Kind: "OvhKms", Endpoint: "https://eu-west-rbx.okms.ovh.net",
			CreatedAt: testTime, UpdatedAt: testTime,
		}),
	})
	r := &keyProviderResource{baseResource{client: c}}
	token, cert := ptr("token"), ptr("-----BEGIN CERTIFICATE-----")
	tokenPath, certPath, keyPath := ptr("/run/okms-token"), ptr("/run/okms.pem"), ptr("/run/okms.key")
	cleared := ptr("")
	cases := []struct {
		name           string
		prior, planned keyProviderModel
		// want is the expected value of each listed body field (nil =
		// left out or sent as null, both meaning unchanged).
		want map[string]*string
	}{
		{
			"token path dropped (mTLS only)",
			keyProviderValue(nil, nil, tokenPath, certPath, nil),
			keyProviderValue(nil, nil, nil, certPath, nil),
			map[string]*string{"token_path": cleared, "certificate_path": nil, "certificate_key_path": nil},
		},
		{
			"key path dropped (combined PEM)",
			keyProviderValue(nil, nil, nil, certPath, keyPath),
			keyProviderValue(nil, nil, nil, certPath, nil),
			map[string]*string{"token_path": nil, "certificate_path": nil, "certificate_key_path": cleared},
		},
		{
			"certificate paths dropped (token only)",
			keyProviderValue(nil, nil, tokenPath, certPath, keyPath),
			keyProviderValue(nil, nil, tokenPath, nil, nil),
			map[string]*string{"token_path": nil, "certificate_path": cleared, "certificate_key_path": cleared},
		},
		{
			"paths unchanged",
			keyProviderValue(nil, nil, tokenPath, certPath, keyPath),
			keyProviderValue(nil, nil, tokenPath, certPath, keyPath),
			map[string]*string{"token_path": nil, "certificate_path": nil, "certificate_key_path": nil},
		},
		{
			"token path moved",
			keyProviderValue(nil, nil, tokenPath, certPath, keyPath),
			keyProviderValue(nil, nil, ptr("/run/okms-token-2"), certPath, keyPath),
			map[string]*string{"token_path": ptr("/run/okms-token-2"), "certificate_path": nil, "certificate_key_path": nil},
		},
		{
			"inline certificate dropped",
			keyProviderValue(token, cert, nil, nil, nil),
			keyProviderValue(token, nil, nil, nil, nil),
			map[string]*string{"credential": token, "certificate": cleared},
		},
		{
			"inline token dropped",
			keyProviderValue(token, cert, nil, nil, nil),
			keyProviderValue(nil, cert, nil, nil, nil),
			map[string]*string{"credential": cleared, "certificate": cert},
		},
		{
			// State holds no write-only part after an import, yet Core
			// may store a certificate: the part the config leaves out is
			// cleared all the same, not merged back.
			"inline after an import",
			keyProviderValue(nil, nil, nil, nil, nil),
			keyProviderValue(token, nil, nil, nil, nil),
			map[string]*string{"credential": token, "certificate": cleared},
		},
		{
			// Unchanged, the inline credential stays out altogether.
			"inline token only, unchanged",
			keyProviderValue(token, nil, nil, nil, nil),
			keyProviderValue(token, nil, nil, nil, nil),
			map[string]*string{"credential": nil, "certificate": nil, "encryption_key": nil},
		},
		{
			"inline token and certificate, unchanged",
			keyProviderValue(token, cert, nil, nil, nil),
			keyProviderValue(token, cert, nil, nil, nil),
			map[string]*string{"credential": nil, "certificate": nil, "encryption_key": nil},
		},
		{
			"inline certificate added",
			keyProviderValue(token, nil, nil, nil, nil),
			keyProviderValue(token, cert, nil, nil, nil),
			map[string]*string{"credential": token, "certificate": cert, "encryption_key": ptr("enckey_1")},
		},
		{
			// A new bootstrap key with a changed part sends the whole
			// configured credential under it (a new key alone moves the
			// stored one, TestProviderCredentialKeyMoves).
			"inline certificate dropped, other bootstrap key",
			keyProviderValue(token, cert, nil, nil, nil),
			func() keyProviderModel {
				v := keyProviderValue(token, nil, nil, nil, nil)
				v.EncryptionKey = types.StringValue("enckey_2")
				return v
			}(),
			map[string]*string{"credential": token, "certificate": cleared, "encryption_key": ptr("enckey_2")},
		},
		{
			// The inline credential is dropped by the switch to files
			// itself, not by a clear.
			"inline to files",
			keyProviderValue(token, cert, nil, nil, nil),
			keyProviderValue(nil, nil, nil, certPath, nil),
			map[string]*string{"token_path": nil, "certificate_path": certPath, "certificate_key_path": nil},
		},
		{
			// Switching to inline clears every path server side.
			"files to inline",
			keyProviderValue(nil, nil, tokenPath, certPath, nil),
			keyProviderValue(token, nil, nil, nil, nil),
			map[string]*string{"credential": token, "certificate": cleared},
		},
	}
	for _, uc := range cases {
		fake.reset()
		if _, diags := runUpdate(t, r, uc.prior, uc.planned); diags.HasError() {
			t.Fatalf("%s: %v", uc.name, diags)
		}
		body := fake.sent("/write/UpdateKeyProvider")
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

// TestKeyProviderUpdateNeverClearsForOtherKinds checks `certificate` /
// the certificate paths are never sent for a `Vault` provider (they
// only apply to `OvhKms`), and a dropped `Vault` inline token is only
// replaced by the switch to its token file.
func TestKeyProviderUpdateNeverClearsForOtherKinds(t *testing.T) {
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
	for _, uc := range []struct {
		name           string
		prior, planned keyProviderModel
	}{
		{"inline", inline, inline},
		{"inline to files", inline, files},
		{"files to inline", files, inline},
	} {
		fake.reset()
		if _, diags := runUpdate(t, r, uc.prior, uc.planned); diags.HasError() {
			t.Fatalf("%s: %v", uc.name, diags)
		}
		body := fake.sent("/write/UpdateKeyProvider")
		for field, value := range body {
			if value == "" {
				t.Errorf("%s: %s sent as \"\": %v", uc.name, field, body)
			}
		}
	}
}

// TestKeyProviderUpdateResendsCredentialOnNewEndpoint checks an
// `OvhKms` update moving `endpoint` carries the complete configured
// credential: every configured path with its value, even unchanged (a
// path the config dropped is cleared), or exactly the configured
// inline parts. Core refuses a new endpoint otherwise, so the stored
// credential never reaches it.
func TestKeyProviderUpdateResendsCredentialOnNewEndpoint(t *testing.T) {
	fake, c := newFakeCore(t, map[string]fakeHandler{
		"/write/UpdateKeyProvider": respond(client.KeyProvider{
			Id: "keyprov_1", Name: "okms", Kind: "OvhKms", Endpoint: "https://eu-west-gra.okms.ovh.net",
			CreatedAt: testTime, UpdatedAt: testTime,
		}),
	})
	r := &keyProviderResource{baseResource{client: c}}
	token, cert := ptr("token"), ptr("-----BEGIN CERTIFICATE-----")
	tokenPath, certPath, keyPath := ptr("/run/okms-token"), ptr("/run/okms.pem"), ptr("/run/okms.key")
	cleared := ptr("")
	moved := func(v keyProviderModel) keyProviderModel {
		v.Endpoint = types.StringValue("https://eu-west-gra.okms.ovh.net")
		return v
	}
	cases := []struct {
		name           string
		prior, planned keyProviderModel
		// want is the expected value of each listed body field (nil =
		// sent as null, meaning unchanged); unlisted credential fields
		// must stay out.
		want map[string]*string
	}{
		{
			"files unchanged",
			keyProviderValue(nil, nil, tokenPath, certPath, keyPath),
			moved(keyProviderValue(nil, nil, tokenPath, certPath, keyPath)),
			map[string]*string{"token_path": tokenPath, "certificate_path": certPath, "certificate_key_path": keyPath},
		},
		{
			"certificate file only",
			keyProviderValue(nil, nil, nil, certPath, nil),
			moved(keyProviderValue(nil, nil, nil, certPath, nil)),
			map[string]*string{"token_path": nil, "certificate_path": certPath, "certificate_key_path": nil},
		},
		{
			"token file dropped",
			keyProviderValue(nil, nil, tokenPath, certPath, nil),
			moved(keyProviderValue(nil, nil, nil, certPath, nil)),
			map[string]*string{"token_path": cleared, "certificate_path": certPath, "certificate_key_path": nil},
		},
		{
			"inline token",
			keyProviderValue(token, nil, nil, nil, nil),
			moved(keyProviderValue(token, nil, nil, nil, nil)),
			map[string]*string{"credential": token, "certificate": cleared, "certificate_key": nil, "encryption_key": ptr("enckey_1")},
		},
		{
			"inline token and certificate",
			keyProviderValue(token, cert, nil, nil, nil),
			moved(keyProviderValue(token, cert, nil, nil, nil)),
			map[string]*string{"credential": token, "certificate": cert, "certificate_key": nil, "encryption_key": ptr("enckey_1")},
		},
		{
			// A plain admin's way to repoint a file-based provider.
			"files to inline",
			keyProviderValue(nil, nil, tokenPath, nil, nil),
			moved(keyProviderValue(token, nil, nil, nil, nil)),
			map[string]*string{"credential": token, "certificate": cleared, "certificate_key": nil, "encryption_key": ptr("enckey_1")},
		},
	}
	credentialFields := []string{"credential", "certificate", "certificate_key", "encryption_key", "token_path", "certificate_path", "certificate_key_path"}
	for _, uc := range cases {
		fake.reset()
		if _, diags := runUpdate(t, r, uc.prior, uc.planned); diags.HasError() {
			t.Fatalf("%s: %v", uc.name, diags)
		}
		body := fake.sent("/write/UpdateKeyProvider")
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
