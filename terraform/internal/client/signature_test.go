package client

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// The key of the cross-language test vector, shared with
// mogh_auth_client (signature.rs test_signature_vector): the example
// key of RFC 8410.
const (
	vectorPrivate = "MC4CAQAwBQYDK2VwBCIEINTuctv5E1hK1bbY8fdp+K06/nwoy/HU++CXqI9EdVhC"
	vectorPublic  = "MCowBQYDK2VwAyEAGb9ECWmEzf6FQbrBZ9w7lshQhqowtrbLDFw4rXAxZuE="
	// The fingerprint of its ML-DSA-65 key (mogh_pki's README, the
	// Rust test_hybrid_signature_vector).
	vectorFingerprint = "LGZTg0UHCkNViPgfYef7dxuKnwTCAN2hye+H65uG+LM="
)

// An Ed25519 key pair written by `openssl genpkey -algorithm ed25519`
// and `openssl pkey -pubout` (throwaway).
const (
	opensslPrivatePem = `-----BEGIN PRIVATE KEY-----
MC4CAQAwBQYDK2VwBCIEIHpU8CEkGxqW8baQmNa/UwYQVOzO8dm+/F0da42l/6Ql
-----END PRIVATE KEY-----
`
	opensslPublicPem = `-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAt0ELKkFfxYXKwrUfoHtTpzS70DAI3RLlwLG1U+vL6Ag=
-----END PUBLIC KEY-----
`
	opensslPublic = "MCowBQYDK2VwAyEAt0ELKkFfxYXKwrUfoHtTpzS70DAI3RLlwLG1U+vL6Ag="
)

// An X25519 key pair, as `openssl genpkey -algorithm X25519` writes
// one: a key, of another algorithm than requests are signed with
// (throwaway).
const (
	x25519Private = "MC4CAQAwBQYDK2VuBCIEIP8bd52uKstjL1QZat+i5Y/aABuKKexAWH2sPRlzXvsA"
	x25519Public  = "MCowBQYDK2VuAyEAwRo9XrP09PWCyhRx4XU6CTS25fUbwYrhYRDHVidVOnw="
)

func mustPrivate(t *testing.T, s string) ed25519.PrivateKey {
	t.Helper()
	k, err := parsePrivateKey(s)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// addressHost is the host a client configured with address signs its
// requests for: the address as New reads it, then signingHost.
func addressHost(address string) (string, error) {
	u, err := parseAddress(strings.TrimRight(strings.TrimSpace(address), "/"))
	if err != nil {
		return "", err
	}
	return signingHost(u)
}

// coreMessage is the message Core verifies a signature over, built as
// mogh_auth_server builds it and without this package's signedMessage
// (which TestSignatureVector pins to the same literal): the host,
// timestamp and nonce are the values of their headers, as received.
func coreMessage(host, method, pathAndQuery, timestamp, nonce string, body []byte) []byte {
	return fmt.Appendf(nil, "MOGH1-ED25519\n%s\n%s\n%s\n%s\n%s\n%x",
		host, method, pathAndQuery, timestamp, nonce, sha256.Sum256(body))
}

// verifySignature is the verifier's side, what Core does with a signed
// request: an error unless signature is the one the private half of
// publicKey (base64 spki) made over the request, for host.
func verifySignature(publicKey, signature, host, method, pathAndQuery, timestamp, nonce string, body []byte) error {
	der, err := b64.DecodeString(publicKey)
	if err != nil {
		return err
	}
	parsed, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return err
	}
	key, ok := parsed.(ed25519.PublicKey)
	if !ok {
		return errors.New("not an Ed25519 public key")
	}
	sig, err := b64.DecodeString(signature)
	if err != nil {
		return err
	}
	if len(sig) != ed25519.SignatureSize {
		return fmt.Errorf("signature is %d bytes, expected %d", len(sig), ed25519.SignatureSize)
	}
	if !ed25519.Verify(key, coreMessage(host, method, pathAndQuery, timestamp, nonce, body), sig) {
		return errors.New("the signature does not verify")
	}
	return nil
}

// coreHybridMessage is the message Core verifies both halves of a
// hybrid signature over, built as mogh_auth_server builds it, without
// this package's hybridSignedMessage: the public key as
// X-Api-Public-Key has it, and the fingerprint of the key
// X-Api-Pq-Public-Key has.
func coreHybridMessage(publicKey, fingerprint, host, method, pathAndQuery, timestamp, nonce string, body []byte) []byte {
	return fmt.Appendf(nil, "MOGH2-ED25519-MLDSA65\n%s\n%s\n%s\n%s\n%s\n%s\n%s\n%x",
		publicKey, fingerprint, host, method, pathAndQuery, timestamp, nonce, sha256.Sum256(body))
}

// parsePQPublicKey reads an X-Api-Pq-Public-Key as Core does
// (mogh_auth_client::signature::parse_post_quantum_public_key): the
// base64 of the spki der of an ML-DSA-65 key, in its one form. It
// returns the key and its fingerprint (the base64 sha256 of the der).
func parsePQPublicKey(encoded string) (*mldsa.PublicKey, string, error) {
	if len(encoded) != 2632 {
		return nil, "", errors.New("not 2632 characters")
	}
	der, err := b64.DecodeString(encoded)
	if err != nil || len(der) != 1974 || !bytes.HasPrefix(der, pqSpkiPrefixOfCore) {
		return nil, "", errors.New("not the spki der of an ML-DSA-65 key")
	}
	key, err := mldsa.NewPublicKey(mldsa.MLDSA65(), der[len(pqSpkiPrefixOfCore):])
	if err != nil {
		return nil, "", err
	}
	sum := sha256.Sum256(der)
	return key, base64.StdEncoding.EncodeToString(sum[:]), nil
}

// pqSpkiPrefixOfCore is the spki header of an ML-DSA-65 public key, as
// mogh_pki spells it (hex), apart from this package's pqSpkiPrefix.
var pqSpkiPrefixOfCore, _ = hex.DecodeString("308207b2300b0609608648016503040312038207a100")

// verifyHybrid is the verifier's side of a hybrid signature, what Core
// does with a request carrying X-Api-Pq-Public-Key
// (mogh_auth_client::signature::verify_request_signature): each half
// verified on its own, the Ed25519 one with publicKey and the
// ML-DSA-65 one (empty context) with pqPublicKey, over
// coreHybridMessage. It returns the fingerprint of the ML-DSA-65 key
// which signed.
func verifyHybrid(publicKey, pqPublicKey, signature, host, method, pathAndQuery, timestamp, nonce string, body []byte) (string, error) {
	der, err := b64.DecodeString(publicKey)
	if err != nil {
		return "", err
	}
	parsed, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return "", err
	}
	key, ok := parsed.(ed25519.PublicKey)
	if !ok {
		return "", errors.New("not an Ed25519 public key")
	}
	pq, fingerprint, err := parsePQPublicKey(pqPublicKey)
	if err != nil {
		return "", err
	}
	sig, err := b64.DecodeString(signature)
	if err != nil {
		return "", err
	}
	if len(sig) != 3373 || len(signature) != 4500 {
		return "", fmt.Errorf("signature is %d bytes, expected 3373", len(sig))
	}
	message := coreHybridMessage(publicKey, fingerprint, host, method, pathAndQuery, timestamp, nonce, body)
	if !ed25519.Verify(key, message, sig[:64]) {
		return "", errors.New("the Ed25519 half does not verify")
	}
	if err := mldsa.Verify(pq, message, sig[64:], nil); err != nil {
		return "", errors.New("the ML-DSA-65 half does not verify")
	}
	return fingerprint, nil
}

// TestSignatureVector pins the signer byte for byte to Rust's
// (mogh_auth_client::signature::sign_request) and to
// `openssl pkeyutl -sign -rawin` over the message: Ed25519 signs
// deterministically, so the signature must be exactly theirs.
func TestSignatureVector(t *testing.T) {
	body := []byte(`{"type":"GetUserId","params":{}}`)
	const (
		host  = "example.com"
		path  = "/read?x=1"
		ts    = int64(1718000000000)
		nonce = "0123456789abcdef0123456789abcdef"
	)
	wantMessage := "MOGH1-ED25519\nexample.com\nPOST\n/read?x=1\n1718000000000\n" +
		"0123456789abcdef0123456789abcdef\n1063e6f54ccbb0c3e238533021c0952c1cd6c646f177a3bd44b396d640d8a0d8"
	if got := signedMessage(host, "POST", path, ts, nonce, body); got != wantMessage {
		t.Fatalf("message = %q, want %q", got, wantMessage)
	}
	if got := string(coreMessage(host, "POST", path, "1718000000000", nonce, body)); got != wantMessage {
		t.Fatalf("the fake Core's message = %q, want %q", got, wantMessage)
	}
	key := mustPrivate(t, vectorPrivate)
	if public, err := spkiPublicKey(key); err != nil || public != vectorPublic {
		t.Fatalf("public key = %s (%v), want %s", public, err, vectorPublic)
	}
	const want = "6bjRdFlvAuIZdoF5TkwRxSbdaW4hlMGmr2/b8EA7kJk8kvlXlG/dCfaJv7BdFs25rxNJNvRIrlcl7/S7YuRcAg=="
	got := signRequest(key, host, "POST", path, ts, nonce, body)
	if got != want {
		t.Fatalf("signature = %s, want %s", got, want)
	}
	if len(got) != 88 {
		t.Errorf("signature length %d, want 88", len(got))
	}

	// The public key alone verifies it, as this request for this host
	// and nothing else.
	const sent = "1718000000000"
	if err := verifySignature(vectorPublic, want, host, "POST", path, sent, nonce, body); err != nil {
		t.Fatal(err)
	}
	for name, err := range map[string]error{
		"host":        verifySignature(vectorPublic, want, "other.example.com", "POST", path, sent, nonce, body),
		"host case":   verifySignature(vectorPublic, want, "Example.com", "POST", path, sent, nonce, body),
		"port":        verifySignature(vectorPublic, want, host+":8443", "POST", path, sent, nonce, body),
		"method":      verifySignature(vectorPublic, want, host, "PUT", path, sent, nonce, body),
		"method case": verifySignature(vectorPublic, want, host, "post", path, sent, nonce, body),
		"path":        verifySignature(vectorPublic, want, host, "POST", "/read", sent, nonce, body),
		"timestamp":   verifySignature(vectorPublic, want, host, "POST", path, "1718000000001", nonce, body),
		"nonce":       verifySignature(vectorPublic, want, host, "POST", path, sent, "fedcba9876543210fedcba9876543210", body),
		"body":        verifySignature(vectorPublic, want, host, "POST", path, sent, nonce, []byte(string(body)+" ")),
		"key":         verifySignature(opensslPublic, want, host, "POST", path, sent, nonce, body),
	} {
		if err == nil {
			t.Errorf("a changed %s still verifies", name)
		}
	}
}

// TestSignedMessage pins the message to the one mogh_auth_server builds
// to verify a signature with (the cases of signature.rs
// test_message_format_is_stable).
func TestSignedMessage(t *testing.T) {
	const nonce = "0123456789abcdef0123456789abcdef"
	// No body hashes as empty input.
	want := "MOGH1-ED25519\nexample.com\nPOST\n/auth/manage?x=1\n1234\n" + nonce +
		"\ne3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	if got := signedMessage("example.com", "POST", "/auth/manage?x=1", 1234, nonce, nil); got != want {
		t.Errorf("message = %q, want %q", got, want)
	}
	want = "MOGH1-ED25519\nexample.com\nPOST\n/read\n1234\n" + nonce +
		"\n44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a"
	if got := signedMessage("example.com", "POST", "/read", 1234, nonce, []byte("{}")); got != want {
		t.Errorf("message = %q, want %q", got, want)
	}
	// Every field is signed as it is given: methods are case sensitive,
	// and the host has one form (signingHost's).
	if got := signedMessage("example.com", "post", "/read", 1234, nonce, []byte("{}")); got == want || !strings.Contains(got, "\npost\n") {
		t.Errorf("message = %q, want the method as it is given", got)
	}
	if got := signedMessage("Example.com", "POST", "/read", 1234, nonce, []byte("{}")); got == want {
		t.Errorf("message = %q, want the host as it is given", got)
	}
	// Every field is its own line, without a trailing one.
	if got := signedMessage("example.com", "GET", "/", 1, nonce, nil); strings.Count(got, "\n") != 6 || strings.HasSuffix(got, "\n") {
		t.Errorf("message = %q, want 7 lines", got)
	}
}

// TestSigningHost checks the host requests are signed for against
// mogh_auth_client::signature::url_host (the cases of its
// test_url_host an http client can have), which Core derives its own
// hosts with: whatever is signed here is what url_host makes of the
// address, and what it would spell another way is refused.
func TestSigningHost(t *testing.T) {
	for address, want := range map[string]string{
		"https://example.com":  "example.com",
		"https://example.com/": "example.com",
		"https://Example.com/": "example.com",
		"HTTPS://Example.COM":  "example.com",
		// The default port of the scheme is left out.
		"https://example.com:443":  "example.com",
		"http://example.com:80/":   "example.com",
		"https://example.com:":     "example.com",
		"https://example.com:0443": "example.com",
		// Any other port is part of the host.
		"https://example.com:8443":   "example.com:8443",
		"http://example.com:443":     "example.com:443",
		"https://example.com:80":     "example.com:80",
		"http://example.com:09120":   "example.com:9120",
		"http://localhost:9120":      "localhost:9120",
		"http://cicada-core1:9220":   "cicada-core1:9220",
		"http://cicada_core:9120":    "cicada_core:9120",
		"http://10.example.com":      "10.example.com",
		"https://example.com.":       "example.com.",
		"http://10.0.0.5:9120":       "10.0.0.5:9120",
		"http://10.0.0.5:9120/api":   "10.0.0.5:9120",
		"http://[::1]:9120":          "[::1]:9120",
		"http://[::1]:80":            "[::1]",
		"https://xn--exmple-cua.com": "xn--exmple-cua.com",
		// An IPv6 address has one spelling.
		"https://[FD00::A]/cicada":         "[fd00::a]",
		"http://[0:0:0:0:0:0:0:1]:9120":    "[::1]:9120",
		"http://[fd00:0:0:1:0:0:0:1]:9120": "[fd00:0:0:1::1]:9120",
		"http://[::FFFF:10.0.0.5]:9120":    "[::ffff:a00:5]:9120",
		"  https://example.com\n":          "example.com",
		// As long as a host gets.
		"http://" + strings.Repeat("a", 254) + ":9120": strings.Repeat("a", 254) + ":9120",
	} {
		got, err := addressHost(address)
		if err != nil || got != want {
			t.Errorf("%q: host %q (%v), want %q", address, got, err, want)
		}
		if !validHost(got) {
			t.Errorf("%q: host %q is not one X-Api-Host names", address, got)
		}
	}
	for _, address := range []string{
		// Without a scheme there is no telling the host from it, and
		// only http(s) is requested.
		"",
		"example.com",
		"example.com:9120",
		"localhost:9120",
		"/auth",
		"https://",
		"https:///read",
		"file:///etc/hosts",
		"ftp://example.com",
		"foo://example.com:80",
		"wss://example.com",
		"https://example.com:99999",
		// Requests are made to paths below the address.
		"https://example.com/auth?x=1#y",
		"https://example.com?x=1",
		"https://example.com/#",
		// A name outside of ASCII is requested in its punycode form,
		// another host than its lowercase: U+0130 and the Kelvin sign
		// U+212A lowercase to the ASCII letters `i` and `k`.
		"https://exämple.com",
		"https://cİcada.example",
		"https://c%C4%B0cada.example",
		"https://cicada.Kom",
		"https://Kicada.example:9120",
		"https://c%E2%84%AAada.example",
		// More than a name or an address.
		"https://exa mple.com",
		"https://*.example.com",
		"https://a.example.com,https://b.example.com",
		"https://exa<mple.com",
		"https://exa>mple.com",
		"https://exa]mple.com",
		"https://exa\"mple.com",
		"https://exa'mple.com",
		"https://exa+mple.com",
		"https://[example.com]",
		"http://[10.0.0.5]:9120",
		"http://" + strings.Repeat("a", 261),
		"http://" + strings.Repeat("a", 256) + ":9120",
		// url_host spells these hosts another way (or refuses them)
		// than a request to the address is made to: not signed.
		"http://127.1:9120",
		"http://0x7f.0.0.1:9120",
		"http://127.0.0.0x1:9120",
		"http://010.0.0.5:9120",
		"http://2130706433",
		"http://10.0.0.5.:9120",
		"http://1.2.3.4.5",
		"http://example.1",
		"http://[fe80::1%25eth0]:9120",
	} {
		if got, err := addressHost(address); err == nil {
			t.Errorf("%q: host %q, want an error", address, got)
		}
	}
	// No error repeats the address: it may carry userinfo.
	for _, address := range []string{
		"https://user:hunter2@exa mple.com", "ftp://user:hunter2@example.com", "https://user:hunter2@:x",
		"user:hunter2@example.com", "https://user:hunter2@example.com?x=1", "https://user:hunter2@exämple.com",
		"https://user:hunter2@exa<mple.com", "https://user:hunter2@127.1",
	} {
		if _, err := addressHost(address); err == nil || strings.Contains(err.Error(), "hunter2") || strings.Contains(err.Error(), "user") {
			t.Errorf("%q: error %v", address, err)
		}
	}

	// What X-Api-Host names (valid_host): a lowercase host[:port].
	for host, want := range map[string]bool{
		"example.com": true, "example.com:8443": true, "10.0.0.5:9120": true, "[::1]:9120": true,
		"cicada_core": true, "localhost": true, strings.Repeat("a", 260): true,
		"": false, "Example.com": false, "https://example.com": false, "example.com/auth": false,
		"example.com\nPOST": false, "example.com ": false, "*.example.com": false,
		"a.example.com,b.example.com": false, "exämple.com": false, strings.Repeat("a", 261): false,
		vectorPublic: false,
	} {
		if validHost(host) != want {
			t.Errorf("validHost(%q) = %v, want %v", host, !want, want)
		}
	}
}

// TestSignRoundTrip signs with fresh nonces: each signature differs
// (Core refuses one it has seen), and each verifies as the signer's,
// for the host it was made for alone.
func TestSignRoundTrip(t *testing.T) {
	key := mustPrivate(t, opensslPrivatePem)
	body := make([]byte, 100_000)
	_, _ = rand.Read(body)
	seen := map[string]bool{}
	hexNonce := regexp.MustCompile(`^[0-9a-f]{32}$`)
	for range 5 {
		nonce := newNonce()
		if !hexNonce.MatchString(nonce) {
			t.Fatalf("nonce %q is not 16 bytes of lowercase hex", nonce)
		}
		// The same request at the same time: only the nonce differs.
		sig := signRequest(key, "example.com:9120", "POST", "/write/UpdateNode", 7, nonce, body)
		if seen[sig] || seen[nonce] {
			t.Fatal("a signature or a nonce repeated")
		}
		seen[sig], seen[nonce] = true, true
		if err := verifySignature(opensslPublic, sig, "example.com:9120", "POST", "/write/UpdateNode", "7", nonce, body); err != nil {
			t.Fatal(err)
		}
		// Signed for another Core, or by another key: not valid here.
		if verifySignature(opensslPublic, sig, "example.com", "POST", "/write/UpdateNode", "7", nonce, body) == nil {
			t.Error("a signature for another host verifies")
		}
		if verifySignature(vectorPublic, sig, "example.com:9120", "POST", "/write/UpdateNode", "7", nonce, body) == nil {
			t.Error("a signature verifies as another key's")
		}
	}
}

// repeats reports whether text has any run of 6 characters of key
// (fewer would be met by chance, in a key made for the test).
func repeats(text, key string) bool {
	for i := 0; i+6 <= len(key); i++ {
		if strings.Contains(text, key[i:i+6]) {
			return true
		}
	}
	return false
}

func TestParseKeys(t *testing.T) {
	// Every accepted form of a private key derives the matching public key.
	vectorPem := "-----BEGIN PRIVATE KEY-----\n" + vectorPrivate + "\n-----END PRIVATE KEY-----\n"
	for _, c := range []struct{ private, public string }{
		{vectorPrivate, vectorPublic},
		{"  " + vectorPrivate + "\n", vectorPublic},
		{vectorPem, vectorPublic},
		{opensslPrivatePem, opensslPublic},
		{pkcs8V2(mustPrivate(t, opensslPrivatePem).Seed()), opensslPublic},
	} {
		key, err := parsePrivateKey(c.private)
		if err != nil {
			t.Errorf("%q: %v", c.private, err)
			continue
		}
		if pub, _ := spkiPublicKey(key); pub != c.public {
			t.Errorf("%q: public key %s, want %s", c.private, pub, c.public)
		}
		if err := CheckSigningKey(c.private); err != nil {
			t.Errorf("%q: %v", c.private, err)
		}
	}

	ecKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ecDer, _ := x509.MarshalPKCS8PrivateKey(ecKey)
	seed := mustPrivate(t, opensslPrivatePem).Seed()
	if got := pkcs8Of(0x70, seed); got != strings.Split(opensslPrivatePem, "\n")[1] {
		t.Fatalf("pkcs8Of = %s, want the key openssl wrote", got)
	}
	// Refused, each with its own fixed error: none is made of what a
	// parser says about the bytes it met, which are the key's.
	for name, c := range map[string]struct {
		private string
		want    error
	}{
		"empty":             {"  ", errKeyEmpty},
		"raw seed":          {"raw-test-key-0123456789abcdefgh", errKeyEncoding},
		"raw base64 seed":   {"0123456789abcdef0123456789abcdef", errKeyNotPKCS8},
		"raw hex seed":      {"c4a1f09e3b7d52864fe0b9d8a7c6e5f4d3c2b1a0998877665544332211ffeedd", errKeyNotPKCS8},
		"a password":        {"correct horse battery staple, forty characters", errKeyEncoding},
		"not base64":        {strings.Repeat("!", 64), errKeyEncoding},
		"a public key":      {vectorPublic, ErrPublicKey},
		"a public key pem":  {opensslPublicPem, ErrPublicKey},
		"x25519":            {x25519Private, ErrX25519Key},
		"x25519 public key": {x25519Public, ErrPublicKey},
		"x25519, 31 bytes":  {pkcs8Of(0x6e, seed[:31]), ErrX25519Key},
		"ed448":             {pkcs8Of(0x71, append(seed, seed[:25]...)), errKeyAlgorithm},
		"ecdsa":             {base64.StdEncoding.EncodeToString(ecDer), errKeyAlgorithm},
		"ed25519, 31 bytes": {pkcs8Of(0x70, seed[:31]), errKeyNotPKCS8},
		"all zero":          {pkcs8V2(make([]byte, 32)), errKeyZero},
		"all zero, v1":      {pkcs8Of(0x70, make([]byte, 32)), errKeyZero},
		"broken pem":        {"-----BEGIN PRIVATE KEY-----\nnope", errKeyPEM},
		"trailing bytes":    {base64.StdEncoding.EncodeToString(append(mustDecode(vectorPrivate), 0)), errKeyTrailing},
		"truncated":         {vectorPrivate[:60], errKeyNotPKCS8},
	} {
		_, err := parsePrivateKey(c.private)
		if err != c.want {
			t.Errorf("%s: error %v, want %v", name, err, c.want)
			continue
		}
		if CheckSigningKey(c.private) != c.want {
			t.Errorf("%s: CheckSigningKey differs from the parser", name)
		}
		// As a client is told: nothing of the key is repeated, not
		// even a few of its bytes.
		_, err = New(Config{Address: "http://x", SigningKey: c.private})
		if name == "empty" {
			continue
		}
		if err == nil || !errors.Is(err, c.want) || repeats(err.Error(), strings.TrimSpace(c.private)) {
			t.Errorf("%s: the client's error is %v", name, err)
		}
	}

	// An X25519 key is a key, of the wrong algorithm: the error says
	// which one is needed, and where one comes from.
	for _, says := range []string{"X25519", "a signing key is an Ed25519 key", "openssl genpkey -algorithm ed25519"} {
		if !strings.Contains(ErrX25519Key.Error(), says) {
			t.Errorf("x25519: error %q does not say %q", ErrX25519Key, says)
		}
	}
}

func mustDecode(s string) []byte {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

// pkcs8Of wraps key as the pkcs8 (v1) of a key of the algorithm
// 1.3.101.{oid}, base64 der: 110 (0x6e) is X25519, 112 (0x70) Ed25519,
// 113 (0x71) Ed448.
func pkcs8Of(oid byte, key []byte) string {
	// SEQUENCE { INTEGER 0, SEQUENCE { OID }, OCTET STRING { OCTET STRING key } }
	inner := []byte{0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, oid, 0x04, byte(len(key) + 2), 0x04, byte(len(key))}
	inner = append(inner, key...)
	return base64.StdEncoding.EncodeToString(append([]byte{0x30, byte(len(inner))}, inner...))
}

// pkcs8V2 wraps a seed as pkcs8 v2 (rfc 5958, with the public key),
// base64 der.
func pkcs8V2(seed []byte) string {
	// SEQUENCE { INTEGER 1, SEQUENCE { OID 1.3.101.112 },
	//   OCTET STRING { OCTET STRING seed }, [1] BIT STRING pub }
	pub := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
	inner := append([]byte{0x02, 0x01, 0x01, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20}, seed...)
	inner = append(inner, 0x81, 0x21, 0x00)
	inner = append(inner, pub...)
	return base64.StdEncoding.EncodeToString(append([]byte{0x30, byte(len(inner))}, inner...))
}

// The one form Core takes each header of a signed request in
// (mogh_auth_server's check_signed_request).
var (
	coreTimestamp = regexp.MustCompile(`^(0|[1-9][0-9]*)$`)
	coreNonce     = regexp.MustCompile(`^[A-Za-z0-9_-]{16,64}$`)
	coreHost      = regexp.MustCompile(`^[a-z0-9._:\[\]-]{1,260}$`)
)

// signedRequest is what a fakeSigningCore keeps of a request it
// received.
type signedRequest struct {
	path, host, timestamp, nonce, signature string
	// pqPublicKey is the X-Api-Pq-Public-Key of a hybrid signature, ""
	// for the Ed25519 signature alone, and fingerprint the fingerprint
	// of the ML-DSA-65 key which signed.
	pqPublicKey, fingerprint string
	// authorization is the request's Authorization header, which
	// Core passes over unless it holds a jwt.
	authorization string
	// signedHeaders are the names of the X-Api-* headers sent, sorted
	// and comma separated.
	signedHeaders string
}

// fakeSigningCore answers signed requests as Core does
// (mogh_auth_server's check_signed_request, then the signature): each
// header of a signed request given once and in its one form, a
// timestamp near its clock, the host the request is signed for
// (X-Api-Host, never where it arrived) one of its own, and then the
// signature of the sent public key over the message it builds itself
// (coreMessage, or both halves of a hybrid one over coreHybridMessage
// with the sent X-Api-Pq-Public-Key), which it has not seen before
// (its key, timestamp and nonce). A key which signed with both keys
// is enrolled, as under Core's default policy (`enrolled`): its
// fingerprint is kept, and its requests signed with the Ed25519 key
// alone, or with another ML-DSA-65 key, are refused. Its refusals are
// Core's. It answers with the signer's public key.
type fakeSigningCore struct {
	t *testing.T
	// hosts are the ones this Core is configured with (its `host` and
	// `extra_hosts`), as a client signs them.
	hosts []string
	// old makes it a Core from before post-quantum signatures, which
	// knows nothing of X-Api-Pq-Public-Key and takes the Ed25519
	// signature alone.
	old bool
	mu  sync.Mutex
	// refuseTime is how many of the next requests are answered as
	// signed at another time, whatever their timestamp.
	refuseTime int
	// seen are the requests accepted, by key, timestamp and nonce.
	seen map[string]bool
	// enrolled is the fingerprint kept for each enrolled public key.
	enrolled map[string]string
	// Every signed request received, and the ones accepted.
	received, accepted []signedRequest
}

// enrolledAs is the fingerprint the Core keeps for a public key, ""
// while it is not enrolled.
func (f *fakeSigningCore) enrolledAs(publicKey string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.enrolled[publicKey]
}

func (f *fakeSigningCore) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/redirect" {
		http.Redirect(w, r, "/read/GetVersion", http.StatusTemporaryRedirect)
		return
	}
	body, _ := io.ReadAll(r.Body)
	refuse := func(msg string) {
		w.WriteHeader(http.StatusUnauthorized)
		_ = json.NewEncoder(w).Encode(map[string]any{"error": msg})
	}
	if r.Header.Get("X-Api-Signature") == "" {
		// Core has nothing a client would need first: no request is
		// made unsigned.
		f.t.Errorf("unsigned request: %s %s", r.Method, r.URL.Path)
		refuse("not signed")
		return
	}
	// Core takes a jwt in Authorization (the Bearer scheme, or no
	// scheme) and an api key over the signature, and passes another
	// scheme over (mogh_auth_client::signature::authorization_jwt):
	// the `Basic` credentials of a proxy in front of it. A value which
	// is not visible ASCII it refuses before the signature.
	if values, ok := r.Header["Authorization"]; ok {
		value := strings.Trim(strings.Join(values, ", "), " \t")
		scheme, _, spaced := strings.Cut(strings.ReplaceAll(value, "\t", " "), " ")
		switch {
		case strings.IndexFunc(value, func(r rune) bool { return r != '\t' && (r < 0x20 || r > 0x7e) }) >= 0:
			refuse("The Authorization header is not visible ASCII")
			return
		case !spaced, strings.EqualFold(scheme, "bearer"):
			refuse("other credentials sent along")
			return
		}
	}
	if r.Header.Get("X-Api-Key") != "" || r.Header.Get("X-Api-Secret") != "" {
		refuse("other credentials sent along")
		return
	}
	if r.Header.Get("X-Api-Type") != "User" {
		refuse("x-api-type is not User")
		return
	}
	// A header of a signed request is given once.
	header := func(name string) (string, bool) {
		switch values := r.Header.Values(name); len(values) {
		case 0:
			refuse("Request headers have X-API-SIGNATURE but missing " + strings.ToUpper(name))
		case 1:
			return values[0], true
		default:
			refuse(strings.ToUpper(name) + " is given more than once")
		}
		return "", false
	}
	timestamp, ok := header("X-Api-Timestamp")
	if !ok {
		return
	}
	signedAt, err := strconv.ParseInt(timestamp, 10, 64)
	if err != nil || !coreTimestamp.MatchString(timestamp) {
		refuse("X-API-TIMESTAMP is not a unix timestamp in milliseconds")
		return
	}
	var sent []string
	for name := range r.Header {
		if strings.HasPrefix(name, "X-Api-") {
			sent = append(sent, name)
		}
	}
	slices.Sort(sent)
	request := signedRequest{
		path: r.URL.Path, host: r.Header.Get("X-Api-Host"), timestamp: timestamp,
		nonce: r.Header.Get("X-Api-Nonce"), signature: r.Header.Get("X-Api-Signature"),
		pqPublicKey: r.Header.Get("X-Api-Pq-Public-Key"), authorization: r.Header.Get("Authorization"),
		signedHeaders: strings.Join(sent, ","),
	}
	f.mu.Lock()
	refuseTime := f.refuseTime > 0
	if refuseTime {
		f.refuseTime--
	}
	f.received = append(f.received, request)
	f.mu.Unlock()
	// Core's tolerance is a second: wider here, for a slow test run.
	off := time.Now().UnixMilli() - signedAt
	if off < 0 {
		off = -off
	}
	if refuseTime {
		off = 4000
	}
	if off > 30_000 || refuseTime {
		refuse(fmt.Sprintf("Signed at a time too far from the clock of this server: "+
			"X-API-TIMESTAMP is %dms from it, 1000ms are tolerated", off))
		return
	}
	signer, ok := header("X-Api-Public-Key")
	if !ok {
		return
	}
	der, _ := b64.DecodeString(signer)
	parsed, _ := x509.ParsePKIXPublicKey(der)
	if _, isEd25519 := parsed.(ed25519.PublicKey); !isEd25519 {
		refuse("X-API-PUBLIC-KEY is not an Ed25519 public key")
		return
	}
	if stored, _ := x509.MarshalPKIXPublicKey(parsed); b64.EncodeToString(stored) != signer {
		refuse("X-API-PUBLIC-KEY is not in the form of a stored public key (base64 spki der)")
		return
	}
	nonce, ok := header("X-Api-Nonce")
	if !ok {
		return
	}
	if !coreNonce.MatchString(nonce) {
		refuse("X-API-NONCE is not 16 to 64 characters of A-Z a-z 0-9 - _")
		return
	}
	// The ML-DSA-65 key of a hybrid signature: with it, the request is
	// signed with both keys. A Core from before knows nothing of it.
	pqPublicKey := ""
	if _, hybrid := r.Header["X-Api-Pq-Public-Key"]; hybrid && !f.old {
		if pqPublicKey, ok = header("X-Api-Pq-Public-Key"); !ok {
			return
		}
		if _, _, err := parsePQPublicKey(pqPublicKey); err != nil {
			refuse("X-API-PQ-PUBLIC-KEY is not an ML-DSA-65 public key (base64 spki der)")
			return
		}
	}
	signature, ok := header("X-Api-Signature")
	if !ok {
		return
	}
	raw, err := b64.DecodeString(signature)
	switch {
	case pqPublicKey != "" && (err != nil || len(signature) != 4500 || len(raw) != 3373):
		refuse("X-API-SIGNATURE is not a hybrid signature (3373 bytes, base64), as a request with X-API-PQ-PUBLIC-KEY carries one")
		return
	case pqPublicKey == "" && (err != nil || len(signature) != 88 || len(raw) != ed25519.SignatureSize):
		// A hybrid signature whose key got lost on the way is told so,
		// by a Core which knows them.
		hint := ""
		if !f.old && err == nil && len(raw) == 3373 {
			hint = ": it is a hybrid signature, which comes with X-API-PQ-PUBLIC-KEY"
		}
		refuse("X-API-SIGNATURE is not a signature (64 bytes, base64)" + hint)
		return
	}
	// The host the client made the request for: a claim until the
	// signature verifies, and only taken as one of this Core's.
	host, ok := header("X-Api-Host")
	if !ok {
		return
	}
	if !coreHost.MatchString(host) {
		refuse("X-API-HOST is not a host as a request is signed for it (lowercase host[:port])")
		return
	}
	known := func(host string) bool {
		for _, h := range f.hosts {
			if h == host {
				return true
			}
		}
		return false
	}
	if !known(host) {
		hint := ""
		for _, port := range []string{":443", ":80"} {
			if without, cut := strings.CutSuffix(host, port); cut && known(without) && hint == "" {
				hint = " (it takes them for '" + without + "': the default port of the scheme is left out of the host)"
			}
		}
		refuse("Signed for a host this server is not configured as: '" + host +
			"' is none of the hosts it takes signed requests for" + hint)
		return
	}
	fingerprint := ""
	if pqPublicKey != "" {
		fingerprint, err = verifyHybrid(signer, pqPublicKey, signature, host, r.Method, r.URL.RequestURI(), timestamp, nonce, body)
	} else {
		err = verifySignature(signer, signature, host, r.Method, r.URL.RequestURI(), timestamp, nonce, body)
	}
	if err != nil {
		refuse("Invalid client credentials")
		return
	}
	request.fingerprint = fingerprint
	// The fingerprint kept for the key against the one which signed
	// (mogh_auth_server's check_post_quantum_pin, policy `enrolled`).
	f.mu.Lock()
	defer f.mu.Unlock()
	switch pinned := f.enrolled[signer]; {
	case pinned != "" && fingerprint == "":
		refuse("A post-quantum signature is required: this key is registered with its post-quantum key (or signed " +
			"with it before), a request signed with the Ed25519 key alone is no longer taken. Sign with a client " +
			"which makes both signatures")
		return
	case pinned != "" && fingerprint != pinned:
		refuse("Signed with another post-quantum key than the one this key is registered with")
		return
	}
	// A replay is the same key, timestamp and nonce: the ML-DSA-65 half
	// of a signature is made anew by whoever broke that algorithm.
	replayKey := signer + "|" + timestamp + "|" + nonce
	if f.seen[replayKey] {
		refuse("Invalid client credentials")
		return
	}
	f.seen[replayKey] = true
	if fingerprint != "" && f.enrolled[signer] == "" {
		f.enrolled[signer] = fingerprint
	}
	f.accepted = append(f.accepted, request)
	_ = json.NewEncoder(w).Encode(map[string]any{"version": signer})
}

// requests lists the signed requests received so far and the ones
// accepted, and forgets them.
func (f *fakeSigningCore) requests() (received, accepted []signedRequest) {
	f.mu.Lock()
	defer f.mu.Unlock()
	received, accepted = f.received, f.accepted
	f.received, f.accepted = nil, nil
	return received, accepted
}

// newFakeSigningCore serves a Core which knows itself by a name, and
// by the address it listens at (returned).
func newFakeSigningCore(t *testing.T) (*fakeSigningCore, *httptest.Server, string) {
	t.Helper()
	core := &fakeSigningCore{t: t, seen: map[string]bool{}, enrolled: map[string]string{}}
	srv := httptest.NewUnstartedServer(core)
	listen := srv.Listener.Addr().String()
	core.hosts = []string{"cicada.example.com", listen}
	srv.Start()
	t.Cleanup(srv.Close)
	return core, srv, listen
}

func TestSignedRequests(t *testing.T) {
	core, srv, listen := newFakeSigningCore(t)
	ctx := context.Background()

	// Signed for the host of the address: nothing of Core is needed
	// first.
	c, err := New(Config{Address: srv.URL, SigningKey: vectorPrivate})
	if err != nil {
		t.Fatal(err)
	}
	if !c.Signs() || c.SigningHost() != listen || c.SigningPublicKey() != vectorPublic {
		t.Fatalf("signs %v, for %q, as %q", c.Signs(), c.SigningHost(), c.SigningPublicKey())
	}
	var v Version
	for range 3 {
		if err := c.Read(ctx, "GetVersion", nil, &v); err != nil {
			t.Fatal(err)
		}
		if v.Version != vectorPublic {
			t.Fatalf("signer %s", v.Version)
		}
	}
	if err := c.Write(ctx, "UpdateNode", map[string]any{"data": strings.Repeat("ü", 50_000)}, nil); err != nil {
		t.Fatal(err)
	}
	if err := c.Manage(ctx, "CreateTrustedIssuer", map[string]any{"name": "x"}, nil); err != nil {
		t.Fatal(err)
	}
	want := []string{"/read/GetVersion", "/read/GetVersion", "/read/GetVersion", "/write/UpdateNode", "/auth/manage/CreateTrustedIssuer"}
	received, accepted := core.requests()
	if len(received) != len(want) || len(accepted) != len(want) {
		t.Fatalf("received %d requests, %d accepted, want %d of each", len(received), len(accepted), len(want))
	}
	for i, request := range accepted {
		if request.path != want[i] || request.host != listen {
			t.Errorf("request %d: %s signed for %q, want %s for %q", i, request.path, request.host, want[i], listen)
		}
	}

	// A redirect is not followed with the signature.
	err = c.call(ctx, "/redirect", nil, nil)
	var apiErr *Error
	if !errors.As(err, &apiErr) || apiErr.Status != http.StatusTemporaryRedirect {
		t.Errorf("redirect: %v", err)
	}

	// Core at a name (a PEM key): signed for the host of the address,
	// lowercase and without the default port, wherever the connection
	// goes to and whatever its Host header says.
	toCore := &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, listen)
		},
	}}
	defer toCore.CloseIdleConnections()
	named, err := New(Config{Address: "HTTP://Cicada.Example.com:80/", SigningKey: opensslPrivatePem, HttpClient: toCore})
	if err != nil {
		t.Fatal(err)
	}
	if err := named.Read(ctx, "GetVersion", nil, &v); err != nil || v.Version != opensslPublic {
		t.Fatalf("named: %v %s", err, v.Version)
	}
	if _, accepted := core.requests(); len(accepted) != 1 || accepted[0].host != "cicada.example.com" || named.SigningHost() != "cicada.example.com" {
		t.Errorf("accepted %v (signing for %q), want one request for cicada.example.com", accepted, named.SigningHost())
	}

	// An address Core is not configured with: the same key's request
	// reaches Core and is refused as that, once (it is not the time).
	for address, hint := range map[string]string{
		"http://cicada.example.com:9120": "",
		// The port is signed though it is https's default, not http's:
		// Core says which host it does take.
		"http://cicada.example.com:443": "it takes them for 'cicada.example.com'",
	} {
		other, err := New(Config{Address: address, SigningKey: opensslPrivatePem, HttpClient: toCore})
		if err != nil {
			t.Fatal(err)
		}
		err = other.Read(ctx, "GetVersion", nil, &v)
		if !IsSignedForAnotherHost(err) || IsSignedAtAnotherTime(err) || !strings.Contains(err.Error(), "'"+other.SigningHost()+"'") || !strings.Contains(err.Error(), hint) {
			t.Errorf("%s: a signature for another host: %v", address, err)
		}
		if received, accepted := core.requests(); len(received) != 1 || len(accepted) != 0 {
			t.Errorf("%s: %d requests, %d accepted, want the one refused", address, len(received), len(accepted))
		}
	}
}

// TestSignedRequestsBehindBasicAuth checks a signing key with a
// `user:password@` in the address, for a proxy in front of Core which
// asks for basic auth: net/http sends the userinfo as
// `Authorization: Basic` next to the signature, the request is signed
// for the host without the userinfo (as Core verifies it), and Core,
// which passes the Basic scheme over, accepts it. Every request path
// (read, write, manage) goes through the one send.
func TestSignedRequestsBehindBasicAuth(t *testing.T) {
	core, srv, listen := newFakeSigningCore(t)
	ctx := context.Background()
	c, err := New(Config{
		Address:    strings.Replace(srv.URL, "http://", "http://proxy:hunter2@", 1),
		SigningKey: vectorPrivate,
	})
	if err != nil {
		t.Fatal(err)
	}
	if c.SigningHost() != listen {
		t.Fatalf("signs for %q, want %q", c.SigningHost(), listen)
	}
	var v Version
	if err := c.Read(ctx, "GetVersion", nil, &v); err != nil || v.Version != vectorPublic {
		t.Fatalf("read: %v %s", err, v.Version)
	}
	if err := c.Write(ctx, "UpdateNode", map[string]any{"data": "x"}, nil); err != nil {
		t.Fatal(err)
	}
	if err := c.Manage(ctx, "CreateTrustedIssuer", map[string]any{"name": "x"}, nil); err != nil {
		t.Fatal(err)
	}
	basic := "Basic " + base64.StdEncoding.EncodeToString([]byte("proxy:hunter2"))
	received, accepted := core.requests()
	if len(received) != 3 || len(accepted) != 3 {
		t.Fatalf("received %d requests, %d accepted, want 3 of each", len(received), len(accepted))
	}
	for _, request := range accepted {
		if request.authorization != basic || request.host != listen {
			t.Errorf("%s: Authorization %q, signed for %q", request.path, request.authorization, request.host)
		}
	}
}

// TestSignedAtAnotherTime checks what happens to a request Core
// refuses for its time, which the connection may have taken to set up:
// it is sent once more, signed anew. Refused again, it is the clocks,
// and the error says so. Nothing else is sent twice.
func TestSignedAtAnotherTime(t *testing.T) {
	core, srv, _ := newFakeSigningCore(t)
	ctx := context.Background()
	c, err := New(Config{Address: srv.URL, SigningKey: vectorPrivate})
	if err != nil {
		t.Fatal(err)
	}
	refuse := func(times int) {
		core.mu.Lock()
		core.refuseTime = times
		core.mu.Unlock()
	}

	// Refused once: the second request is another one (its own nonce
	// and signature), and its answer is the call's.
	refuse(1)
	var v Version
	if err := c.Write(ctx, "UpdateNode", map[string]any{"id": "n"}, &v); err != nil || v.Version != vectorPublic {
		t.Fatalf("refused once for its time: %v %q", err, v.Version)
	}
	received, accepted := core.requests()
	if len(received) != 2 || len(accepted) != 1 || accepted[0].nonce != received[1].nonce || accepted[0].signature != received[1].signature {
		t.Fatalf("received %v, accepted %v, want two requests and the second accepted", received, accepted)
	}
	if received[0].nonce == received[1].nonce || received[0].signature == received[1].signature || received[0].path != received[1].path {
		t.Errorf("the request was not signed anew: %v", received)
	}

	// Refused twice: no third request, and the error says it is the
	// clocks (and still is Core's refusal).
	refuse(2)
	err = c.Read(ctx, "GetVersion", nil, &v)
	var apiErr *Error
	if !IsSignedAtAnotherTime(err) || IsSignedForAnotherHost(err) || !errors.As(err, &apiErr) || apiErr.Status != http.StatusUnauthorized {
		t.Fatalf("refused twice for its time: %v", err)
	}
	for _, says := range []string{"signed anew and refused again", "the clock of this machine", "signed_request_timestamp_tolerance_ms", "4000ms from it"} {
		if !strings.Contains(err.Error(), says) {
			t.Errorf("the error does not say %q: %v", says, err)
		}
	}
	if received, accepted := core.requests(); len(received) != 2 || len(accepted) != 0 {
		t.Errorf("received %d requests, %d accepted, want two refused", len(received), len(accepted))
	}

	// The next request is not held back by it.
	if err := c.Read(ctx, "GetVersion", nil, &v); err != nil {
		t.Fatal(err)
	}
	if received, _ := core.requests(); len(received) != 1 {
		t.Errorf("received %d requests, want one", len(received))
	}

	// Only a signed request is sent again: an api key's (or whatever
	// answers in Core's place with that text) is not.
	var requests atomic.Int32
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"Signed at a time too far from the clock of this server: X-API-TIMESTAMP is 4000ms from it, 1000ms are tolerated"}`))
	}))
	defer plain.Close()
	withKey, err := New(Config{Address: plain.URL, ApiKey: "k", ApiSecret: "s"})
	if err != nil {
		t.Fatal(err)
	}
	if err := withKey.Read(ctx, "GetVersion", nil, &v); !IsSignedAtAnotherTime(err) || requests.Load() != 1 || strings.Contains(err.Error(), "signed anew") {
		t.Errorf("an api key's request: %v, sent %d times", err, requests.Load())
	}
}

// TestFakeSigningCoreHeaders checks the fake Core is as strict about
// the headers of a signed request as Core is, so a client which sent
// one twice, or in another form, would not pass the tests above.
func TestFakeSigningCoreHeaders(t *testing.T) {
	core, srv, listen := newFakeSigningCore(t)
	key := mustPrivate(t, vectorPrivate)
	body := []byte(`{}`)
	// hybrid is whether send signs with both keys.
	hybrid := false
	s := mustSigner(t)
	// send makes a correctly signed request, then changes its headers.
	send := func(change func(http.Header)) string {
		t.Helper()
		timestamp := time.Now().UnixMilli()
		nonce := newNonce()
		req, err := http.NewRequest(http.MethodPost, srv.URL+"/read/GetVersion", strings.NewReader(string(body)))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("X-Api-Type", "User")
		req.Header.Set("X-Api-Public-Key", vectorPublic)
		req.Header.Set("X-Api-Host", listen)
		req.Header.Set("X-Api-Timestamp", strconv.FormatInt(timestamp, 10))
		req.Header.Set("X-Api-Nonce", nonce)
		req.Header.Set("X-Api-Signature", signRequest(key, listen, http.MethodPost, "/read/GetVersion", timestamp, nonce, body))
		if hybrid {
			signature, err := signRequestHybrid(s, listen, http.MethodPost, "/read/GetVersion", timestamp, nonce, body)
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("X-Api-Pq-Public-Key", s.pqPublicKey)
			req.Header.Set("X-Api-Signature", signature)
		}
		change(req.Header)
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		answer, _ := io.ReadAll(res.Body)
		return fmt.Sprintf("%d %s", res.StatusCode, strings.TrimSpace(string(answer)))
	}
	if answer := send(func(http.Header) {}); !strings.HasPrefix(answer, "200 ") {
		t.Fatalf("a signed request: %s", answer)
	}
	for name, c := range map[string]struct {
		change func(http.Header)
		says   string
	}{
		"host twice":           {func(h http.Header) { h.Add("X-Api-Host", listen) }, "X-API-HOST is given more than once"},
		"timestamp twice":      {func(h http.Header) { h.Add("X-Api-Timestamp", h.Get("X-Api-Timestamp")) }, "X-API-TIMESTAMP is given more than once"},
		"nonce twice":          {func(h http.Header) { h.Add("X-Api-Nonce", h.Get("X-Api-Nonce")) }, "X-API-NONCE is given more than once"},
		"public key twice":     {func(h http.Header) { h.Add("X-Api-Public-Key", vectorPublic) }, "X-API-PUBLIC-KEY is given more than once"},
		"signature twice":      {func(h http.Header) { h.Add("X-Api-Signature", h.Get("X-Api-Signature")) }, "X-API-SIGNATURE is given more than once"},
		"no host":              {func(h http.Header) { h.Del("X-Api-Host") }, "missing X-API-HOST"},
		"no nonce":             {func(h http.Header) { h.Del("X-Api-Nonce") }, "missing X-API-NONCE"},
		"no public key":        {func(h http.Header) { h.Del("X-Api-Public-Key") }, "missing X-API-PUBLIC-KEY"},
		"no timestamp":         {func(h http.Header) { h.Del("X-Api-Timestamp") }, "missing X-API-TIMESTAMP"},
		"padded timestamp":     {func(h http.Header) { h.Set("X-Api-Timestamp", "0"+h.Get("X-Api-Timestamp")) }, "X-API-TIMESTAMP is not a unix timestamp"},
		"signed timestamp":     {func(h http.Header) { h.Set("X-Api-Timestamp", "+"+h.Get("X-Api-Timestamp")) }, "X-API-TIMESTAMP is not a unix timestamp"},
		"old timestamp":        {func(h http.Header) { h.Set("X-Api-Timestamp", "1718000000000") }, "Signed at a time too far from the clock of this server"},
		"short nonce":          {func(h http.Header) { h.Set("X-Api-Nonce", "0123456789abcde") }, "X-API-NONCE is not 16 to 64 characters"},
		"x25519 public key":    {func(h http.Header) { h.Set("X-Api-Public-Key", x25519Public) }, "X-API-PUBLIC-KEY is not an Ed25519 public key"},
		"short signature":      {func(h http.Header) { h.Set("X-Api-Signature", h.Get("X-Api-Signature")[:84]) }, "X-API-SIGNATURE is not a signature"},
		"hex signature":        {func(h http.Header) { h.Set("X-Api-Signature", strings.Repeat("ab", 64)) }, "X-API-SIGNATURE is not a signature"},
		"uppercase host":       {func(h http.Header) { h.Set("X-Api-Host", "Cicada.example.com") }, "X-API-HOST is not a host as a request is signed for it"},
		"the address as host":  {func(h http.Header) { h.Set("X-Api-Host", srv.URL) }, "X-API-HOST is not a host as a request is signed for it"},
		"another host":         {func(h http.Header) { h.Set("X-Api-Host", "other.example.com") }, "Signed for a host this server is not configured as: 'other.example.com' is none of"},
		"another Core's host":  {func(h http.Header) { h.Set("X-Api-Host", "cicada.example.com") }, "Invalid client credentials"},
		"another key's":        {func(h http.Header) { h.Set("X-Api-Public-Key", opensslPublic) }, "Invalid client credentials"},
		"another nonce":        {func(h http.Header) { h.Set("X-Api-Nonce", newNonce()) }, "Invalid client credentials"},
		"another type":         {func(h http.Header) { h.Set("X-Api-Type", "Device") }, "x-api-type is not User"},
		"an api key alongside": {func(h http.Header) { h.Set("X-Api-Key", "K_k_K") }, "other credentials sent along"},
		"a jwt alongside":      {func(h http.Header) { h.Set("Authorization", "bearer eyJ.x.y") }, "other credentials sent along"},
		"a bare jwt alongside": {func(h http.Header) { h.Set("Authorization", "eyJ.x.y") }, "other credentials sent along"},
	} {
		if answer := send(c.change); !strings.HasPrefix(answer, "401 ") || !strings.Contains(answer, c.says) {
			t.Errorf("%s: answered %s, want a 401 saying %q", name, answer, c.says)
		}
	}
	if _, accepted := core.requests(); len(accepted) != 1 {
		t.Errorf("%d requests accepted, want the unchanged one alone", len(accepted))
	}

	// Signed with both keys: the ML-DSA-65 public key is given once,
	// in its one form, and goes with a hybrid signature; each half has
	// to verify.
	hybrid = true
	other := func() *signer {
		o, err := newSigner(mustPrivate(t, opensslPrivatePem))
		if err != nil {
			t.Fatal(err)
		}
		return o
	}()
	for name, c := range map[string]struct {
		change func(http.Header)
		says   string
	}{
		"pq key twice":     {func(h http.Header) { h.Add("X-Api-Pq-Public-Key", s.pqPublicKey) }, "X-API-PQ-PUBLIC-KEY is given more than once"},
		"pq key short":     {func(h http.Header) { h.Set("X-Api-Pq-Public-Key", s.pqPublicKey[:2628]) }, "X-API-PQ-PUBLIC-KEY is not an ML-DSA-65 public key"},
		"pq key as Ed":     {func(h http.Header) { h.Set("X-Api-Pq-Public-Key", vectorPublic) }, "X-API-PQ-PUBLIC-KEY is not an ML-DSA-65 public key"},
		"no pq key":        {func(h http.Header) { h.Del("X-Api-Pq-Public-Key") }, "it is a hybrid signature, which comes with X-API-PQ-PUBLIC-KEY"},
		"the Ed25519 half": {func(h http.Header) { h.Set("X-Api-Signature", h.Get("X-Api-Signature")[:86]+"==") }, "X-API-SIGNATURE is not a hybrid signature"},
		"another pq key":   {func(h http.Header) { h.Set("X-Api-Pq-Public-Key", other.pqPublicKey) }, "Invalid client credentials"},
		"another ML-DSA-65 half": {func(h http.Header) {
			raw, _ := b64.DecodeString(h.Get("X-Api-Signature"))
			raw[100] ^= 1
			h.Set("X-Api-Signature", b64.EncodeToString(raw))
		}, "Invalid client credentials"},
		"another Ed25519 half": {func(h http.Header) {
			raw, _ := b64.DecodeString(h.Get("X-Api-Signature"))
			raw[10] ^= 1
			h.Set("X-Api-Signature", b64.EncodeToString(raw))
		}, "Invalid client credentials"},
	} {
		if answer := send(c.change); !strings.HasPrefix(answer, "401 ") || !strings.Contains(answer, c.says) {
			t.Errorf("hybrid, %s: answered %s, want a 401 saying %q", name, answer, c.says)
		}
	}
	if core.enrolledAs(vectorPublic) != "" {
		t.Fatal("a refused request enrolled the key")
	}
	if answer := send(func(http.Header) {}); !strings.HasPrefix(answer, "200 ") {
		t.Fatalf("a hybrid request: %s", answer)
	}
	// Enrolled now: the Ed25519 signature alone is refused, and so is
	// another ML-DSA-65 key with a signature of its own.
	if core.enrolledAs(vectorPublic) != vectorFingerprint {
		t.Fatalf("enrolled as %q", core.enrolledAs(vectorPublic))
	}
	hybrid = false
	if answer := send(func(http.Header) {}); !strings.HasPrefix(answer, "401 ") || !strings.Contains(answer, "A post-quantum signature is required") {
		t.Errorf("an enrolled key, Ed25519 alone: answered %s", answer)
	}
	// Whoever found the Ed25519 private key signs with an ML-DSA-65 key
	// of their own: a signature which verifies, by another key.
	hybrid = true
	s = &signer{ed25519: key, publicKey: vectorPublic, pq: other.pq, pqPublicKey: other.pqPublicKey, fingerprint: other.fingerprint}
	if answer := send(func(http.Header) {}); !strings.HasPrefix(answer, "401 ") ||
		!strings.Contains(answer, "Signed with another post-quantum key than the one this key is registered with") {
		t.Errorf("an enrolled key, another ML-DSA-65 key: answered %s", answer)
	}
	if _, accepted := core.requests(); len(accepted) != 1 {
		t.Errorf("%d hybrid requests accepted, want the unchanged one alone", len(accepted))
	}
}
