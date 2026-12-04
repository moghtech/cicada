package client

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

// TestPostQuantumKeyCheckValues pins the ML-DSA-65 key derived from the
// example key of RFC 8410 to mogh_pki's (its README's check values,
// which aws-lc, Go, openssl and WebCrypto agree on): the HKDF seed, the
// key it makes, its spki der and the fingerprint, and the registration
// string of the key.
func TestPostQuantumKeyCheckValues(t *testing.T) {
	key := mustPrivate(t, vectorPrivate)
	if got := hex.EncodeToString(key.Seed()); got != "d4ee72dbf913584ad5b6d8f1f769f8ad3afe7c28cbf1d4fbe097a88f44755842" {
		t.Fatalf("Ed25519 seed %s", got)
	}
	pq, err := postQuantumKey(key)
	if err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(pq.Bytes()); got != "854d84c23e86835835d43acd2bdfc6311815611769475f59266c8933e9ff993c" {
		t.Errorf("ML-DSA-65 seed %s", got)
	}
	raw := pq.PublicKey().Bytes()
	if sum := sha256.Sum256(raw); len(raw) != 1952 ||
		hex.EncodeToString(sum[:]) != "dadd5599e6809025ab2838a5e82cec54fe0f2ad70dfd0b4981bb155b9ba86902" {
		t.Errorf("ML-DSA-65 public key: %d bytes, sha256 %x", len(raw), sum)
	}
	der := pqSpki(pq.PublicKey())
	if pqSpkiLen != 1974 || pqPublicKeyLen != 2632 {
		t.Fatalf("lengths: spki %d, base64 %d", pqSpkiLen, pqPublicKeyLen)
	}
	if len(der) != pqSpkiLen || !bytes.Equal(der[:22], pqSpkiPrefixOfCore) || !bytes.Equal(der[22:], raw) {
		t.Errorf("spki der: %d bytes, %x...", len(der), der[:min(len(der), 24)])
	}
	if got := fingerprintOf(der); got != vectorFingerprint || len(got) != FingerprintLen {
		t.Errorf("fingerprint %s, want %s", got, vectorFingerprint)
	}

	s := mustSigner(t)
	if s.publicKey != vectorPublic || s.fingerprint != vectorFingerprint || len(s.pqPublicKey) != 2632 ||
		s.pqPublicKey != b64.EncodeToString(der) {
		t.Errorf("signer: %s %s, a public key of %d characters", s.publicKey, s.fingerprint, len(s.pqPublicKey))
	}
	if _, fingerprint, err := parsePQPublicKey(s.pqPublicKey); err != nil || fingerprint != vectorFingerprint {
		t.Errorf("as Core reads X-Api-Pq-Public-Key: %s, %v", fingerprint, err)
	}

	// The registration string of the key, from each form of its private
	// key, is the public key, `.` and the fingerprint: 105 characters.
	want := vectorPublic + "." + vectorFingerprint
	for _, private := range []string{
		vectorPrivate, "-----BEGIN PRIVATE KEY-----\n" + vectorPrivate + "\n-----END PRIVATE KEY-----\n", pkcs8V2(key.Seed()),
	} {
		hybrid, err := HybridPublicKeyOf(private)
		if err != nil || hybrid.String() != want || len(hybrid.String()) != 105 ||
			hybrid.PublicKey != vectorPublic || hybrid.PostQuantum != vectorFingerprint {
			t.Errorf("HybridPublicKeyOf: %q (%v), want %q", hybrid, err, want)
		}
	}
	c, err := New(Config{Address: "https://example.com", SigningKey: vectorPrivate})
	if err != nil || c.SigningHybridPublicKey() != want || c.SigningPublicKey() != vectorPublic {
		t.Fatalf("client: %q (%v)", want, err)
	}
	if c, _ := New(Config{Address: "https://example.com", Jwt: "j"}); c.SigningHybridPublicKey() != "" || c.SigningPublicKey() != "" {
		t.Error("a client without a signing key has a registration string")
	}
	// Another seed, another key.
	other, err := HybridPublicKeyOf(opensslPrivatePem)
	if err != nil || other.PublicKey != opensslPublic || other.PostQuantum == vectorFingerprint || CheckFingerprint(other.PostQuantum) != nil {
		t.Errorf("another key: %q (%v)", other, err)
	}
	for _, private := range []string{vectorPublic, x25519Private, "short", ""} {
		if hybrid, err := HybridPublicKeyOf(private); err == nil || hybrid != (HybridPublicKey{}) {
			t.Errorf("%q: %q, want an error", private, hybrid)
		}
	}
}

// readVector reads a file of the vectors shared with mogh_auth_client
// (auth/client/rs/src/vectors, and the message its
// test_hybrid_signature_vector spells), copied to testdata.
func readVector(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// TestHybridSignatureVector checks the hybrid signer against the
// request signed with the RFC 8410 key by other implementations
// (mogh_auth_client test_hybrid_signature_vector): the message is
// theirs byte for byte, the Ed25519 half is theirs (Ed25519 signs
// deterministically), and the signatures of Go and WebCrypto verify,
// half by half, with the ML-DSA-65 key derived here (signing is
// randomized: they can be verified, not reproduced). So does every
// signature made here, which is new every time.
func TestHybridSignatureVector(t *testing.T) {
	body := []byte(`{"type":"GetUserId","params":{}}`)
	const (
		host  = "example.com"
		path  = "/read?x=1"
		ts    = int64(1718000000000)
		sent  = "1718000000000"
		nonce = "0123456789abcdef0123456789abcdef"
	)
	wantMessage := readVector(t, "hybrid_request.message")
	if got := hybridSignedMessage(vectorPublic, vectorFingerprint, host, "POST", path, ts, nonce, body); got != wantMessage {
		t.Fatalf("message = %q, want %q", got, wantMessage)
	}
	if got := string(coreHybridMessage(vectorPublic, vectorFingerprint, host, "POST", path, sent, nonce, body)); got != wantMessage {
		t.Fatalf("the fake Core's message = %q, want %q", got, wantMessage)
	}
	// The request as the classical message has it, below the two keys
	// and another first line.
	classical := strings.Split(signedMessage(host, "POST", path, ts, nonce, body), "\n")
	hybrid := strings.Split(wantMessage, "\n")
	if len(hybrid) != 9 || strings.Join(hybrid[3:], "\n") != strings.Join(classical[1:], "\n") || hybrid[0] == classical[0] {
		t.Errorf("message lines %q", hybrid)
	}

	s := mustSigner(t)
	// The Ed25519 half of every implementation's.
	const ed25519Half = "XuZkbiL/JDk686Ke5E5SLjugNxWD7WPG/uw3wNxqY2StBXUj/eepW6EH/XfFrlC7ehLjjqXapVO2jTlYbtVSBQ=="
	if got := b64.EncodeToString(ed25519.Sign(s.ed25519, []byte(wantMessage))); got != ed25519Half {
		t.Errorf("Ed25519 half %s, want %s", got, ed25519Half)
	}
	ours, err := signRequestHybrid(s, host, "POST", path, ts, nonce, body)
	if err != nil {
		t.Fatal(err)
	}
	again, err := signRequestHybrid(s, host, "POST", path, ts, nonce, body)
	if err != nil {
		t.Fatal(err)
	}
	// 64 bytes are 85 characters and a third: the next one holds bits
	// of the ML-DSA-65 half too.
	if ours == again || ours[:85] != again[:85] || ours[:85] != ed25519Half[:85] {
		t.Error("the ML-DSA-65 half is the same twice, or the Ed25519 half differs")
	}
	pq, _, err := parsePQPublicKey(s.pqPublicKey)
	if err != nil {
		t.Fatal(err)
	}
	edKey := mustPrivate(t, vectorPrivate).Public().(ed25519.PublicKey)
	for name, signature := range map[string]string{
		"ours": ours, "ours again": again,
		"go":        readVector(t, "hybrid_request.go.b64"),
		"webcrypto": readVector(t, "hybrid_request.webcrypto.b64"),
	} {
		if len(signature) != 4500 {
			t.Errorf("%s: %d characters, want 4500", name, len(signature))
			continue
		}
		raw, err := b64.DecodeString(signature)
		if err != nil || len(raw) != hybridSignatureLen || hybridSignatureLen != 3373 {
			t.Errorf("%s: %d bytes (%v), want 3373", name, len(raw), err)
			continue
		}
		// Each half verifies on its own, over the message.
		if b64.EncodeToString(raw[:64]) != ed25519Half || !ed25519.Verify(edKey, []byte(wantMessage), raw[:64]) {
			t.Errorf("%s: the Ed25519 half does not verify", name)
		}
		if err := mldsa.Verify(pq, []byte(wantMessage), raw[64:], nil); err != nil {
			t.Errorf("%s: the ML-DSA-65 half does not verify: %v", name, err)
		}
		// And the whole as Core verifies a request.
		if fingerprint, err := verifyHybrid(vectorPublic, s.pqPublicKey, signature, host, "POST", path, sent, nonce, body); err != nil || fingerprint != vectorFingerprint {
			t.Errorf("%s: %s, %v", name, fingerprint, err)
		}
		// Neither half is a signature of anything else: the classical
		// message, another request, context or key.
		classicalMessage := coreMessage(host, "POST", path, sent, nonce, body)
		if ed25519.Verify(edKey, classicalMessage, raw[:64]) {
			t.Errorf("%s: the Ed25519 half verifies as the classical signature", name)
		}
		if mldsa.Verify(pq, []byte(wantMessage), raw[64:], &mldsa.Options{Context: "x"}) == nil ||
			mldsa.Verify(pq, classicalMessage, raw[64:], nil) == nil {
			t.Errorf("%s: the ML-DSA-65 half verifies for another message or context", name)
		}
		for what, err := range map[string]error{
			"path":   errOf(verifyHybrid(vectorPublic, s.pqPublicKey, signature, host, "POST", "/read", sent, nonce, body)),
			"host":   errOf(verifyHybrid(vectorPublic, s.pqPublicKey, signature, "other.example.com", "POST", path, sent, nonce, body)),
			"body":   errOf(verifyHybrid(vectorPublic, s.pqPublicKey, signature, host, "POST", path, sent, nonce, append(body, ' '))),
			"key":    errOf(verifyHybrid(opensslPublic, s.pqPublicKey, signature, host, "POST", path, sent, nonce, body)),
			"scheme": verifySignature(vectorPublic, b64.EncodeToString(raw[:64]), host, "POST", path, sent, nonce, body),
		} {
			if err == nil {
				t.Errorf("%s: a changed %s still verifies", name, what)
			}
		}
	}
	// Another signer's ML-DSA-65 key next to this Ed25519 key: the
	// Ed25519 half signed the fingerprint of the real one.
	other, err := newSigner(mustPrivate(t, opensslPrivatePem))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := verifyHybrid(vectorPublic, other.pqPublicKey, ours, host, "POST", path, sent, nonce, body); err == nil {
		t.Error("the signature verifies with another ML-DSA-65 key")
	}
}

// errOf is the error of a call which returns a value and an error.
func errOf[T any](_ T, err error) error { return err }

// TestHybridSignedMessage pins the hybrid message to the one
// mogh_auth_server builds (signature.rs
// test_hybrid_message_format_is_stable).
func TestHybridSignedMessage(t *testing.T) {
	const nonce = "0123456789abcdef0123456789abcdef"
	want := "MOGH2-ED25519-MLDSA65\n" + vectorPublic + "\n" + vectorFingerprint + "\nexample.com\nPOST\n/auth/manage?x=1\n1234\n" +
		nonce + "\ne3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	got := hybridSignedMessage(vectorPublic, vectorFingerprint, "example.com", "POST", "/auth/manage?x=1", 1234, nonce, nil)
	if got != want {
		t.Errorf("message = %q, want %q", got, want)
	}
	if strings.Count(got, "\n") != 8 || strings.HasSuffix(got, "\n") {
		t.Errorf("message = %q, want 9 lines", got)
	}
}

// TestParseHybridPublicKey checks the registration string is read as
// mogh_pki::pq::HybridPublicKey::parse reads it: a public key (base64
// spki der or PEM), alone or with `.` and the base64 of a 32 byte
// fingerprint, split at the last `.`, surrounding whitespace ignored.
// Every refusal is a fixed text.
func TestParseHybridPublicKey(t *testing.T) {
	pemKey := "-----BEGIN PUBLIC KEY-----\n" + vectorPublic + "\n-----END PUBLIC KEY-----\n"
	for in, want := range map[string]HybridPublicKey{
		vectorPublic:                                        {vectorPublic, ""},
		vectorPublic + "." + vectorFingerprint:              {vectorPublic, vectorFingerprint},
		" " + vectorPublic + "." + vectorFingerprint + "\n": {vectorPublic, vectorFingerprint},
		vectorPublic + " ." + vectorFingerprint:             {vectorPublic, vectorFingerprint},
		pemKey:                                              {vectorPublic, ""},
		pemKey + "." + vectorFingerprint:                    {vectorPublic, vectorFingerprint},
		opensslPublicPem:                                    {opensslPublic, ""},
	} {
		got, err := ParseHybridPublicKey(in)
		if err != nil || got != want {
			t.Errorf("%q: %+v (%v), want %+v", in, got, err, want)
		}
	}
	if got := (HybridPublicKey{vectorPublic, vectorFingerprint}).String(); got != vectorPublic+"."+vectorFingerprint {
		t.Errorf("String() = %q", got)
	}
	if got := (HybridPublicKey{PublicKey: vectorPublic}).String(); got != vectorPublic {
		t.Errorf("String() = %q", got)
	}

	raw, _ := b64.DecodeString(vectorFingerprint)
	// The 2 bits base64 has past 32 bytes are zero in its one spelling.
	loose := vectorFingerprint[:42] + "N="
	for name, c := range map[string]struct {
		in   string
		want error
	}{
		"empty":                 {"", errPublicKeyNotSpki},
		"a dot alone":           {".", errPublicKeyNotSpki},
		"no public key":         {"." + vectorFingerprint, errPublicKeyNotSpki},
		"no fingerprint":        {vectorPublic + ".", ErrFingerprint},
		"a short fingerprint":   {vectorPublic + "." + vectorFingerprint[:43], ErrFingerprint},
		"unpadded":              {vectorPublic + "." + strings.TrimSuffix(vectorFingerprint, "="), ErrFingerprint},
		"31 bytes":              {vectorPublic + "." + b64.EncodeToString(raw[:31]), ErrFingerprint},
		"33 bytes":              {vectorPublic + "." + b64.EncodeToString(append(raw, 0)), ErrFingerprint},
		"hex":                   {vectorPublic + "." + hex.EncodeToString(raw), ErrFingerprint},
		"url safe":              {vectorPublic + "." + strings.NewReplacer("+", "-", "/", "_").Replace(vectorFingerprint), ErrFingerprint},
		"loose last character":  {vectorPublic + "." + loose, ErrFingerprint},
		"two fingerprints":      {vectorPublic + "." + vectorFingerprint + "." + vectorFingerprint, errPublicKeyEncoding},
		"an X25519 key":         {x25519Public + "." + vectorFingerprint, errPublicKeyAlgorithm},
		"a private key":         {vectorPrivate, errPublicKeyNotSpki},
		"a private key, hybrid": {vectorPrivate + "." + vectorFingerprint, errPublicKeyNotSpki},
		"not base64":            {"MCow!." + vectorFingerprint, errPublicKeyEncoding},
		"a broken pem":          {"-----BEGIN PUBLIC KEY-----\nMCow", errPublicKeyEncoding},
		"the ML-DSA-65 key":     {mustSigner(t).pqPublicKey, errPublicKeyAlgorithm},
		"trailing der":          {b64.EncodeToString(append(mustDecode(vectorPublic), 0)), errPublicKeyNotSpki},
		"the fingerprint first": {vectorFingerprint + "." + vectorPublic, errPublicKeyNotSpki},
	} {
		got, err := ParseHybridPublicKey(c.in)
		if err != c.want || got != (HybridPublicKey{}) {
			t.Errorf("%s: %+v, error %v, want %v", name, got, err, c.want)
		}
	}
	if CheckFingerprint(vectorFingerprint) != nil || CheckFingerprint(loose) == nil || CheckFingerprint("") == nil {
		t.Error("CheckFingerprint")
	}
}

// mustSigner is the signer of the RFC 8410 key.
func mustSigner(t *testing.T) *signer {
	t.Helper()
	s, err := newSigner(mustPrivate(t, vectorPrivate))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// TestHybridRequests checks the requests of a client signing with both
// keys (the default) against a Core which verifies both halves: the
// six headers, each in its one form (the ML-DSA-65 public key in 2632
// characters, the signature in 4500), and Core enrolling the key on
// its first such request. From then on Core refuses the key's requests
// signed with the Ed25519 key alone, which a client set to sign that
// way is told to stop doing. A key which never signed with both still
// signs with the Ed25519 key alone (five headers).
func TestHybridRequests(t *testing.T) {
	core, srv, listen := newFakeSigningCore(t)
	ctx := context.Background()
	c, err := New(Config{Address: srv.URL, SigningKey: vectorPrivate})
	if err != nil {
		t.Fatal(err)
	}
	if c.SignatureScheme() != SignatureHybrid {
		t.Fatalf("scheme %q, want hybrid by default", c.SignatureScheme())
	}
	var v Version
	for range 2 {
		if err := c.Read(ctx, "GetVersion", nil, &v); err != nil || v.Version != vectorPublic {
			t.Fatalf("read: %v %s", err, v.Version)
		}
	}
	if err := c.Write(ctx, "UpdateNode", map[string]any{"data": strings.Repeat("ü", 50_000)}, nil); err != nil {
		t.Fatal(err)
	}
	received, accepted := core.requests()
	if len(received) != 3 || len(accepted) != 3 {
		t.Fatalf("received %d requests, %d accepted, want 3 of each", len(received), len(accepted))
	}
	for _, request := range accepted {
		if request.fingerprint != vectorFingerprint || len(request.pqPublicKey) != 2632 || len(request.signature) != 4500 ||
			request.host != listen {
			t.Errorf("%s: fingerprint %q, a %d character pq key and a %d character signature, for %q", request.path,
				request.fingerprint, len(request.pqPublicKey), len(request.signature), request.host)
		}
		if want := "X-Api-Host,X-Api-Nonce,X-Api-Pq-Public-Key,X-Api-Public-Key,X-Api-Signature,X-Api-Timestamp,X-Api-Type"; request.signedHeaders != want {
			t.Errorf("%s: headers %s, want %s", request.path, request.signedHeaders, want)
		}
	}
	if got := core.enrolledAs(vectorPublic); got != vectorFingerprint {
		t.Fatalf("enrolled as %q, want %q", got, vectorFingerprint)
	}

	// Enrolled, the key signing with the Ed25519 key alone is refused:
	// the error says the key is enrolled and the option has to go.
	classical, err := New(Config{Address: srv.URL, SigningKey: vectorPrivate, SignatureScheme: SignatureEd25519})
	if err != nil {
		t.Fatal(err)
	}
	err = classical.Read(ctx, "GetVersion", nil, &v)
	var apiErr *Error
	if !IsPostQuantumSignatureRequired(err) || !errors.As(err, &apiErr) || apiErr.Status != http.StatusUnauthorized {
		t.Fatalf("an enrolled key, Ed25519 alone: %v", err)
	}
	for _, says := range []string{"signed with the Ed25519 key alone", "enrolled for post-quantum signatures",
		"Remove `signature_scheme`", "CICADA_SIGNATURE_SCHEME", "A post-quantum signature is required"} {
		if !strings.Contains(err.Error(), says) {
			t.Errorf("the error does not say %q: %v", says, err)
		}
	}
	if received, accepted := core.requests(); len(received) != 1 || len(accepted) != 0 {
		t.Errorf("received %d, accepted %d, want the one refused", len(received), len(accepted))
	}

	// A key which never signed with both keys signs with the Ed25519 key
	// alone, five headers, and stays unenrolled.
	other, err := New(Config{Address: srv.URL, SigningKey: opensslPrivatePem, SignatureScheme: SignatureEd25519})
	if err != nil {
		t.Fatal(err)
	}
	if err := other.Read(ctx, "GetVersion", nil, &v); err != nil || v.Version != opensslPublic {
		t.Fatalf("Ed25519 alone: %v", err)
	}
	_, accepted = core.requests()
	if len(accepted) != 1 || accepted[0].pqPublicKey != "" || len(accepted[0].signature) != 88 || accepted[0].fingerprint != "" ||
		accepted[0].signedHeaders != "X-Api-Host,X-Api-Nonce,X-Api-Public-Key,X-Api-Signature,X-Api-Timestamp,X-Api-Type" {
		t.Errorf("Ed25519 alone: %+v", accepted)
	}
	if got := core.enrolledAs(opensslPublic); got != "" {
		t.Errorf("enrolled by an Ed25519 signature: %q", got)
	}
}

// TestCoreBeforePostQuantum checks a Core from before post-quantum
// signatures, which reads the hybrid signature as a malformed Ed25519
// one: the request is refused once (not sent again some other way),
// and the error points at `signature_scheme`, with which the same key
// gets through. A hybrid signature whose X-Api-Pq-Public-Key a proxy
// dropped on the way to a Core which does take them is told apart.
func TestCoreBeforePostQuantum(t *testing.T) {
	core, srv, _ := newFakeSigningCore(t)
	core.old = true
	ctx := context.Background()
	c, err := New(Config{Address: srv.URL, SigningKey: vectorPrivate})
	if err != nil {
		t.Fatal(err)
	}
	var v Version
	err = c.Read(ctx, "GetVersion", nil, &v)
	if !IsHybridSignatureRefused(err) || IsPostQuantumSignatureRequired(err) {
		t.Fatalf("a Core before post-quantum signatures: %v", err)
	}
	for _, says := range []string{"from before post-quantum signatures", "`signature_scheme = \"ed25519\"`",
		"CICADA_SIGNATURE_SCHEME=ed25519", "Upgrade Core", "X-API-SIGNATURE is not a signature (64 bytes, base64)"} {
		if !strings.Contains(err.Error(), says) {
			t.Errorf("the error does not say %q: %v", says, err)
		}
	}
	if received, accepted := core.requests(); len(received) != 1 || len(accepted) != 0 {
		t.Errorf("received %d, accepted %d, want the one refused", len(received), len(accepted))
	}
	classical, err := New(Config{Address: srv.URL, SigningKey: vectorPrivate, SignatureScheme: SignatureEd25519})
	if err != nil {
		t.Fatal(err)
	}
	if err := classical.Read(ctx, "GetVersion", nil, &v); err != nil || v.Version != vectorPublic {
		t.Fatalf("Ed25519 alone: %v", err)
	}

	// A proxy dropping the header, in front of a Core which takes
	// hybrid signatures.
	core.old = false
	dropping := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Header.Del("X-Api-Pq-Public-Key")
		r.Host = srv.Listener.Addr().String()
		core.ServeHTTP(w, r)
	}))
	defer dropping.Close()
	core.hosts = append(core.hosts, dropping.Listener.Addr().String())
	behind, err := New(Config{Address: dropping.URL, SigningKey: vectorPrivate})
	if err != nil {
		t.Fatal(err)
	}
	err = behind.Read(ctx, "GetVersion", nil, &v)
	if err == nil || IsHybridSignatureRefused(err) || !strings.Contains(err.Error(), "X-Api-Pq-Public-Key header did not reach") ||
		strings.Contains(err.Error(), "signature_scheme") {
		t.Errorf("the header dropped: %v", err)
	}
}

// TestSchemeRefusals checks which refusals the client explains, by the
// scheme it signs with: a hybrid signature refused by a Core from
// before them (or without the header it comes with), and the Ed25519
// signature alone refused for an enrolled key. Any other error, and
// these for the other scheme or another credential, pass unchanged.
func TestSchemeRefusals(t *testing.T) {
	unauthorized := func(message string) error {
		return &Error{Status: http.StatusUnauthorized, Error_: message}
	}
	const (
		old      = "X-API-SIGNATURE is not a signature (64 bytes, base64)"
		lost     = old + ": it is a hybrid signature, which comes with X-API-PQ-PUBLIC-KEY"
		required = "A post-quantum signature is required: this key is registered with its post-quantum key (or signed with it before), a request signed with the Ed25519 key alone is no longer taken. Sign with a client which makes both signatures"
		other    = "Invalid client credentials"
	)
	clients := map[string]*Client{}
	for name, cfg := range map[string]Config{
		"hybrid":  {Address: "https://x", SigningKey: vectorPrivate},
		"ed25519": {Address: "https://x", SigningKey: vectorPrivate, SignatureScheme: SignatureEd25519},
		"api key": {Address: "https://x", ApiKey: "k", ApiSecret: "s"},
	} {
		c, err := New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		clients[name] = c
	}
	for _, c := range []struct {
		client string
		err    error
		says   string // "" for the error unchanged
	}{
		{"hybrid", unauthorized(old), "from before post-quantum signatures"},
		{"hybrid", fmt.Errorf("x: %w", unauthorized(old)), "from before post-quantum signatures"},
		{"hybrid", unauthorized(lost), "did not reach Cicada Core"},
		{"hybrid", unauthorized(required), ""},
		{"hybrid", unauthorized(other), ""},
		{"hybrid", &Error{Status: http.StatusBadRequest, Error_: old}, ""},
		{"ed25519", unauthorized(required), "Remove `signature_scheme`"},
		{"ed25519", unauthorized(old), ""},
		{"ed25519", unauthorized(other), ""},
		{"api key", unauthorized(old), ""},
		{"api key", unauthorized(required), ""},
	} {
		got := clients[c.client].schemeRefusal(c.err)
		switch {
		case c.says == "" && got != c.err:
			t.Errorf("%s, %v: changed to %v", c.client, c.err, got)
		case c.says != "" && (!strings.Contains(got.Error(), c.says) || !strings.HasSuffix(got.Error(), c.err.Error())):
			t.Errorf("%s, %v: %v, want it to say %q", c.client, c.err, got, c.says)
		}
		var apiErr *Error
		if !errors.As(got, &apiErr) {
			t.Errorf("%s, %v: no longer an *Error", c.client, c.err)
		}
	}
	if !IsHybridSignatureRefused(unauthorized(old)) || IsHybridSignatureRefused(unauthorized(lost)) ||
		!IsPostQuantumSignatureRequired(unauthorized(required)) || IsPostQuantumSignatureRequired(unauthorized(other)) ||
		IsHybridSignatureRefused(&Error{Status: http.StatusForbidden, Error_: old}) {
		t.Error("the refusals are told apart wrongly")
	}
}

// TestSignatureSchemeConfig checks the schemes a client takes: hybrid
// (also for none), ed25519, nothing else.
func TestSignatureSchemeConfig(t *testing.T) {
	for scheme, want := range map[SignatureScheme]SignatureScheme{
		"": SignatureHybrid, "hybrid": SignatureHybrid, "ed25519": SignatureEd25519,
		"Hybrid": "", "ED25519": "", "mldsa": "", " hybrid": "",
	} {
		c, err := New(Config{Address: "https://x", SigningKey: vectorPrivate, SignatureScheme: scheme})
		switch {
		case want == "" && err == nil:
			t.Errorf("%q: taken", scheme)
		case want == "" && !strings.Contains(err.Error(), "signature_scheme must be"):
			t.Errorf("%q: %v", scheme, err)
		case want != "" && (err != nil || c.SignatureScheme() != want):
			t.Errorf("%q: %v, want %q", scheme, err, want)
		}
	}
}
