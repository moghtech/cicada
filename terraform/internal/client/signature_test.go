package client

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"

	"golang.org/x/crypto/chacha20poly1305"
)

// Throwaway keys of the cross-language test vector, shared with
// cicada_client (client/rs/src/request.rs
// the_cross_language_signature_vector_verifies).
const (
	vectorClientPrivate = "MC4CAQAwBQYDK2VuBCIEIP8bd52uKstjL1QZat+i5Y/aABuKKexAWH2sPRlzXvsA"
	vectorClientPublic  = "MCowBQYDK2VuAyEAwRo9XrP09PWCyhRx4XU6CTS25fUbwYrhYRDHVidVOnw="
	vectorServerPrivate = "MC4CAQAwBQYDK2VuBCIEICUrB68BfYHLCVHbSMVZNaTq1yk/xRf6c4TZ6mP/DWAR"
	vectorServerPublic  = "MCowBQYDK2VuAyEAzeht0snXPC7NAZFi+Q4/JN8XPi57G0mbXQmHQDgnEmA="
)

// An X25519 key pair written by `openssl genpkey -algorithm X25519`
// and `openssl pkey -pubout` (throwaway).
const (
	opensslPrivatePem = `-----BEGIN PRIVATE KEY-----
MC4CAQAwBQYDK2VuBCIEIOCIgBOOthsqSamuHwi+AGlyrqp9SrJu9SzH/yftK6hF
-----END PRIVATE KEY-----
`
	opensslPublicPem = `-----BEGIN PUBLIC KEY-----
MCowBQYDK2VuAyEAK5LAD4/zmsum+AyYhCEVK+eAEsBC3eJXi0T9OTrxLWk=
-----END PUBLIC KEY-----
`
	opensslPublic = "MCowBQYDK2VuAyEAK5LAD4/zmsum+AyYhCEVK+eAEsBC3eJXi0T9OTrxLWk="
)

func mustPrivate(t *testing.T, s string) [32]byte {
	t.Helper()
	k, err := parsePrivateKey(s)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func mustPublic(t *testing.T, s string) [32]byte {
	t.Helper()
	k, err := parsePublicKey(s)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func (s *symmetricState) decryptAndHash(ciphertext []byte) ([]byte, error) {
	aead, err := chacha20poly1305.New(s.k[:])
	if err != nil {
		return nil, err
	}
	p, err := aead.Open(nil, s.nonce(), ciphertext, s.h[:])
	if err != nil {
		return nil, err
	}
	s.n++
	s.mixHash(ciphertext)
	return p, nil
}

// verifySignature is the responder side, what Core does with a signed
// request: the signer's spki base64 public key, or an error.
func verifySignature(serverPrivate [32]byte, signature, method, pathAndQuery string, timestampMs int64, body []byte) (string, error) {
	msg, err := b64.DecodeString(signature)
	if err != nil {
		return "", err
	}
	if len(msg) != signatureLen {
		return "", fmt.Errorf("signature is %d bytes, expected %d", len(msg), signatureLen)
	}
	server, err := ecdh.X25519().NewPrivateKey(serverPrivate[:])
	if err != nil {
		return "", err
	}
	s := newSymmetricState()
	s.mixHash([]byte(prologue(method, pathAndQuery, timestampMs, body)))
	s.mixHash(server.PublicKey().Bytes())
	re := msg[:32]
	s.mixHash(re)
	dh, err := x25519(serverPrivate[:], re)
	if err != nil {
		return "", err
	}
	s.mixKey(dh)
	rs, err := s.decryptAndHash(msg[32:80])
	if err != nil {
		return "", err
	}
	if err := checkRawPublicKey(rs); err != nil {
		return "", err
	}
	if dh, err = x25519(serverPrivate[:], rs); err != nil {
		return "", err
	}
	s.mixKey(dh)
	payload, err := s.decryptAndHash(msg[80:])
	if err != nil {
		return "", err
	}
	if len(payload) != 0 {
		return "", errors.New("non empty payload")
	}
	pub, err := ecdh.X25519().NewPublicKey(rs)
	if err != nil {
		return "", err
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return "", err
	}
	return b64.EncodeToString(der), nil
}

// TestSnowVector pins the signer byte for byte to Rust's (snow, through
// mogh_auth_client::signature::sign_request): with the ephemeral key
// fixed, the signature must be exactly the one snow wrote.
func TestSnowVector(t *testing.T) {
	body := []byte(`{"type":"GetVersion","params":{}}`)
	const ts = int64(1758800000000)
	wantPrologue := "POST|/read/GetVersion|1758800000000|9a32eb668c1e00294f355cdd9afcf4be7a1e014327deee6c830b70490c9b8f47"
	if got := prologue("post", "/read/GetVersion", ts, body); got != wantPrologue {
		t.Fatalf("prologue = %q, want %q", got, wantPrologue)
	}
	ephemeral, _ := hex.DecodeString("e5f6cbcfe77874ea517a3762d2f1ea962a6c5b1acc0e2964c70fb8b7c666f9f4")
	const want = "TTzDPpkGmOBB7aGeWM6BsxKY/vTUZP9ii+yTxHo+1VnMVcr164Voi4A8FJFjNQJ9Mqpaw2JeA12pDcf+Yc/kZq3e30pNIJM+J/CpCfr3AalyaFBlprLXJjZffmde6Xnx"
	got, err := signRequest(bytes.NewReader(ephemeral), mustPrivate(t, vectorClientPrivate),
		mustPublic(t, vectorServerPublic), "POST", "/read/GetVersion", ts, body)
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("signature = %s, want snow's %s", got, want)
	}
	if len(got) != 128 {
		t.Errorf("signature length %d, want 128", len(got))
	}
}

// TestRustSignatures verifies signatures mogh_auth_client's
// sign_request made (random ephemeral keys) with this package's
// responder, and refuses each with the request changed.
func TestRustSignatures(t *testing.T) {
	cases := []struct {
		method, path string
		ts           int64
		body         string
		signature    string
	}{
		{"POST", "/read/GetVersion", 1758800000000, `{}`,
			"ruE2qjYyzJtOTtsUrddR7+3OYp8Qz8w0X9dTi9axPTBtS6MG9Sye7qqRPR0kCQ04HjCVDIqRIdaQNu7+KkEdud/zdwSV9XKkxm7UlFp26Ie2i+WDKxK1+zk2JsdexDoO"},
		{"POST", "/auth/manage/CreateTrustedIssuer", 1758800012345, `{"name":"ümlaut","audiences":["x"]}`,
			"On7jg06pBS/lUyOGK7hRfE5vn8+MbZUeVAeaKiRpQBNFhxQtDp7Aixs6UWIlNcodDRnsIa6aYYf9JfMR8O530F3TYgI8ZFnTm6RcHt21/VZCDZU4XJwsq/2M/GRJgBhj"},
		{"GET", "/read/GetVersion?x=1&y=a%20b", 1, ``,
			"0b8YSlInRFfIXuduBSOJn37cb+hU6+mCIqMjD25ouiQKRuk3d7fdmREkxzjEOPAHtSW8L/syXzUnyDRgqrwDplqiT0gzeBVsuVeBzJaMILW5znA/V7KQG5FsPPpdStKN"},
	}
	server := mustPrivate(t, vectorServerPrivate)
	for _, c := range cases {
		signer, err := verifySignature(server, c.signature, c.method, c.path, c.ts, []byte(c.body))
		if err != nil {
			t.Errorf("%s %s: %v", c.method, c.path, err)
			continue
		}
		if signer != vectorClientPublic {
			t.Errorf("%s %s: signer %s, want %s", c.method, c.path, signer, vectorClientPublic)
		}
		for name, mutate := range map[string]func() error{
			"path": func() error {
				_, err := verifySignature(server, c.signature, c.method, c.path+"x", c.ts, []byte(c.body))
				return err
			},
			"timestamp": func() error {
				_, err := verifySignature(server, c.signature, c.method, c.path, c.ts+1, []byte(c.body))
				return err
			},
			"body": func() error {
				_, err := verifySignature(server, c.signature, c.method, c.path, c.ts, []byte(c.body+" "))
				return err
			},
			"method": func() error {
				_, err := verifySignature(server, c.signature, "PUT", c.path, c.ts, []byte(c.body))
				return err
			},
		} {
			if mutate() == nil {
				t.Errorf("%s %s: a changed %s still verifies", c.method, c.path, name)
			}
		}
	}
}

// TestSignRoundTrip signs with random ephemerals: each signature differs
// (Core refuses one it has seen), and each verifies as the signer.
func TestSignRoundTrip(t *testing.T) {
	client := mustPrivate(t, opensslPrivatePem)
	serverPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var server [32]byte
	copy(server[:], serverPriv.Bytes())
	var serverPub [32]byte
	copy(serverPub[:], serverPriv.PublicKey().Bytes())
	body := make([]byte, 100_000)
	_, _ = rand.Read(body)
	seen := map[string]bool{}
	for i := range 5 {
		sig, err := signRequest(rand.Reader, client, serverPub, "POST", "/write/UpdateNode", int64(i), body)
		if err != nil {
			t.Fatal(err)
		}
		if seen[sig] {
			t.Fatal("a signature repeated")
		}
		seen[sig] = true
		signer, err := verifySignature(server, sig, "POST", "/write/UpdateNode", int64(i), body)
		if err != nil || signer != opensslPublic {
			t.Fatalf("signer %q, err %v", signer, err)
		}
	}
	// Signed for another server key: not valid at this one.
	sig, _ := signRequest(rand.Reader, client, mustPublic(t, vectorServerPublic), "POST", "/read", 0, nil)
	if _, err := verifySignature(server, sig, "POST", "/read", 0, nil); err == nil {
		t.Error("a signature for another server key verifies")
	}
}

func TestParseKeys(t *testing.T) {
	// Every accepted form of a private key derives the matching public key.
	vectorPem := "-----BEGIN PRIVATE KEY-----\n" + vectorClientPrivate + "\n-----END PRIVATE KEY-----\n"
	for _, c := range []struct{ private, public string }{
		{vectorClientPrivate, vectorClientPublic},
		{"  " + vectorClientPrivate + "\n", vectorClientPublic},
		{vectorPem, vectorClientPublic},
		{opensslPrivatePem, opensslPublic},
		{pkcs8V2(t, mustPrivate(t, opensslPrivatePem)), opensslPublic},
	} {
		key, err := parsePrivateKey(c.private)
		if err != nil {
			t.Errorf("%q: %v", c.private, err)
			continue
		}
		if pub, _ := spkiPublicKey(key); pub != c.public {
			t.Errorf("%q: public key %s, want %s", c.private, pub, c.public)
		}
	}
	if mustPublic(t, opensslPublicPem) != mustPublic(t, opensslPublic) {
		t.Error("a PEM public key reads differently from its base64")
	}

	_, edKey, _ := ed25519.GenerateKey(rand.Reader)
	edDer, _ := x509.MarshalPKCS8PrivateKey(edKey)
	var zero [32]byte
	for name, private := range map[string]string{
		"empty":          "  ",
		"raw scalar":     "raw-test-key-0123456789abcdefgh",
		"not base64":     strings.Repeat("!", 64),
		"a public key":   vectorClientPublic,
		"ed25519":        base64.StdEncoding.EncodeToString(edDer),
		"all zero":       pkcs8V2(t, zero),
		"broken pem":     "-----BEGIN PRIVATE KEY-----\nnope",
		"trailing bytes": base64.StdEncoding.EncodeToString(append(mustDecode(vectorClientPrivate), 0)),
	} {
		if _, err := parsePrivateKey(private); err == nil {
			t.Errorf("%s: accepted as a private key", name)
		}
	}

	spki := func(raw []byte) string {
		// The fixed spki der prefix of an X25519 key, then the raw key.
		return base64.StdEncoding.EncodeToString(append(mustDecode("MCowBQYDK2VuAyEA"), raw...))
	}
	edPub, _ := x509.MarshalPKIXPublicKey(edKey.Public())
	for i, p := range lowOrderPoints {
		if _, err := parsePublicKey(spki(p[:])); err == nil {
			t.Errorf("low order point %d accepted", i)
		}
	}
	nonCanonical := bytes.Repeat([]byte{0xff}, 32)
	for name, public := range map[string]string{
		"empty":         "",
		"ed25519":       base64.StdEncoding.EncodeToString(edPub),
		"non canonical": spki(nonCanonical),
		"a private key": vectorClientPrivate,
		"html":          "<!doctype html><html></html>",
	} {
		if _, err := parsePublicKey(public); err == nil {
			t.Errorf("%s: accepted as a public key", name)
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

// pkcs8V2 wraps a raw key as pkcs8 v2 (rfc 5958, with the public key),
// base64 der.
func pkcs8V2(t *testing.T, raw [32]byte) string {
	t.Helper()
	// SEQUENCE { INTEGER 1, SEQUENCE { OID 1.3.101.110 },
	//   OCTET STRING { OCTET STRING raw }, [1] BIT STRING pub }
	pub := make([]byte, 32)
	if priv, err := ecdh.X25519().NewPrivateKey(raw[:]); err == nil {
		pub = priv.PublicKey().Bytes()
	}
	inner := append([]byte{0x02, 0x01, 0x01, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e, 0x04, 0x22, 0x04, 0x20}, raw[:]...)
	inner = append(inner, 0x81, 0x21, 0x00)
	inner = append(inner, pub...)
	return base64.StdEncoding.EncodeToString(append([]byte{0x30, byte(len(inner))}, inner...))
}

// fakeSigningCore verifies signed requests as Core does, with the
// vector's server key.
type fakeSigningCore struct {
	t          *testing.T
	mu         sync.Mutex
	signatures map[string]bool
	paths      []string
}

func (f *fakeSigningCore) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/public_key":
		_, _ = w.Write([]byte(vectorServerPublic))
		return
	case "/redirect":
		http.Redirect(w, r, "/read/GetVersion", http.StatusTemporaryRedirect)
		return
	}
	body, _ := io.ReadAll(r.Body)
	fail := func(msg string) {
		w.WriteHeader(http.StatusUnauthorized)
		_ = json.NewEncoder(w).Encode(map[string]any{"error": msg})
	}
	if r.Header.Get("Authorization") != "" || r.Header.Get("X-Api-Key") != "" || r.Header.Get("X-Api-Secret") != "" {
		fail("other credentials sent along")
		return
	}
	if r.Header.Get("X-Api-Type") != "User" {
		fail("x-api-type is not User")
		return
	}
	ts, err := strconv.ParseInt(r.Header.Get("X-Api-Timestamp"), 10, 64)
	if err != nil {
		fail("bad timestamp")
		return
	}
	sig := r.Header.Get("X-Api-Signature")
	signer, err := verifySignature(mustPrivate(f.t, vectorServerPrivate), sig, r.Method, r.URL.RequestURI(), ts, body)
	if err != nil {
		fail("bad signature: " + err.Error())
		return
	}
	f.mu.Lock()
	replay := f.signatures[sig]
	f.signatures[sig] = true
	f.paths = append(f.paths, r.URL.Path)
	f.mu.Unlock()
	if replay {
		fail("replayed signature")
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"version": signer})
}

func TestSignedRequests(t *testing.T) {
	core := &fakeSigningCore{t: t, signatures: map[string]bool{}}
	srv := httptest.NewServer(core)
	defer srv.Close()
	ctx := context.Background()

	// Core's key fetched from /public_key.
	c, err := New(Config{Address: srv.URL, SigningKey: vectorClientPrivate})
	if err != nil {
		t.Fatal(err)
	}
	if !c.Signs() || c.HasCorePublicKey() {
		t.Fatalf("signs %v, has core key %v", c.Signs(), c.HasCorePublicKey())
	}
	var v Version
	if err := c.Read(ctx, "GetVersion", nil, &v); err == nil {
		t.Fatal("signed without Core's public key")
	}
	if err := c.LoadCorePublicKey(ctx); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		if err := c.Read(ctx, "GetVersion", nil, &v); err != nil {
			t.Fatal(err)
		}
		if v.Version != vectorClientPublic {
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
	if fmt.Sprint(core.paths) != fmt.Sprint(want) {
		t.Errorf("paths %v, want %v", core.paths, want)
	}

	// A redirect is not followed with the signature.
	err = c.call(ctx, "/redirect", nil, nil)
	var apiErr *Error
	if !errors.As(err, &apiErr) || apiErr.Status != http.StatusTemporaryRedirect {
		t.Errorf("redirect: %v", err)
	}

	// Core's key pinned (PEM): nothing fetched.
	pinned, err := New(Config{Address: srv.URL, SigningKey: opensslPrivatePem,
		CorePublicKey: "-----BEGIN PUBLIC KEY-----\n" + vectorServerPublic + "\n-----END PUBLIC KEY-----"})
	if err != nil {
		t.Fatal(err)
	}
	if !pinned.HasCorePublicKey() {
		t.Fatal("pinned core key not set")
	}
	if err := pinned.Read(ctx, "GetVersion", nil, &v); err != nil || v.Version != opensslPublic {
		t.Fatalf("pinned: %v %s", err, v.Version)
	}

	// A pinned key which is not Core's: Core refuses the signature.
	wrong, _ := New(Config{Address: srv.URL, SigningKey: vectorClientPrivate, CorePublicKey: opensslPublic})
	if err := wrong.Read(ctx, "GetVersion", nil, &v); err == nil {
		t.Error("a signature for another key was accepted")
	}
}

func TestLoadCorePublicKeyErrors(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/missing/public_key" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte("<!doctype html><html>ui</html>"))
	}))
	defer srv.Close()
	for _, address := range []string{srv.URL, srv.URL + "/missing"} {
		c, err := New(Config{Address: address, SigningKey: vectorClientPrivate})
		if err != nil {
			t.Fatal(err)
		}
		if err := c.LoadCorePublicKey(context.Background()); err == nil {
			t.Errorf("%s: loaded a core public key", address)
		}
	}
}
