package provider

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/moghtech/terraform-provider-cicada/internal/client"
)

// coreSignatures checks the signature of a signed request as Cicada
// Core does (mogh_auth_server, after the timestamp): each header given
// once, an X-Api-Pq-Public-Key in its one form, a signature of the
// size the request calls for, the host it is signed for one of Core's,
// then each half of the signature over the message Core builds itself
// (MOGH1-ED25519, or MOGH2-ED25519-MLDSA65 with the fingerprint of the
// sent ML-DSA-65 key), and a key, timestamp and nonce not seen before.
// It keeps what Core keeps: a key which signs with both keys for the
// first time is enrolled with the fingerprint of its ML-DSA-65 key,
// which the policy then holds its requests to
// (check_post_quantum_pin). Its refusals are Core's.
type coreSignatures struct {
	mu sync.Mutex
	// policy is Core's `signed_request_post_quantum_signatures`: optional,
	// enrolled (the default, also for "") or required.
	policy string
	// enrolled is the fingerprint kept for each enrolled public key.
	enrolled map[string]string
	seen     map[string]bool
	// hybrid and classical count the requests taken, by how they were
	// signed.
	hybrid, classical int
}

// enrolledAs is the fingerprint kept for a public key, "" while it is
// not enrolled.
func (s *coreSignatures) enrolledAs(publicKey string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.enrolled[publicKey]
}

// taken is how many requests were taken signed with both keys, and
// with the Ed25519 key alone.
func (s *coreSignatures) taken() (hybrid, classical int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.hybrid, s.classical
}

// set changes Core's policy.
func (s *coreSignatures) set(policy string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.policy = policy
}

// The refusals of mogh_auth_server's signature checks.
const (
	coreInvalidCredentials = "Invalid client credentials"
	corePQRequired         = "A post-quantum signature is required: this key is registered with its post-quantum " +
		"key (or signed with it before), a request signed with the Ed25519 key alone is no longer taken. Sign " +
		"with a client which makes both signatures"
	corePQRequiredOfAll = "A post-quantum signature is required: this server only takes requests signed with " +
		"both keys, of keys registered with their post-quantum key. This one is not: delete it and register it " +
		"again, with its fingerprint"
	corePQNotRegistered = "This key is registered without its post-quantum key, and this server only takes keys " +
		"which are: delete the key and register it again, with its fingerprint"
	corePQAnotherKey = "Signed with another post-quantum key than the one this key is registered with"
)

// mldsaSpkiPrefix is the spki header of an ML-DSA-65 public key, as
// mogh_pki spells it.
var mldsaSpkiPrefix, _ = hex.DecodeString("308207b2300b0609608648016503040312038207a100")

// verify is "" when Core takes r (whose body is body), signed for host
// (Core's own), and its 401 otherwise. known reports whether Core
// knows a signing key with the public key.
func (s *coreSignatures) verify(r *http.Request, body []byte, host string, known func(publicKey string) bool) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.enrolled == nil {
		s.enrolled, s.seen = map[string]string{}, map[string]bool{}
	}
	for _, name := range []string{"X-Api-Public-Key", "X-Api-Host", "X-Api-Timestamp", "X-Api-Nonce", "X-Api-Signature"} {
		if len(r.Header.Values(name)) != 1 {
			return coreInvalidCredentials
		}
	}
	if r.Header.Get("X-Api-Type") != "User" || len(r.Header.Get("X-Api-Nonce")) != 32 {
		return coreInvalidCredentials
	}
	signer := r.Header.Get("X-Api-Public-Key")
	der, _ := base64.StdEncoding.DecodeString(signer)
	parsed, _ := x509.ParsePKIXPublicKey(der)
	publicKey, ok := parsed.(ed25519.PublicKey)
	if !ok {
		return "X-API-PUBLIC-KEY is not an Ed25519 public key"
	}
	// The ML-DSA-65 key of a hybrid signature: with it, the request is
	// signed with both keys.
	var pq *mldsa.PublicKey
	fingerprint := ""
	if values, hybrid := r.Header["X-Api-Pq-Public-Key"]; hybrid {
		if len(values) != 1 {
			return "X-API-PQ-PUBLIC-KEY is given more than once"
		}
		der, err := base64.StdEncoding.DecodeString(values[0])
		if err == nil && len(der) == 1974 && bytes.HasPrefix(der, mldsaSpkiPrefix) {
			pq, err = mldsa.NewPublicKey(mldsa.MLDSA65(), der[len(mldsaSpkiPrefix):])
		}
		if err != nil || pq == nil {
			return "X-API-PQ-PUBLIC-KEY is not an ML-DSA-65 public key (base64 spki der)"
		}
		sum := sha256.Sum256(der)
		fingerprint = base64.StdEncoding.EncodeToString(sum[:])
	}
	signature, err := base64.StdEncoding.DecodeString(r.Header.Get("X-Api-Signature"))
	switch {
	case pq != nil && (err != nil || len(signature) != 3373):
		return "X-API-SIGNATURE is not a hybrid signature (3373 bytes, base64), as a request with " +
			"X-API-PQ-PUBLIC-KEY carries one"
	case pq == nil && (err != nil || len(signature) != ed25519.SignatureSize):
		hint := ""
		if err == nil && len(signature) == 3373 {
			hint = ": it is a hybrid signature, which comes with X-API-PQ-PUBLIC-KEY"
		}
		return "X-API-SIGNATURE is not a signature (64 bytes, base64)" + hint
	}
	signedFor := r.Header.Get("X-Api-Host")
	if signedFor != host {
		return "Signed for a host this server is not configured as: '" + signedFor +
			"' is none of the hosts it takes signed requests for"
	}
	lines := []string{r.Method, r.URL.RequestURI(), r.Header.Get("X-Api-Timestamp"), r.Header.Get("X-Api-Nonce"),
		fmt.Sprintf("%x", sha256.Sum256(body))}
	if pq == nil {
		message := strings.Join(append([]string{"MOGH1-ED25519", signedFor}, lines...), "\n")
		if !ed25519.Verify(publicKey, []byte(message), signature) {
			return coreInvalidCredentials
		}
	} else {
		message := strings.Join(append([]string{"MOGH2-ED25519-MLDSA65", signer, fingerprint, signedFor}, lines...), "\n")
		if !ed25519.Verify(publicKey, []byte(message), signature[:64]) ||
			mldsa.Verify(pq, []byte(message), signature[64:], nil) != nil {
			return coreInvalidCredentials
		}
	}
	if !known(signer) {
		return coreInvalidCredentials
	}
	pinned, required := s.enrolled[signer], s.policy == "required"
	switch {
	case pinned != "" && fingerprint != "" && fingerprint != pinned:
		return corePQAnotherKey
	case pinned != "" && fingerprint == "" && s.policy != "optional":
		return corePQRequired
	case pinned == "" && fingerprint != "" && required:
		return corePQNotRegistered
	case pinned == "" && fingerprint == "" && required:
		return corePQRequiredOfAll
	}
	replay := signer + "|" + r.Header.Get("X-Api-Timestamp") + "|" + r.Header.Get("X-Api-Nonce")
	if s.seen[replay] {
		return coreInvalidCredentials
	}
	s.seen[replay] = true
	if fingerprint != "" {
		s.hybrid++
		if pinned == "" {
			s.enrolled[signer] = fingerprint
		}
	} else {
		s.classical++
	}
	return ""
}

// isTestSigningKey is whether a public key is testPublicKey, the one
// signing key the test Cores know.
func isTestSigningKey(publicKey string) bool { return publicKey == testPublicKey }

// sendEd25519Alone sends the provider's credentials check to the Core
// at address signed with testSigningKey's Ed25519 key alone
// (MOGH1-ED25519, without X-Api-Pq-Public-Key), and returns Core's
// answer: the status and the body. The provider signs no request so:
// Core takes one from a key which is not enrolled, and the tests check
// with it what coreSignatures answers one.
func sendEd25519Alone(t *testing.T, address string) string {
	t.Helper()
	der, err := base64.StdEncoding.DecodeString(testSigningKey)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		t.Fatal(err)
	}
	const path, body = "/read/GetVersion", "{}"
	req, err := http.NewRequest(http.MethodPost, address+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	timestamp := strconv.FormatInt(time.Now().UnixMilli(), 10)
	nonce := make([]byte, 16)
	_, _ = rand.Read(nonce)
	message := strings.Join([]string{"MOGH1-ED25519", req.URL.Host, http.MethodPost, path, timestamp,
		hex.EncodeToString(nonce), fmt.Sprintf("%x", sha256.Sum256([]byte(body)))}, "\n")
	req.Header.Set("X-Api-Type", "User")
	req.Header.Set("X-Api-Public-Key", testPublicKey)
	req.Header.Set("X-Api-Host", req.URL.Host)
	req.Header.Set("X-Api-Timestamp", timestamp)
	req.Header.Set("X-Api-Nonce", hex.EncodeToString(nonce))
	req.Header.Set("X-Api-Signature", base64.StdEncoding.EncodeToString(
		ed25519.Sign(parsed.(ed25519.PrivateKey), []byte(message))))
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	answer, _ := io.ReadAll(res.Body)
	return fmt.Sprintf("%d %s", res.StatusCode, strings.TrimSpace(string(answer)))
}

// coreTokens keeps the api tokens of a test Core as Cicada Core keeps
// them: a CreateApiToken that the signing key signed makes one, Core
// takes it in X-Api-Token until a RevokeApiToken sent with it ends it,
// and refuses it after that (401).
type coreTokens struct {
	mu   sync.Mutex
	live map[string]bool
	// minted is the params of each CreateApiToken, and revoked counts
	// the revoked tokens.
	minted  []map[string]any
	revoked int
}

// mint makes a token for a CreateApiToken with params, and gives
// Core's answer.
func (k *coreTokens) mint(params map[string]any) map[string]any {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.live == nil {
		k.live = map[string]bool{}
	}
	k.minted = append(k.minted, params)
	token := fmt.Sprintf("T_%040d_T", len(k.minted))
	k.live[token] = true
	now := time.Now().UTC()
	return map[string]any{
		"token":       token,
		"expires":     now.Add(15 * time.Minute).Format(time.RFC3339),
		"max_expires": now.Add(24 * time.Hour).Format(time.RFC3339),
		"renewable":   true,
	}
}

// takes reports whether Core takes token.
func (k *coreTokens) takes(token string) bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.live[token]
}

// revoke ends token.
func (k *coreTokens) revoke(token string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.live[token] {
		delete(k.live, token)
		k.revoked++
	}
}

// counts is how many tokens Core made, and how many it revoked.
func (k *coreTokens) counts() (minted, revoked int) {
	k.mu.Lock()
	defer k.mu.Unlock()
	return len(k.minted), k.revoked
}

// serve answers r (with body) when it is a request of the token login:
// a request with an api token, or a signed CreateApiToken. It reports
// whether it answered r, and refused is the refusal of a token that
// Core does not take. A request with a token gets to next, unless it is
// RevokeApiToken.
func (k *coreTokens) serve(w http.ResponseWriter, r *http.Request, body []byte, next http.Handler) (answered bool, refused string) {
	if token := r.Header.Get("X-Api-Token"); token != "" {
		if !k.takes(token) {
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": coreInvalidCredentials})
			return true, coreInvalidCredentials
		}
		if r.URL.Path == "/write/RevokeApiToken" {
			k.revoke(token)
			_ = json.NewEncoder(w).Encode(map[string]any{})
			return true, ""
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		next.ServeHTTP(w, r)
		return true, ""
	}
	if r.URL.Path == "/write/CreateApiToken" {
		var params map[string]any
		_ = json.Unmarshal(body, &params)
		_ = json.NewEncoder(w).Encode(k.mint(params))
		return true, ""
	}
	return false, ""
}

// signedOnly serves next as Cicada Core serves its API: a request has
// to be signed (coreSignatures) by testSigningKey for host, or it is
// answered with Core's 401, which fails the test unless refusals are
// expected. The api tokens that the signing key makes (coreTokens) are
// taken in place of a signature.
type signedOnly struct {
	t    *testing.T
	host string
	sigs *coreSignatures
	next http.Handler
	// tokens are the api tokens of the token login.
	tokens coreTokens
	// expectRefusals answers a refused request without failing the
	// test.
	expectRefusals bool
}

func (s *signedOnly) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		s.t.Errorf("%s: unreadable body: %v", r.URL.Path, err)
	}
	if r.Header.Get("X-Api-Key") != "" || r.Header.Get("Authorization") != "" {
		s.t.Errorf("%s: not signed with the signing key alone", r.URL.Path)
	}
	// A request with a token carries no signature: the signing key
	// signs only the request that makes the token.
	if r.Header.Get("X-Api-Token") != "" && r.Header.Get("X-Api-Signature") != "" {
		s.t.Errorf("%s: signed, and sent with an api token", r.URL.Path)
	}
	if r.Header.Get("X-Api-Token") == "" {
		if refusal := s.sigs.verify(r, body, s.host, isTestSigningKey); refusal != "" {
			if !s.expectRefusals {
				s.t.Errorf("Core refused %s %s: %s", r.Method, r.URL.Path, refusal)
			}
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": refusal})
			return
		}
	}
	if answered, refused := s.tokens.serve(w, r, body, s.next); answered {
		if refused != "" && !s.expectRefusals {
			s.t.Errorf("Core refused %s %s: %s", r.Method, r.URL.Path, refused)
		}
		return
	}
	r.Body = io.NopCloser(bytes.NewReader(body))
	s.next.ServeHTTP(w, r)
}

// newSignedServer serves next for the test's lifetime behind Core's
// signature checks (signedOnly) and returns the server, its checks and
// a client signing with testSigningKey for it, with both keys.
func newSignedServer(t *testing.T, next http.Handler) (*httptest.Server, *signedOnly, *client.Client) {
	t.Helper()
	guard := &signedOnly{t: t, sigs: &coreSignatures{}, next: next}
	srv := httptest.NewUnstartedServer(guard)
	guard.host = srv.Listener.Addr().String()
	srv.Start()
	t.Cleanup(srv.Close)
	c, err := client.New(client.Config{Address: srv.URL, SigningKey: testSigningKey})
	if err != nil {
		t.Fatal(err)
	}
	return srv, guard, c
}

// newSignedClient is newSignedServer's client.
func newSignedClient(t *testing.T, next http.Handler) *client.Client {
	t.Helper()
	_, _, c := newSignedServer(t, next)
	return c
}
