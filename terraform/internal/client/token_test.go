package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// tokenCore is a test Core for the token login. A CreateApiToken that
// the key authenticates (the api key pair, or a signature) makes a
// token, a request with a token it keeps gets to answer, and a
// RevokeApiToken with a token ends it. It records each request.
type tokenCore struct {
	t  *testing.T
	mu sync.Mutex
	// live are the tokens Core takes.
	live map[string]bool
	// mints counts the tokens made, and requests lists each request:
	// its path, and the credential it came with.
	mints    int
	requests []tokenRequest
	// refuseKey answers each CreateApiToken with 401, refuseTokens each
	// request with a token.
	refuseKey, refuseTokens bool
	// noToken answers CreateApiToken without a token.
	noToken bool
	// mintGate, when set, holds each CreateApiToken until it is closed.
	mintGate chan struct{}
	// minting is signaled when a CreateApiToken arrives.
	minting chan struct{}
}

type tokenRequest struct {
	path string
	// token is the X-Api-Token, key the X-Api-Key, signed whether the
	// request is signed, and basic whether it carries the Basic
	// authorization of the userinfo.
	token, key   string
	signed       bool
	basic        bool
	body, secret string
}

func newTokenCore(t *testing.T) (*tokenCore, *httptest.Server) {
	t.Helper()
	core := &tokenCore{t: t, live: map[string]bool{}}
	srv := httptest.NewServer(core)
	t.Cleanup(srv.Close)
	return core, srv
}

func (k *tokenCore) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	token := r.Header.Get("X-Api-Token")
	k.mu.Lock()
	k.requests = append(k.requests, tokenRequest{
		path: r.URL.Path, token: token, key: r.Header.Get("X-Api-Key"), secret: r.Header.Get("X-Api-Secret"),
		signed: r.Header.Get("X-Api-Signature") != "", basic: strings.HasPrefix(r.Header.Get("Authorization"), "Basic "),
		body: string(body),
	})
	refuseKey, refuseTokens, noToken, gate, minting := k.refuseKey, k.refuseTokens, k.noToken, k.mintGate, k.minting
	known := k.live[token]
	k.mu.Unlock()
	refuse := func() {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"Invalid client credentials"}`))
	}
	if token != "" {
		if !known || refuseTokens {
			refuse()
			return
		}
		if r.URL.Path == revokeTokenPath {
			k.mu.Lock()
			delete(k.live, token)
			k.mu.Unlock()
		}
		_, _ = w.Write([]byte(`{"version":"test"}`))
		return
	}
	if r.URL.Path != createTokenPath {
		k.t.Errorf("%s: sent with the key, not with a token", r.URL.Path)
	}
	if minting != nil {
		minting <- struct{}{}
	}
	if gate != nil {
		<-gate
	}
	if refuseKey {
		refuse()
		return
	}
	if noToken {
		_, _ = w.Write([]byte(`{}`))
		return
	}
	k.mu.Lock()
	k.mints++
	minted := fmt.Sprintf("T_%040d_T", k.mints)
	k.live[minted] = true
	k.mu.Unlock()
	_ = json.NewEncoder(w).Encode(map[string]any{"token": minted, "renewable": true})
}

// revokeAll ends each token, as when Core deletes the key.
func (k *tokenCore) revokeAll() {
	k.mu.Lock()
	defer k.mu.Unlock()
	clear(k.live)
}

func (k *tokenCore) set(apply func(k *tokenCore)) {
	k.mu.Lock()
	defer k.mu.Unlock()
	apply(k)
}

// sent lists the requests so far, and forgets them.
func (k *tokenCore) sent() []tokenRequest {
	k.mu.Lock()
	defer k.mu.Unlock()
	got := k.requests
	k.requests = nil
	return got
}

func (k *tokenCore) minted() int {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.mints
}

// paths is the paths of requests.
func paths(requests []tokenRequest) string {
	out := make([]string, len(requests))
	for i, r := range requests {
		out[i] = r.path
	}
	return strings.Join(out, ", ")
}

// isolateLive makes the set of clients with a token (live) empty for
// the test, and again after it: RevokeTokens then sees only the
// clients of the test.
func isolateLive(t *testing.T) {
	t.Helper()
	empty := func() {
		live.Lock()
		clear(live.clients)
		live.Unlock()
	}
	empty()
	t.Cleanup(empty)
}

// TestTokenLoginApiKey: the api key pair authenticates one request,
// which makes the token, and the token the others. The address's
// userinfo goes along as the Basic authorization of a proxy.
func TestTokenLoginApiKey(t *testing.T) {
	isolateLive(t)
	core, srv := newTokenCore(t)
	address := strings.Replace(srv.URL, "http://", "http://proxy:pass@", 1)
	c, err := New(Config{Address: address, ApiKey: "key", ApiSecret: "secret", TokenLogin: true})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := c.Login(ctx); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		if err := c.Read(ctx, "GetVersion", nil, nil); err != nil {
			t.Fatal(err)
		}
	}
	if err := c.Manage(ctx, "GetUserId", nil, nil); err != nil {
		t.Fatal(err)
	}
	got := core.sent()
	if want := createTokenPath + ", /read/GetVersion, /read/GetVersion, /read/GetVersion, /auth/manage/GetUserId"; paths(got) != want {
		t.Fatalf("requests %q, want %q", paths(got), want)
	}
	mint := got[0]
	if mint.key != "key" || mint.secret != "secret" || mint.token != "" || !mint.basic {
		t.Errorf("the mint: key %q secret %q token %q basic %v", mint.key, mint.secret, mint.token, mint.basic)
	}
	var body map[string]any
	if err := json.Unmarshal([]byte(mint.body), &body); err != nil || body["name"] != TokenName ||
		body["ttl_seconds"] != float64(900) || len(body) != 2 {
		t.Errorf("the mint's body %s", mint.body)
	}
	for _, r := range got[1:] {
		if r.token != "T_"+strings.Repeat("0", 39)+"1_T" || r.key != "" || r.secret != "" || r.signed || !r.basic {
			t.Errorf("%s: token %q key %q secret %q signed %v basic %v", r.path, r.token, r.key, r.secret, r.signed, r.basic)
		}
	}
}

// TestTokenLoginSigningKey: the signing key signs one request, which
// makes the token, and the token authenticates the others unsigned.
func TestTokenLoginSigningKey(t *testing.T) {
	isolateLive(t)
	core, srv := newTokenCore(t)
	c, err := New(Config{Address: srv.URL, SigningKey: vectorPrivate, TokenLogin: true})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := c.Write(ctx, "UpdateSecret", map[string]any{"id": "s"}, nil); err != nil {
		t.Fatal(err)
	}
	if err := c.Read(ctx, "GetVersion", nil, nil); err != nil {
		t.Fatal(err)
	}
	got := core.sent()
	if want := createTokenPath + ", /write/UpdateSecret, /read/GetVersion"; paths(got) != want {
		t.Fatalf("requests %q, want %q", paths(got), want)
	}
	if !got[0].signed || got[0].token != "" || got[0].key != "" {
		t.Errorf("the mint: signed %v, token %q, key %q", got[0].signed, got[0].token, got[0].key)
	}
	for _, r := range got[1:] {
		if r.signed || r.token == "" {
			t.Errorf("%s: signed %v, token %q", r.path, r.signed, r.token)
		}
	}
	if !strings.Contains(got[1].body, `"id":"s"`) {
		t.Errorf("the write's body %s", got[1].body)
	}
}

// TestTokenLoginRefusedToken: a token that Core refuses (revoked, or
// ended early) is replaced once, and the request sent again with the
// new one. Requests refused together get one new token. When Core
// refuses the new token too, the refusal is the error.
func TestTokenLoginRefusedToken(t *testing.T) {
	isolateLive(t)
	core, srv := newTokenCore(t)
	c, err := New(Config{Address: srv.URL, ApiKey: "k", ApiSecret: "s", TokenLogin: true})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := c.Login(ctx); err != nil {
		t.Fatal(err)
	}
	core.sent()
	core.revokeAll()
	if err := c.Read(ctx, "GetVersion", nil, nil); err != nil {
		t.Fatal(err)
	}
	if got, want := paths(core.sent()), "/read/GetVersion, "+createTokenPath+", /read/GetVersion"; got != want {
		t.Errorf("requests %q, want %q", got, want)
	}

	// Many requests refused together: one new token.
	core.revokeAll()
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() {
			if err := c.Read(ctx, "GetVersion", nil, nil); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if minted := core.minted(); minted != 3 {
		t.Errorf("made %d tokens, want 3", minted)
	}
	core.sent()

	// Core refuses each token (a proxy drops the header): one more
	// attempt, then its refusal, which tells about the header.
	core.set(func(k *tokenCore) { k.refuseTokens = true })
	err = c.Read(ctx, "GetVersion", nil, nil)
	var apiErr *Error
	if !errors.As(err, &apiErr) || apiErr.Status != http.StatusUnauthorized ||
		!strings.Contains(err.Error(), "lets the X-Api-Token header through") ||
		!strings.Contains(err.Error(), "Invalid client credentials") {
		t.Fatalf("got %v, want the 401 with the hint about the header", err)
	}
	if got, want := paths(core.sent()), "/read/GetVersion, "+createTokenPath+", /read/GetVersion"; got != want {
		t.Errorf("requests %q, want %q", got, want)
	}

	// Core refuses the key: the error says the token login failed, and
	// no request goes further.
	core.set(func(k *tokenCore) { k.refuseTokens, k.refuseKey = false, true })
	core.revokeAll()
	err = c.Read(ctx, "GetVersion", nil, nil)
	if !errors.As(err, &apiErr) || apiErr.Status != http.StatusUnauthorized ||
		!strings.Contains(err.Error(), "making a short lived api token (CreateApiToken, `token_login`)") {
		t.Fatalf("got %v, want the 401 of the mint", err)
	}
	if got, want := paths(core.sent()), "/read/GetVersion, "+createTokenPath; got != want {
		t.Errorf("requests %q, want %q", got, want)
	}
}

// TestTokenLoginConcurrentFirstRequests: requests that start together
// wait for one token.
func TestTokenLoginConcurrentFirstRequests(t *testing.T) {
	isolateLive(t)
	core, srv := newTokenCore(t)
	c, err := New(Config{Address: srv.URL, SigningKey: vectorPrivate, TokenLogin: true})
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() {
			if err := c.Read(context.Background(), "GetVersion", nil, nil); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if minted := core.minted(); minted != 1 {
		t.Errorf("made %d tokens, want 1", minted)
	}
}

// TestTokenLoginReplacedBeforeItEnds: the client makes the next token
// tokenMargin before the end of tokenTTL, counted from before the mint.
func TestTokenLoginReplacedBeforeItEnds(t *testing.T) {
	isolateLive(t)
	ttl, margin := tokenTTL, tokenMargin
	tokenTTL, tokenMargin = 300*time.Millisecond, 200*time.Millisecond
	t.Cleanup(func() { tokenTTL, tokenMargin = ttl, margin })
	core, srv := newTokenCore(t)
	c, err := New(Config{Address: srv.URL, ApiKey: "k", ApiSecret: "s", TokenLogin: true})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := c.Read(ctx, "GetVersion", nil, nil); err != nil {
		t.Fatal(err)
	}
	if err := c.Read(ctx, "GetVersion", nil, nil); err != nil {
		t.Fatal(err)
	}
	if minted := core.minted(); minted != 1 {
		t.Fatalf("made %d tokens before the token was due, want 1", minted)
	}
	time.Sleep(150 * time.Millisecond)
	if err := c.Read(ctx, "GetVersion", nil, nil); err != nil {
		t.Fatal(err)
	}
	if minted := core.minted(); minted != 2 {
		t.Errorf("made %d tokens after the token was due, want 2", minted)
	}
}

// TestRevokeTokens: each client's token is revoked with the token
// itself, one time, and the client forgets it. A client without a
// token sends nothing.
func TestRevokeTokens(t *testing.T) {
	isolateLive(t)
	core, srv := newTokenCore(t)
	ctx := context.Background()
	var clients []*Client
	for _, cfg := range []Config{
		{Address: srv.URL, ApiKey: "k", ApiSecret: "s", TokenLogin: true},
		{Address: srv.URL, SigningKey: vectorPrivate, TokenLogin: true},
	} {
		c, err := New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		if err := c.Login(ctx); err != nil {
			t.Fatal(err)
		}
		clients = append(clients, c)
	}
	// Configured, never used: no token to revoke.
	if _, err := New(Config{Address: srv.URL, ApiKey: "k", ApiSecret: "s", TokenLogin: true}); err != nil {
		t.Fatal(err)
	}
	core.sent()
	if err := RevokeTokens(ctx); err != nil {
		t.Fatal(err)
	}
	got := core.sent()
	if len(got) != 2 {
		t.Fatalf("requests %q, want two revokes", paths(got))
	}
	revoked := map[string]bool{}
	for _, r := range got {
		if r.path != revokeTokenPath || r.token == "" || r.key != "" || r.signed || r.body != "{}" {
			t.Errorf("%s: token %q, key %q, signed %v, body %s", r.path, r.token, r.key, r.signed, r.body)
		}
		revoked[r.token] = true
	}
	if len(revoked) != 2 {
		t.Errorf("revoked %v, want the two tokens", revoked)
	}
	core.mu.Lock()
	left := len(core.live)
	core.mu.Unlock()
	if left != 0 {
		t.Errorf("%d tokens left live", left)
	}
	for _, c := range clients {
		if c.login.token != "" {
			t.Error("the client keeps its revoked token")
		}
	}
	// Nothing left to revoke.
	if err := RevokeTokens(ctx); err != nil {
		t.Fatal(err)
	}
	if got := core.sent(); len(got) != 0 {
		t.Errorf("requests %q, want none", paths(got))
	}
	// Core out of reach: the error says so.
	c := clients[0]
	if err := c.Read(ctx, "GetVersion", nil, nil); err != nil {
		t.Fatal(err)
	}
	srv.Close()
	if err := RevokeTokens(ctx); err == nil || !strings.Contains(err.Error(), "revoking the api token") {
		t.Errorf("got %v, want the revoke's error", err)
	}
}

// TestTokenLoginWaitStopsWithContext: a request that waits for another
// request's mint stops when its context ends.
func TestTokenLoginWaitStopsWithContext(t *testing.T) {
	isolateLive(t)
	core, srv := newTokenCore(t)
	gate := make(chan struct{})
	core.set(func(k *tokenCore) { k.mintGate, k.minting = gate, make(chan struct{}, 1) })
	c, err := New(Config{Address: srv.URL, ApiKey: "k", ApiSecret: "s", TokenLogin: true})
	if err != nil {
		t.Fatal(err)
	}
	first := make(chan error, 1)
	go func() { first <- c.Read(context.Background(), "GetVersion", nil, nil) }()
	<-core.minting
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if err := c.Read(ctx, "GetVersion", nil, nil); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("got %v, want the end of the context", err)
	}
	close(gate)
	if err := <-first; err != nil {
		t.Fatal(err)
	}
}

// TestTokenLoginOff: without TokenLogin each request carries the key,
// and a JWT is sent as it is with TokenLogin too.
func TestTokenLoginOff(t *testing.T) {
	isolateLive(t)
	var got []http.Header
	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		got = append(got, r.Header.Clone())
		mu.Unlock()
		if r.URL.Path == createTokenPath {
			t.Errorf("a token was made")
		}
		_, _ = w.Write([]byte(`{"version":"test"}`))
	}))
	defer srv.Close()
	ctx := context.Background()
	for _, cfg := range []Config{
		{Address: srv.URL, ApiKey: "k", ApiSecret: "s"},
		{Address: srv.URL, SigningKey: vectorPrivate},
		{Address: srv.URL, Jwt: "j", TokenLogin: true},
	} {
		c, err := New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		if err := c.Login(ctx); err != nil {
			t.Fatal(err)
		}
		if err := c.Read(ctx, "GetVersion", nil, nil); err != nil {
			t.Fatal(err)
		}
	}
	if len(got) != 6 {
		t.Fatalf("%d requests, want 6", len(got))
	}
	for i, h := range got {
		if h.Get("X-Api-Token") != "" {
			t.Errorf("request %d carries a token", i)
		}
	}
	if got[0].Get("X-Api-Key") != "k" || got[1].Get("X-Api-Key") != "k" || got[2].Get("X-Api-Signature") == "" ||
		got[3].Get("X-Api-Signature") == "" || got[4].Get("Authorization") != "j" || got[5].Get("Authorization") != "j" {
		t.Errorf("unexpected credentials: %v", got)
	}
}

// TestTokenLoginAnswerWithoutToken: an answer to CreateApiToken without
// a token is an error that names the address.
func TestTokenLoginAnswerWithoutToken(t *testing.T) {
	isolateLive(t)
	core, srv := newTokenCore(t)
	core.set(func(k *tokenCore) { k.noToken = true })
	c, err := New(Config{Address: srv.URL, ApiKey: "k", ApiSecret: "s", TokenLogin: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Login(context.Background()); err == nil || !strings.Contains(err.Error(), "holds no api token") ||
		!strings.Contains(err.Error(), srv.URL) {
		t.Errorf("got %v, want the answer without a token", err)
	}
}
