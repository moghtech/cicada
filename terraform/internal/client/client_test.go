package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
	"unicode"
)

func TestNewValidation(t *testing.T) {
	cases := []struct {
		name string
		cfg  Config
		ok   bool
	}{
		{"api key", Config{Address: "http://x", ApiKey: "k", ApiSecret: "s"}, true},
		{"jwt", Config{Address: "http://x", Jwt: "j"}, true},
		{"no address", Config{ApiKey: "k", ApiSecret: "s"}, false},
		{"no creds", Config{Address: "http://x"}, false},
		{"key without secret", Config{Address: "http://x", ApiKey: "k"}, false},
		{"key and jwt", Config{Address: "http://x", ApiKey: "k", ApiSecret: "s", Jwt: "j"}, false},
		{"signing key", Config{Address: "http://x", SigningKey: vectorPrivate}, true},
		{"signing key pem", Config{Address: "http://x", SigningKey: opensslPrivatePem}, true},
		{"signing key and jwt", Config{Address: "http://x", SigningKey: vectorPrivate, Jwt: "j"}, false},
		{"signing key and api key", Config{Address: "http://x", SigningKey: vectorPrivate, ApiKey: "k", ApiSecret: "s"}, false},
		{"invalid signing key", Config{Address: "http://x", SigningKey: "short"}, false},
		{"x25519 signing key", Config{Address: "http://x", SigningKey: x25519Private}, false},
		{"public key as the signing key", Config{Address: "http://x", SigningKey: vectorPublic}, false},
		{"whitespace signing key", Config{Address: "http://x", SigningKey: "  "}, false},
		// The address is an http(s) url naming a host, whatever the
		// credential: requests are made to paths below it.
		{"api key, address without a scheme", Config{Address: "x:9120", ApiKey: "k", ApiSecret: "s"}, false},
		{"api key, address of another scheme", Config{Address: "ws://x:9120", ApiKey: "k", ApiSecret: "s"}, false},
		{"jwt, address without a host", Config{Address: "https://", Jwt: "j"}, false},
		{"signing key, address without a scheme", Config{Address: "x:9120", SigningKey: vectorPrivate}, false},
		{"api key, address with a path prefix", Config{Address: "https://x/cicada/", ApiKey: "k", ApiSecret: "s"}, true},
		{"signing key, address with a path prefix", Config{Address: "https://x/cicada/", SigningKey: vectorPrivate}, true},
		{"api key, address with a query", Config{Address: "https://x?y=1", ApiKey: "k", ApiSecret: "s"}, false},
		{"jwt, address with an empty query", Config{Address: "https://x/?", Jwt: "j"}, false},
		{"signing key, address with a query", Config{Address: "https://x/?y=1", SigningKey: vectorPrivate}, false},
		{"api key, address with a fragment", Config{Address: "https://x#f", ApiKey: "k", ApiSecret: "s"}, false},
		{"jwt, address with an empty fragment", Config{Address: "https://x/#", Jwt: "j"}, false},
		{"signing key, address with a fragment", Config{Address: "https://x/#f", SigningKey: vectorPrivate}, false},
		// net/http sends userinfo as an `Authorization: Basic` header, for
		// a proxy in front of Core asking for it, which Core passes over
		// next to a signature or an api key.
		{"signing key, address with userinfo", Config{Address: "https://user:pass@x", SigningKey: vectorPrivate}, true},
		{"signing key, address with a user", Config{Address: "https://user@x", SigningKey: vectorPrivate}, true},
		{"signing key, address with empty userinfo", Config{Address: "https://@x", SigningKey: vectorPrivate}, true},
		{"api key, address with userinfo", Config{Address: "https://user:pass@x", ApiKey: "k", ApiSecret: "s"}, true},
		// A JWT is sent as that header itself: the userinfo would be
		// dropped without a word.
		{"jwt, address with userinfo", Config{Address: "https://user:pass@x", Jwt: "j"}, false},
		// Requests are signed for the host of the address, as Core knows
		// it: a name outside of ASCII is none (the request goes to its
		// punycode form), least of all one whose lowercase is ASCII.
		{"signing key, address outside of ASCII", Config{Address: "https://exämple.com", SigningKey: vectorPrivate}, false},
		{"signing key, address with U+0130", Config{Address: "https://cİcada.example", SigningKey: vectorPrivate}, false},
		{"signing key, address with the Kelvin sign", Config{Address: "https://cicada.Kom", SigningKey: vectorPrivate}, false},
		{"signing key, address with U+0130 percent encoded", Config{Address: "https://c%C4%B0cada.example", SigningKey: vectorPrivate}, false},
		{"api key, address outside of ASCII", Config{Address: "https://exämple.com", ApiKey: "k", ApiSecret: "s"}, true},
	}
	for _, c := range cases {
		_, err := New(c.cfg)
		if (err == nil) != c.ok {
			t.Errorf("%s: err = %v, want ok = %v", c.name, err, c.ok)
		}
	}
}

// TestAddressInErrors checks no error repeats the userinfo of the
// address, the password least of all: neither a refusal of the
// address, nor a failure to reach it.
func TestAddressInErrors(t *testing.T) {
	leaks := func(err error) bool {
		return strings.Contains(err.Error(), "hunter2") || strings.Contains(err.Error(), "admin")
	}
	for _, cfg := range []Config{
		{Address: "https://admin:hunter2@exa mple.com", ApiKey: "k", ApiSecret: "s"},
		{Address: "admin:hunter2@example.com", ApiKey: "k", ApiSecret: "s"},
		{Address: "https://admin:hunter2@", Jwt: "j"},
		{Address: "https://admin:hunter2@example.com?x=1", Jwt: "j"},
		{Address: "https://admin:hunter2@example.com#f", ApiKey: "k", ApiSecret: "s"},
		{Address: "https://ad%min:hunter2@example.com", ApiKey: "k", ApiSecret: "s"},
		{Address: "https://admin:hunter2@exämple.com", SigningKey: vectorPrivate},
		{Address: "https://admin:hunter2@example.com", SigningKey: "hunter2-is-no-key"},
	} {
		if _, err := New(cfg); err == nil || leaks(err) {
			t.Errorf("%s: error %v", cfg.Address, err)
		}
	}
	// With a JWT, the refusal says why.
	if _, err := New(Config{Address: "https://admin:hunter2@example.com", Jwt: "j"}); err == nil || leaks(err) ||
		!strings.Contains(err.Error(), "userinfo") || !strings.Contains(err.Error(), "Authorization") {
		t.Errorf("userinfo with a jwt: %v", err)
	}

	// Nothing listens at the address anymore: the failure names it
	// without its userinfo, which net/http's own error would show.
	srv := httptest.NewServer(http.NotFoundHandler())
	listen := srv.Listener.Addr().String()
	srv.Close()
	c, err := New(Config{Address: "http://admin:hunter2@" + listen + "/cicada/", ApiKey: "k", ApiSecret: "s"})
	if err != nil {
		t.Fatal(err)
	}
	err = c.Read(context.Background(), "GetVersion", nil, nil)
	if err == nil || leaks(err) || !strings.Contains(err.Error(), "failed to reach cicada api at http://"+listen+"/cicada: ") {
		t.Errorf("an unreachable address: %v", err)
	}
}

// TestSignedRequestRefusals pins the contract with Core's 401 for a
// signed request it refuses for something else than its key: the
// message starts as mogh_auth_client::signature::SIGNED_FOR_ANOTHER_HOST
// or SIGNED_AT_ANOTHER_TIME does (then says more), wherever it sits in
// the error.
func TestSignedRequestRefusals(t *testing.T) {
	const (
		anotherHost = "Signed for a host this server is not configured as: 'cicada-core:443' is none of the hosts it takes signed requests for"
		withHint    = anotherHost + " (it takes them for 'cicada-core': the default port of the scheme is left out of the host)"
		anotherTime = "Signed at a time too far from the clock of this server: X-API-TIMESTAMP is 4000ms from it, 1000ms are tolerated"
		unknown     = "Invalid client credentials"
	)
	unauthorized := func(message string, trace ...string) error {
		return &Error{Status: http.StatusUnauthorized, Error_: message, Trace: trace}
	}
	for _, c := range []struct {
		name               string
		err                error
		wantHost, wantTime bool
	}{
		{"another host", unauthorized(anotherHost), true, false},
		{"another host, with a hint", unauthorized(withHint), true, false},
		{"another host, in the trace", unauthorized(unknown, anotherHost), true, false},
		{"another host, wrapped", fmt.Errorf("configure: %w", unauthorized(anotherHost)), true, false},
		{"another time", unauthorized(anotherTime), false, true},
		{"another time, in the trace", unauthorized(unknown, anotherTime), false, true},
		{"another time, wrapped", fmt.Errorf("refused again: %w", unauthorized(anotherTime)), false, true},
		{"an unknown key", unauthorized(unknown), false, false},
		{"another status", &Error{Status: http.StatusForbidden, Error_: anotherHost, Trace: []string{anotherTime}}, false, false},
		{"not an api error", errors.New(anotherHost + anotherTime), false, false},
		{"no error", nil, false, false},
	} {
		if got := IsSignedForAnotherHost(c.err); got != c.wantHost {
			t.Errorf("%s: for another host %v, want %v", c.name, got, c.wantHost)
		}
		if got := IsSignedAtAnotherTime(c.err); got != c.wantTime {
			t.Errorf("%s: at another time %v, want %v", c.name, got, c.wantTime)
		}
	}
}

// TestTimeRefusal checks what a refusal for its time tells from what
// Core says (how far the timestamp was, how far it tolerates) and how
// long the attempt took: how much the clocks differ by at least, whether
// they alone are too far apart (no attempt then gets through), or the
// time taken accounts for all of it (a slow network). Wherever Core's
// refusal sits in the error, and wrapped.
func TestTimeRefusal(t *testing.T) {
	refusal := func(off, tolerance int) *Error {
		return &Error{Status: http.StatusUnauthorized, Error_: fmt.Sprintf(
			"Signed at a time too far from the clock of this server: X-API-TIMESTAMP is %dms from it, %dms are tolerated",
			off, tolerance)}
	}
	for _, c := range []struct {
		name         string
		err          error
		tookMs       int64
		wantGap      int64
		wantAlone    bool
		wantSlow     bool
		wantMessages []string
	}{
		// The numbers of the refusals this was written for: Core 70 ms
		// away, over a lossy network.
		{"slow", refusal(4087, 1000), 4123, 0, false, true, []string{
			"Core saw the timestamp of the request 4087ms from its clock, 1000ms are tolerated, and the request took 4123ms",
			"which accounts for all of it", "a slow or lossy network", "the clocks need not differ",
		}},
		{"slow, within the rounding", refusal(1002, 1000), 1000, 0, false, true, nil},
		{"clocks", refusal(4000, 1000), 70, 3928, true, false, []string{
			"differ by at least 3928ms, more than Core tolerates", "however fast a request reaches it",
		}},
		{"clocks, just within the tolerance", refusal(1072, 1000), 70, 1000, false, false, []string{
			"differ by at least 1000ms, which with the time requests take to reach Core is more than it tolerates",
		}},
		{"clocks, just past the tolerance", refusal(1073, 1000), 70, 1001, true, false, nil},
		{"both", refusal(1500, 1000), 900, 598, false, false, []string{"differ by at least 598ms"}},
		{"in the trace", &Error{Status: http.StatusUnauthorized, Error_: "Invalid client credentials",
			Trace: []string{refusal(4087, 1000).Error_}}, 4123, 0, false, true, nil},
		{"not saying how far", &Error{Status: http.StatusUnauthorized, Error_: "Signed at a time too far from " +
			"the clock of this server: the request completed 5000ms after its X-API-TIMESTAMP"}, 5100, -1, false, false,
			[]string{"or requests take that long to reach it: the request took 5100ms"}},
	} {
		r := newTimeRefusal(c.err, 1, time.Duration(c.tookMs)*time.Millisecond)
		if got := r.clockGapMs(); got != c.wantGap {
			t.Errorf("%s: the clocks differ by at least %dms, want %d", c.name, got, c.wantGap)
		}
		if got := r.clocksAlone(); got != c.wantAlone {
			t.Errorf("%s: the clocks alone %v, want %v", c.name, got, c.wantAlone)
		}
		wrapped := fmt.Errorf("failed to read device: %w", r)
		if got := IsSlowToReachCore(wrapped); got != c.wantSlow {
			t.Errorf("%s: slow to reach Core %v, want %v", c.name, got, c.wantSlow)
		}
		if !IsSignedAtAnotherTime(wrapped) {
			t.Errorf("%s: no longer Core's refusal for its time: %v", c.name, wrapped)
		}
		for _, says := range append(c.wantMessages, "refused for the time it was signed at", c.err.Error()) {
			if !strings.Contains(r.Error(), says) {
				t.Errorf("%s: the error does not say %q: %v", c.name, says, r)
			}
		}
	}
	// Another error is not a refusal for its time.
	if IsSlowToReachCore(refusal(4087, 1000)) || IsSlowToReachCore(errors.New("timeout")) || IsSlowToReachCore(nil) {
		t.Error("slow to reach Core without a refusal sent again")
	}
}

// TestRedirectsAreNotFollowed checks a redirect is reported, whatever
// the credential: net/http would send the api key headers on to
// wherever it points, also at another host.
func TestRedirectsAreNotFollowed(t *testing.T) {
	var elsewhere []string
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		elsewhere = append(elsewhere, r.Method+" "+r.URL.Path+" "+r.Header.Get("X-Api-Secret")+
			r.Header.Get("Authorization")+r.Header.Get("X-Api-Signature"))
		_, _ = w.Write([]byte(`{}`))
	}))
	defer other.Close()
	for _, status := range []int{
		http.StatusMovedPermanently, http.StatusFound, http.StatusTemporaryRedirect, http.StatusPermanentRedirect,
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, other.URL+"/elsewhere", status)
		}))
		for name, cfg := range map[string]Config{
			"api key":     {Address: srv.URL, ApiKey: "k", ApiSecret: "s"},
			"jwt":         {Address: srv.URL, Jwt: "j"},
			"signing key": {Address: srv.URL, SigningKey: vectorPrivate},
		} {
			c, err := New(cfg)
			if err != nil {
				t.Fatal(err)
			}
			err = c.Write(context.Background(), "UpdateNode", map[string]any{"id": "node_1"}, nil)
			var apiErr *Error
			if !errors.As(err, &apiErr) || apiErr.Status != status {
				t.Errorf("%s, %d: %v", name, status, err)
			}
		}
		srv.Close()
	}
	if len(elsewhere) != 0 {
		t.Errorf("requests followed a redirect: %q", elsewhere)
	}
}

func TestReadWrite(t *testing.T) {
	var gotPath, gotKey, gotSecret, gotAuth string
	var gotBody map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotKey = r.Header.Get("X-Api-Key")
		gotSecret = r.Header.Get("X-Api-Secret")
		gotAuth = r.Header.Get("Authorization")
		_ = json.NewDecoder(r.Body).Decode(&gotBody)
		switch r.URL.Path {
		case "/read/GetFilesystem":
			_ = json.NewEncoder(w).Encode(Filesystem{Id: "fs_1", Name: "app"})
		case "/write/DeleteFilesystem":
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": "not found", "trace": []string{"a", "b"}})
		default:
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte("boom"))
		}
	}))
	defer srv.Close()

	c, err := New(Config{Address: srv.URL + "/", ApiKey: "key", ApiSecret: "secret"})
	if err != nil {
		t.Fatal(err)
	}

	var fs Filesystem
	if err := c.Read(context.Background(), "GetFilesystem", map[string]any{"id": "app"}, &fs); err != nil {
		t.Fatal(err)
	}
	if gotPath != "/read/GetFilesystem" || gotKey != "key" || gotSecret != "secret" || gotAuth != "" {
		t.Errorf("unexpected request: path=%s key=%s secret=%s auth=%q", gotPath, gotKey, gotSecret, gotAuth)
	}
	if gotBody["id"] != "app" || fs.Id != "fs_1" {
		t.Errorf("unexpected body %v / response %+v", gotBody, fs)
	}

	err = c.Write(context.Background(), "DeleteFilesystem", map[string]any{"id": "fs_1"}, nil)
	if !IsNotFound(err) {
		t.Fatalf("expected not found, got %v", err)
	}
	if err.Error() != "cicada api error (status 404): not found\n  - a\n  - b" {
		t.Errorf("unexpected error text: %q", err.Error())
	}

	err = c.Write(context.Background(), "Other", nil, nil)
	apiErr, ok := err.(*Error)
	if !ok || apiErr.Status != 500 || apiErr.Error_ != "boom" || IsNotFound(err) {
		t.Errorf("unexpected non-json error: %v", err)
	}
	if gotBody == nil {
		t.Errorf("nil params should still send an empty object body")
	}
}

func TestJwtHeader(t *testing.T) {
	var gotAuth, gotKey string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotKey = r.Header.Get("X-Api-Key")
		_, _ = w.Write([]byte(`{"version":"1"}`))
	}))
	defer srv.Close()
	c, _ := New(Config{Address: srv.URL, Jwt: "tok"})
	var v Version
	if err := c.Read(context.Background(), "GetVersion", nil, &v); err != nil || v.Version != "1" {
		t.Fatal(err, v)
	}
	if gotAuth != "tok" || gotKey != "" {
		t.Errorf("auth=%q key=%q", gotAuth, gotKey)
	}
}

// TestIdleConnectionsDroppedBeforeCore checks the default http client
// drops idle connections before Core closes them (its header read
// timeout closes a kept-alive http/1 connection idle for 30 seconds):
// a POST written as Core closes the connection fails without a retry.
func TestIdleConnectionsDroppedBeforeCore(t *testing.T) {
	c, err := New(Config{Address: "http://x", ApiKey: "k", ApiSecret: "s"})
	if err != nil {
		t.Fatal(err)
	}
	transport, ok := c.http.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("default transport: %T", c.http.Transport)
	}
	if transport.IdleConnTimeout <= 0 || transport.IdleConnTimeout >= 30*time.Second {
		t.Fatalf("idle connections kept %v, Core closes them after 30s", transport.IdleConnTimeout)
	}
	// Still the default transport otherwise (proxy from the
	// environment, http/2).
	if transport.Proxy == nil || !transport.ForceAttemptHTTP2 {
		t.Fatal("the default transport's settings must be kept")
	}
	// A client of the caller's own is used as is.
	own := &http.Client{}
	c, _ = New(Config{Address: "http://x", Jwt: "j", HttpClient: own})
	if c.http != own {
		t.Fatal("HttpClient must be used as given")
	}
}

// TestForeignErrorBody checks an error body of another shape than
// Core's (eg. a gateway's `{"error":{...}}`) is reported whole, as a
// non-JSON body is.
func TestForeignErrorBody(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"error":{"code":403,"message":"denied by gateway"}}`))
	}))
	defer srv.Close()
	c, _ := New(Config{Address: srv.URL, ApiKey: "k", ApiSecret: "s"})
	err := c.Write(context.Background(), "UpdateUser", nil, nil)
	apiErr, ok := err.(*Error)
	if !ok || apiErr.Status != http.StatusForbidden || !strings.Contains(apiErr.Error_, "denied by gateway") {
		t.Fatalf("foreign error body: %v", err)
	}
}

// TestRequestTimeout checks the request timeout: 60 seconds unless
// configured, and a request outlasting a configured one fails.
func TestRequestTimeout(t *testing.T) {
	c, err := New(Config{Address: "http://x", ApiKey: "k", ApiSecret: "s"})
	if err != nil {
		t.Fatal(err)
	}
	if c.http.Timeout != DefaultTimeout || DefaultTimeout != 60*time.Second {
		t.Fatalf("default timeout %v", c.http.Timeout)
	}
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-time.After(5 * time.Second):
		}
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()
	defer close(release)
	c, err = New(Config{Address: srv.URL, ApiKey: "k", ApiSecret: "s", Timeout: 50 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	if c.http.Timeout != 50*time.Millisecond {
		t.Fatalf("configured timeout %v", c.http.Timeout)
	}
	start := time.Now()
	if err := c.Read(context.Background(), "GetVersion", nil, nil); err == nil {
		t.Fatal("a request outlasting the timeout must fail")
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("the request ran %v", elapsed)
	}
}

// TestSupporterPaths checks the supporter api's reads and writes go to
// its own routes, with the same credentials as the rest.
func TestSupporterPaths(t *testing.T) {
	var gotPaths []string
	var gotKey string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPaths = append(gotPaths, r.URL.Path)
		gotKey = r.Header.Get("X-Api-Key")
		_ = json.NewEncoder(w).Encode(SupporterKeyInfo{Source: "None"})
	}))
	defer srv.Close()
	c, err := New(Config{Address: srv.URL, ApiKey: "key", ApiSecret: "secret"})
	if err != nil {
		t.Fatal(err)
	}
	var info SupporterKeyInfo
	if err := c.SupporterRead(context.Background(), "GetSupporterKeyInfo", nil, &info); err != nil {
		t.Fatal(err)
	}
	if err := c.SupporterWrite(context.Background(), "DeleteSupporterKey", nil, nil); err != nil {
		t.Fatal(err)
	}
	if len(gotPaths) != 2 || gotPaths[0] != "/supporter/read/GetSupporterKeyInfo" || gotPaths[1] != "/supporter/write/DeleteSupporterKey" {
		t.Errorf("unexpected paths %v", gotPaths)
	}
	if gotKey != "key" || info.Source != "None" {
		t.Errorf("unexpected request key=%q / response %+v", gotKey, info)
	}
}

// TestAnswersAreBounded checks the client reads at most maxAnswerBytes
// of a 2xx answer (more fails the call, naming the address, before
// anything is parsed), and at most a few KiB of an error answer that
// is not Core's error json (cut, with a note), whatever answers at the
// address: a captive proxy, a wrong port, a hostile endpoint.
func TestAnswersAreBounded(t *testing.T) {
	// 64 MiB for the test: the real bound would stream a gibibyte.
	bound := maxAnswerBytes
	maxAnswerBytes = 64 << 20
	defer func() { maxAnswerBytes = bound }()
	chunk := strings.Repeat("a", 1<<20)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/read/Huge":
			// A json string one byte past the bound.
			_, _ = w.Write([]byte(`"`))
			for i := 0; i < maxAnswerBytes>>20; i++ {
				if _, err := w.Write([]byte(chunk)); err != nil {
					return
				}
			}
			_, _ = w.Write([]byte(`"`))
		case "/read/Page":
			w.WriteHeader(http.StatusBadGateway)
			_, _ = w.Write([]byte("<html><body>" + strings.Repeat("Bad gateway. ", 1<<14) + "</body></html>"))
		default:
			_, _ = w.Write([]byte(`"fine"`))
		}
	}))
	defer srv.Close()
	c, _ := New(Config{Address: srv.URL, ApiKey: "k", ApiSecret: "s"})

	var out string
	if err := c.Read(context.Background(), "Small", nil, &out); err != nil || out != "fine" {
		t.Fatalf("a small answer: %q, %v", out, err)
	}
	err := c.Read(context.Background(), "Huge", nil, &out)
	if err == nil || !strings.Contains(err.Error(), "larger than 64 MiB") || !strings.Contains(err.Error(), srv.URL) {
		t.Fatalf("a huge answer: %v", err)
	}

	err = c.Read(context.Background(), "Page", nil, nil)
	apiErr, ok := err.(*Error)
	if !ok || apiErr.Status != http.StatusBadGateway {
		t.Fatalf("an html error page: %v", err)
	}
	if len(apiErr.Error_) > maxErrorTextBytes+100 || !strings.HasPrefix(apiErr.Error_, "<html><body>Bad gateway.") ||
		!strings.HasSuffix(apiErr.Error_, "[cut: the answer is longer]") {
		t.Errorf("an html error page reads %d bytes: %q...", len(apiErr.Error_), apiErr.Error_[:min(len(apiErr.Error_), 80)])
	}
}

// TestErrorTextIsEscaped checks the control characters of an error
// answer reach no terminal or CI log as such: they are spelled as
// escapes (as Core's escape_control does), in Core's error json and in
// any other body. Only a trace keeps its line breaks.
func TestErrorTextIsEscaped(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		if r.URL.Path == "/read/Json" {
			_, _ = w.Write([]byte(`{"error":"bad \u001b[31mred\u001b[0m\r\nline","trace":["first\nsecond\u0007"]}`))
			return
		}
		_, _ = w.Write([]byte("plain \x1b]0;title\x07 text\r\nnext\tline \x00 \xc2\x85 end"))
	}))
	defer srv.Close()
	c, _ := New(Config{Address: srv.URL, ApiKey: "k", ApiSecret: "s"})

	err := c.Read(context.Background(), "Json", nil, nil)
	apiErr, ok := err.(*Error)
	if !ok || apiErr.Error_ != `bad \u{1b}[31mred\u{1b}[0m\r\nline` || len(apiErr.Trace) != 1 ||
		apiErr.Trace[0] != "first\nsecond\\u{7}" {
		t.Fatalf("core's error json: %#v", err)
	}
	if !strings.Contains(err.Error(), "\n  - first\nsecond") {
		t.Errorf("the trace keeps its line breaks: %q", err.Error())
	}

	err = c.Read(context.Background(), "Plain", nil, nil)
	apiErr, ok = err.(*Error)
	if !ok || apiErr.Error_ != `plain \u{1b}]0;title\u{7} text\r\nnext\tline \0 \u{85} end` {
		t.Fatalf("a plain body: %#v", err)
	}
	for _, r := range err.Error() {
		if r != '\n' && unicode.IsControl(r) {
			t.Fatalf("a control character %U in %q", r, err.Error())
		}
	}
}
