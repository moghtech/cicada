package client

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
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
		{"signing key", Config{Address: "http://x", SigningKey: vectorClientPrivate}, true},
		{"signing key, pinned core key", Config{Address: "http://x", SigningKey: vectorClientPrivate, CorePublicKey: vectorServerPublic}, true},
		{"core key without signing key", Config{Address: "http://x", ApiKey: "k", ApiSecret: "s", CorePublicKey: vectorServerPublic}, true},
		{"signing key and jwt", Config{Address: "http://x", SigningKey: vectorClientPrivate, Jwt: "j"}, false},
		{"signing key and api key", Config{Address: "http://x", SigningKey: vectorClientPrivate, ApiKey: "k", ApiSecret: "s"}, false},
		{"invalid signing key", Config{Address: "http://x", SigningKey: "short"}, false},
		{"invalid core key", Config{Address: "http://x", SigningKey: vectorClientPrivate, CorePublicKey: "nope"}, false},
		{"whitespace signing key", Config{Address: "http://x", SigningKey: "  "}, false},
	}
	for _, c := range cases {
		_, err := New(c.cfg)
		if (err == nil) != c.ok {
			t.Errorf("%s: err = %v, want ok = %v", c.name, err, c.ok)
		}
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
