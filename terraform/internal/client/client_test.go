package client

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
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
