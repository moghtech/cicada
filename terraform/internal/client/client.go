// Package client is a minimal HTTP client for the Cicada Core API.
//
// Every request is a POST to `/read/{Type}` or `/write/{Type}` with a JSON
// body holding the request params. Authentication is one of an API key pair
// (X-Api-Key / X-Api-Secret headers), a JWT (Authorization header) or a
// signing key (each request signed, see signature.go).
package client

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Client calls the Cicada Core API.
type Client struct {
	address   string
	apiKey    string
	apiSecret string
	jwt       string
	// signingKey is the raw X25519 private key of a signing key, set
	// when requests are signed.
	signingKey *[32]byte
	// corePublicKey is the raw X25519 key requests are signed for:
	// pinned in the config, or fetched by LoadCorePublicKey.
	corePublicKey *[32]byte
	coreKeyMu     sync.RWMutex
	http          *http.Client
}

// Config configures a Client.
type Config struct {
	// Base address of Cicada Core, eg. https://cicada.example.com
	Address string
	// API key pair (X-Api-Key / X-Api-Secret).
	ApiKey    string
	ApiSecret string
	// Alternatively, a JWT (Authorization header).
	Jwt string
	// Or the private key of a signing key (pkcs8, PEM or base64 der):
	// every request is signed with it, the key itself is never sent.
	SigningKey string
	// Core's public key (spki, PEM or base64 der) signed requests are
	// made for. Optional: LoadCorePublicKey fetches it from Core.
	CorePublicKey string
	// Optional http client override.
	HttpClient *http.Client
}

// idleConnTimeout is how long the default http client keeps an idle
// connection for reuse. Core closes a kept-alive http/1 connection
// that has sent no request for 30 seconds (its header read timeout),
// and a request written to a connection just as Core closes it fails
// without a retry (POST is not idempotent): the client drops idle
// connections first.
const idleConnTimeout = 20 * time.Second

// New creates a Client. It does not contact the server.
func New(cfg Config) (*Client, error) {
	address := strings.TrimRight(strings.TrimSpace(cfg.Address), "/")
	if address == "" {
		return nil, fmt.Errorf("address is required")
	}
	hasKey := cfg.ApiKey != "" || cfg.ApiSecret != ""
	if hasKey && (cfg.ApiKey == "" || cfg.ApiSecret == "") {
		return nil, fmt.Errorf("api_key and api_secret must be provided together")
	}
	hasJwt := cfg.Jwt != ""
	hasSigning := strings.TrimSpace(cfg.SigningKey) != ""
	kinds := 0
	for _, has := range []bool{hasKey, hasJwt, hasSigning} {
		if has {
			kinds++
		}
	}
	if kinds == 0 {
		return nil, fmt.Errorf("one of api_key + api_secret, jwt or signing_key is required")
	}
	// More than one would leave the caller's identity to a precedence
	// rule (Core takes the JWT first, then the api key, and ignores a
	// signature next to either), silently acting as someone other than
	// the configured credential.
	if kinds > 1 {
		return nil, fmt.Errorf("provide only one of api_key + api_secret, jwt or signing_key")
	}
	c := &Client{
		address:   address,
		apiKey:    cfg.ApiKey,
		apiSecret: cfg.ApiSecret,
		jwt:       cfg.Jwt,
	}
	if hasSigning {
		key, err := parsePrivateKey(cfg.SigningKey)
		if err != nil {
			return nil, fmt.Errorf("signing_key is not an X25519 private key: %w", err)
		}
		c.signingKey = &key
		if strings.TrimSpace(cfg.CorePublicKey) != "" {
			core, err := parsePublicKey(cfg.CorePublicKey)
			if err != nil {
				return nil, fmt.Errorf("core_public_key is not an X25519 public key: %w", err)
			}
			c.corePublicKey = &core
		}
	}
	hc := cfg.HttpClient
	if hc == nil {
		transport := http.DefaultTransport.(*http.Transport).Clone()
		transport.IdleConnTimeout = idleConnTimeout
		hc = &http.Client{Timeout: 60 * time.Second, Transport: transport}
		if hasSigning {
			// A followed redirect would send the same signature again,
			// for another path (a 307 / 308) or as a GET (a 301 / 302):
			// Core refuses both, the redirect is reported instead.
			hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		}
	}
	c.http = hc
	return c, nil
}

// Signs reports whether requests are signed with a signing key.
func (c *Client) Signs() bool {
	return c.signingKey != nil
}

// HasCorePublicKey reports whether the key signed requests are made for
// is known (pinned in the config, or loaded).
func (c *Client) HasCorePublicKey() bool {
	c.coreKeyMu.RLock()
	defer c.coreKeyMu.RUnlock()
	return c.corePublicKey != nil
}

// LoadCorePublicKey fetches the key signed requests are made for from
// Core's unauthenticated `GET /public_key`. An attacker in the middle
// who substitutes it gains nothing: a signature made for another key
// only verifies with that key's private half, never at Core. A wrong
// address serving another Core fails the first signed request instead.
func (c *Client) LoadCorePublicKey(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.address+"/public_key", nil)
	if err != nil {
		return err
	}
	res, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("failed to reach cicada at %s: %w", c.address, err)
	}
	defer res.Body.Close()
	body, err := io.ReadAll(io.LimitReader(res.Body, 64*1024))
	if err != nil {
		return fmt.Errorf("failed to read Core's public key: %w", err)
	}
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("failed to get Core's public key from %s/public_key (status %d): %s",
			c.address, res.StatusCode, strings.TrimSpace(string(body)))
	}
	key, err := parsePublicKey(string(body))
	if err != nil {
		return fmt.Errorf("%s/public_key did not return an X25519 public key (is the address Cicada Core?): %w",
			c.address, err)
	}
	c.coreKeyMu.Lock()
	c.corePublicKey = &key
	c.coreKeyMu.Unlock()
	return nil
}

// Error is an error response from the Cicada API.
type Error struct {
	Status int      `json:"-"`
	Error_ string   `json:"error"`
	Trace  []string `json:"trace"`
}

func (e *Error) Error() string {
	var b strings.Builder
	fmt.Fprintf(&b, "cicada api error (status %d): %s", e.Status, e.Error_)
	for _, t := range e.Trace {
		b.WriteString("\n  - ")
		b.WriteString(t)
	}
	return b.String()
}

// IsNotFound reports whether err is a 404 from the API.
func IsNotFound(err error) bool {
	if e, ok := err.(*Error); ok {
		return e.Status == http.StatusNotFound
	}
	return false
}

// Read calls `/read/{reqType}`.
func (c *Client) Read(ctx context.Context, reqType string, params any, out any) error {
	return c.call(ctx, "/read/"+reqType, params, out)
}

// Write calls `/write/{reqType}`.
func (c *Client) Write(ctx context.Context, reqType string, params any, out any) error {
	return c.call(ctx, "/write/"+reqType, params, out)
}

// Manage calls `/auth/manage/{reqType}`, the auth api's management
// requests. Most of them only take a login session; the login
// provider and trusted issuer ones also take the api key or signing
// key of a super admin, which is what the resources use.
func (c *Client) Manage(ctx context.Context, reqType string, params any, out any) error {
	return c.call(ctx, "/auth/manage/"+reqType, params, out)
}

func (c *Client) call(ctx context.Context, path string, params any, out any) error {
	if params == nil {
		params = map[string]any{}
	}
	body, err := json.Marshal(params)
	if err != nil {
		return fmt.Errorf("failed to serialize request params: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.address+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	switch {
	case c.signingKey != nil:
		// Signed last, right before sending: Core refuses a timestamp
		// further than its tolerance (a second by default) from its
		// clock. Never alongside the other credentials' headers, which
		// Core would take instead. Every call signs anew (a fresh
		// timestamp and ephemeral key): Core refuses a signature it
		// has already seen.
		if err := c.sign(req, path, body); err != nil {
			return err
		}
	case c.jwt != "":
		req.Header.Set("Authorization", c.jwt)
	default:
		req.Header.Set("X-Api-Key", c.apiKey)
		req.Header.Set("X-Api-Secret", c.apiSecret)
	}
	res, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("failed to reach cicada api at %s: %w", c.address, err)
	}
	defer res.Body.Close()
	resBody, err := io.ReadAll(res.Body)
	if err != nil {
		return fmt.Errorf("failed to read response body: %w", err)
	}
	if res.StatusCode < 200 || res.StatusCode > 299 {
		apiErr := &Error{Status: res.StatusCode}
		if json.Unmarshal(resBody, apiErr) != nil || apiErr.Error_ == "" {
			apiErr.Error_ = strings.TrimSpace(string(resBody))
			if apiErr.Error_ == "" {
				apiErr.Error_ = http.StatusText(res.StatusCode)
			}
		}
		return apiErr
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(resBody, out); err != nil {
		return fmt.Errorf("failed to parse response from %s: %w", path, err)
	}
	return nil
}

// sign sets the signature headers of a request to `path` (relative to
// the address, as Core receives it: a proxy serving Core under a path
// prefix has to strip it) with `body`, exactly the bytes sent.
func (c *Client) sign(req *http.Request, path string, body []byte) error {
	c.coreKeyMu.RLock()
	core := c.corePublicKey
	c.coreKeyMu.RUnlock()
	if core == nil {
		return errors.New("the public key of Cicada Core is not known: set core_public_key or let the provider fetch it")
	}
	timestamp := time.Now().UnixMilli()
	signature, err := signRequest(rand.Reader, *c.signingKey, *core, req.Method, path, timestamp, body)
	if err != nil {
		return fmt.Errorf("failed to sign the request: %w", err)
	}
	req.Header.Set(apiTypeHeader, "User")
	req.Header.Set(apiSignatureHeader, signature)
	req.Header.Set(apiTimestampHeader, strconv.FormatInt(timestamp, 10))
	return nil
}
