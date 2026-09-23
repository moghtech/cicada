// Package client is a minimal HTTP client for the Cicada Core API.
//
// Every request is a POST to `/read/{Type}` or `/write/{Type}` with a JSON
// body holding the request params. Authentication is either an API key pair
// (X-Api-Key / X-Api-Secret headers) or a JWT (Authorization header).
package client

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// Client calls the Cicada Core API.
type Client struct {
	address   string
	apiKey    string
	apiSecret string
	jwt       string
	http      *http.Client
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
	// Optional http client override.
	HttpClient *http.Client
}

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
	if !hasKey && cfg.Jwt == "" {
		return nil, fmt.Errorf("either api_key + api_secret or jwt is required")
	}
	// Both would leave the caller's identity to a precedence rule
	// (the JWT goes first), silently acting as someone other than
	// the configured key.
	if hasKey && cfg.Jwt != "" {
		return nil, fmt.Errorf("provide either api_key + api_secret or jwt, not both")
	}
	hc := cfg.HttpClient
	if hc == nil {
		hc = &http.Client{Timeout: 60 * time.Second}
	}
	return &Client{
		address:   address,
		apiKey:    cfg.ApiKey,
		apiSecret: cfg.ApiSecret,
		jwt:       cfg.Jwt,
		http:      hc,
	}, nil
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
// provider and trusted issuer ones also take the api key of a super
// admin, which is what the resources use.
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
	if c.jwt != "" {
		req.Header.Set("Authorization", c.jwt)
	} else {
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
