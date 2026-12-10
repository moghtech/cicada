// Package client is a minimal HTTP client for the Cicada Core API.
//
// Every request is a POST to `/read/{Type}` or `/write/{Type}` with a JSON
// body holding the request params. Authentication is one of an API key pair
// (X-Api-Key / X-Api-Secret headers), a JWT (Authorization header) or a
// signing key (each request signed, see signature.go). With TokenLogin, the
// API key pair or the signing key authenticates only the request that makes a
// short lived api token, and the token authenticates the other requests (see
// token.go).
package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// Client calls the Cicada Core API.
type Client struct {
	address string
	// shown is the address as errors name it: without its userinfo.
	shown     string
	apiKey    string
	apiSecret string
	jwt       string
	// signer is the signing key, with its ML-DSA-65 key and both
	// public keys, derived once; set when requests are signed.
	signer *signer
	// signingHost is the host of the address, which every request is
	// signed for (signingHost).
	signingHost string
	// login is the api token of a client with Config.TokenLogin, nil
	// otherwise.
	login *tokenLogin
	http  *http.Client
}

// Config configures a Client.
type Config struct {
	// Base address of Cicada Core, eg. https://cicada.example.com: an
	// http(s) url without a query or a fragment.
	Address string
	// API key pair (X-Api-Key / X-Api-Secret).
	ApiKey    string
	ApiSecret string
	// Alternatively, a JWT (Authorization header).
	Jwt string
	// Or the private key of a signing key (Ed25519 pkcs8, PEM or base64
	// der): every request is signed with it and with the ML-DSA-65 key
	// derived from it, for the host of Address. The key itself is never
	// sent.
	SigningKey string
	// TokenLogin makes the API key pair or the signing key authenticate
	// only one request: the request that makes a short lived api token
	// (CreateApiToken). The token (X-Api-Token) then authenticates the
	// other requests, and the client makes a new token before it
	// expires. False: each request carries the API key pair, or is
	// signed. No effect with a JWT.
	TokenLogin bool
	// Optional http client override.
	HttpClient *http.Client
	// How long a request may take, its response included:
	// DefaultTimeout when 0. Ignored with HttpClient.
	Timeout time.Duration
}

// DefaultTimeout is how long a request may take unless configured.
// Core answers some writes only after long inline work: a sourced
// filesystem's create or source change (a clone and a full sync), a
// provider update resyncing every filesystem it sources,
// and a filesystem's or environment's key change rotating every file
// or secret under it.
const DefaultTimeout = 60 * time.Second

// idleConnTimeout is how long the default http client keeps an idle
// connection for reuse. Core closes a kept-alive http/1 connection
// that has sent no request for 30 seconds (its header read timeout),
// and a request written to a connection just as Core closes it fails
// without a retry (POST is not idempotent): the client drops idle
// connections first.
const idleConnTimeout = 20 * time.Second

// What the client reads of an answer. Whatever answers at `address`
// is read, Core or not (a captive proxy, the wrong port of a load
// balancer, a hostile endpoint), so nothing is read without a bound.
// maxAnswerBytes bounds a 2xx answer: 1 GiB, the bound Cicada's
// device client reads under. A folder's files (GetFilesystemFiles)
// are the largest answer, and a file alone may hold 256 MiB. A
// variable so that the test can lower it.
var maxAnswerBytes = 1 << 30

const (
	// maxErrorAnswerBytes bounds an error answer: Core's error json,
	// its trace included, fits many times over.
	maxErrorAnswerBytes = 1 << 20
	// maxErrorTextBytes is how much of an error answer that is not
	// Core's error json (a proxy's html page) the error repeats.
	maxErrorTextBytes = 4 << 10
)

// New creates a Client. It does not contact the server.
func New(cfg Config) (*Client, error) {
	address := strings.TrimRight(strings.TrimSpace(cfg.Address), "/")
	if address == "" {
		return nil, fmt.Errorf("address is required")
	}
	u, err := parseAddress(address)
	if err != nil {
		return nil, err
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
	// net/http sends the userinfo of a url as an `Authorization: Basic`
	// header, for a proxy in front of Core which asks for it. Core
	// passes that scheme over, next to a signature as next to an api
	// key: it takes only a jwt from the header (the Bearer scheme, or
	// no scheme), and the userinfo is no part of the host a request
	// is signed for. A JWT is sent as that header itself: the userinfo
	// would be dropped without a word.
	if u.User != nil && hasJwt {
		return nil, errors.New("address must not carry userinfo (`user:password@`) with a jwt: the jwt is sent " +
			"as the Authorization header the userinfo would be sent as")
	}
	shown := *u
	shown.User = nil
	c := &Client{
		address:   address,
		shown:     shown.String(),
		apiKey:    cfg.ApiKey,
		apiSecret: cfg.ApiSecret,
		jwt:       cfg.Jwt,
	}
	if hasSigning {
		key, err := parsePrivateKey(cfg.SigningKey)
		if err != nil {
			return nil, fmt.Errorf("signing_key is not an Ed25519 private key: %w", err)
		}
		// Both keys and their public keys are derived once: every
		// request is signed with both.
		s, err := newSigner(key)
		if err != nil {
			return nil, fmt.Errorf("signing_key: %w", err)
		}
		// Derived once: every request is signed for it, and Core only
		// accepts a request signed for a host of its own.
		host, err := signingHost(u)
		if err != nil {
			return nil, fmt.Errorf("signing_key needs an address naming the host requests are signed for: %w", err)
		}
		c.signer, c.signingHost = s, host
	}
	if cfg.TokenLogin && !hasJwt {
		c.login = &tokenLogin{lock: make(chan struct{}, 1)}
	}
	hc := cfg.HttpClient
	if hc == nil {
		transport := http.DefaultTransport.(*http.Transport).Clone()
		transport.IdleConnTimeout = idleConnTimeout
		timeout := cfg.Timeout
		if timeout <= 0 {
			timeout = DefaultTimeout
		}
		hc = &http.Client{Timeout: timeout, Transport: transport}
		// A redirect is reported, never followed: whatever it points at
		// would be sent the credential (net/http keeps the api key
		// headers also for another host), and a signature is made for
		// one path, which Core refuses for another (a 307 / 308) or as
		// a GET (a 301 / 302).
		hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	}
	c.http = hc
	return c, nil
}

// parseAddress reads the address of Core: an http(s) url naming a
// host, without a query or a fragment (every request is made to a path
// below it, which either would swallow). No error repeats the address:
// it may carry userinfo.
func parseAddress(address string) (*url.URL, error) {
	u, err := url.Parse(address)
	if err != nil {
		return nil, errors.New("address is not a valid url, expected eg. https://cicada.example.com")
	}
	// Without a scheme there is no telling the host from a path.
	if u.Scheme != "https" && u.Scheme != "http" {
		return nil, errors.New("address must be an http:// or https:// url, eg. https://cicada.example.com")
	}
	if u.Hostname() == "" {
		return nil, errors.New("address names no host, expected eg. https://cicada.example.com")
	}
	if strings.ContainsAny(address, "?#") {
		return nil, errors.New("address must not carry a query or a fragment: requests are made to paths below it")
	}
	return u, nil
}

// Signs reports whether requests are signed with a signing key.
func (c *Client) Signs() bool {
	return c.signer != nil
}

// SigningHost is the host signed requests are made for: the lowercase
// `host[:port]` of the address, without the port when it is the
// default of the scheme. Core accepts a request signed for a host of
// its own (its `host`, or one of its `extra_hosts`) and no other.
// Empty unless requests are signed.
func (c *Client) SigningHost() string {
	return c.signingHost
}

// SigningPublicKey is the public key of the signing key (base64 spki
// der), which Core finds the signing key by. Not secret. Empty unless
// requests are signed.
func (c *Client) SigningPublicKey() string {
	if c.signer == nil {
		return ""
	}
	return c.signer.publicKey
}

// SigningHybridPublicKey is the registration string of the signing key:
// its public key with the fingerprint of its ML-DSA-65 key
// (`<public key>.<fingerprint>`), which registers it enrolled for
// post-quantum signatures. Not secret. Empty unless requests are
// signed.
func (c *Client) SigningHybridPublicKey() string {
	if c.signer == nil {
		return ""
	}
	return c.signer.publicKey + hybridSeparator + c.signer.fingerprint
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

// keyNotInitialized is the cause Core gives a read refused because the
// encryption key of what it reads awaits initialization
// (KEY_NOT_INITIALIZED in bin/core/src/encryption/keys.rs).
const keyNotInitialized = "Encryption key not initialized"

// IsAwaitingKey reports whether err is Core's 409 for a value it
// cannot read because its encryption key awaits initialization (a
// Memory key after every Core restart, a key behind one, a Split key's
// part): GetSecret / FindSecret / GetNode / FindNodeWithPath answer so
// rather than serve the value as empty.
func IsAwaitingKey(err error) bool {
	var apiErr *Error
	if !errors.As(err, &apiErr) || apiErr.Status != http.StatusConflict {
		return false
	}
	if strings.Contains(apiErr.Error_, "awaits initialization") {
		return true
	}
	for _, cause := range apiErr.Trace {
		if strings.Contains(cause, keyNotInitialized) {
			return true
		}
	}
	return false
}

// How Core's 401 starts when it refuses a signed request for something
// else than its key, which no other key would get past
// (mogh_auth_client::signature::SIGNED_FOR_ANOTHER_HOST and
// SIGNED_AT_ANOTHER_TIME). Core finds both out before it reads the
// body, and counts neither against its rate limiter.
const (
	// The host the request is signed for (X-Api-Host) is none Core is
	// configured with: its hosts have to change, or the address.
	signedForAnotherHost = "Signed for a host this server is not configured as"
	// The timestamp is further from Core's clock than it tolerates:
	// the clocks differ, or the request took too long to arrive.
	signedAtAnotherTime = "Signed at a time too far from the clock of this server"
)

// What Core's 401 says when a request signed with both keys arrives
// without its X-Api-Pq-Public-Key header: without the header Core reads
// the signature as an Ed25519 one, which it is too long for
// (notAnEd25519Signature), and says which header a signature of that
// length comes with (postQuantumHeaderLost).
const (
	notAnEd25519Signature = "X-API-SIGNATURE is not a signature (64 bytes, base64)"
	postQuantumHeaderLost = "which comes with X-API-PQ-PUBLIC-KEY"
)

// How Core's 401 starts when it refuses a request signed with both
// keys for the post-quantum key the signing key is registered with
// (mogh_auth_server::middleware::check_post_quantum_pin), which the
// key's registration has to change for.
const (
	// The key is not enrolled, and Core takes only keys which are
	// (POST_QUANTUM_KEY_NOT_REGISTERED): it is registered again, with
	// its fingerprint.
	postQuantumKeyNotRegistered = "This key is registered without its post-quantum key"
	// The key is enrolled with the fingerprint of another ML-DSA-65 key
	// than the one the request is signed with.
	anotherPostQuantumKey = "Signed with another post-quantum key"
)

// IsPostQuantumKeyNotRegistered reports whether err is Core's 401 for a
// signing key which is not enrolled for post-quantum signatures, where
// Core takes only keys which are: it is registered again, as its
// registration string.
func IsPostQuantumKeyNotRegistered(err error) bool {
	return isRefusal(err, postQuantumKeyNotRegistered)
}

// IsSignedWithAnotherPostQuantumKey reports whether err is Core's 401
// for a request signed with another ML-DSA-65 key than the one the
// signing key is enrolled with.
func IsSignedWithAnotherPostQuantumKey(err error) bool {
	return isRefusal(err, anotherPostQuantumKey)
}

// IsPostQuantumHeaderLost reports whether err is Core's 401 for a
// request signed with both keys which arrived without its
// X-Api-Pq-Public-Key header: something between the client and Core
// drops it.
func IsPostQuantumHeaderLost(err error) bool {
	return isRefusal(err, notAnEd25519Signature) && isRefusal(err, postQuantumHeaderLost)
}

// IsSignedForAnotherHost reports whether err is Core's 401 for a
// request signed for a host it is not configured with.
func IsSignedForAnotherHost(err error) bool {
	return isRefusal(err, signedForAnotherHost)
}

// IsSignedAtAnotherTime reports whether err is Core's 401 for a
// request signed at a time too far from its clock.
func IsSignedAtAnotherTime(err error) bool {
	return isRefusal(err, signedAtAnotherTime)
}

// isRefusal reports whether err is a 401 from the API which says text.
func isRefusal(err error, text string) bool {
	var apiErr *Error
	return errors.As(err, &apiErr) && apiErr.Status == http.StatusUnauthorized &&
		strings.Contains(apiErr.Error(), text)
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
// key of an admin, which is what the resources use.
func (c *Client) Manage(ctx context.Context, reqType string, params any, out any) error {
	return c.call(ctx, "/auth/manage/"+reqType, params, out)
}

// SupporterRead calls `/supporter/read/{reqType}`, the reads of the
// supporter api (mogh_supporter: the key in use and its branding),
// which takes an api key or a signing key as `/auth/manage` does.
// GetSupporterKeyInfo is for admins, GetSupporterBranding for every
// user.
func (c *Client) SupporterRead(ctx context.Context, reqType string, params any, out any) error {
	return c.call(ctx, "/supporter/read/"+reqType, params, out)
}

// SupporterWrite calls `/supporter/write/{reqType}`, the writes of the
// supporter api: setting or removing the key, and its branding.
// Admins only (403 otherwise), which is what the resources use.
func (c *Client) SupporterWrite(ctx context.Context, reqType string, params any, out any) error {
	return c.call(ctx, "/supporter/write/"+reqType, params, out)
}

func (c *Client) call(ctx context.Context, path string, params any, out any) error {
	if params == nil {
		params = map[string]any{}
	}
	body, err := json.Marshal(params)
	if err != nil {
		return fmt.Errorf("failed to serialize request params: %w", err)
	}
	resBody, err := c.sendAs(ctx, path, body)
	if err != nil {
		return c.headerLost(err)
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(resBody, out); err != nil {
		return fmt.Errorf("failed to parse response from %s: %w", path, err)
	}
	return nil
}

// timeAttempts is how many times in all a call sends a request Core
// refuses for its timestamp, each time signed anew. A request is signed
// before its connection exists, so the time to set that up (DNS, TCP,
// TLS, a proxy) counts against Core's tolerance of the timestamp (a
// second by default), and over a slow or lossy network so does the time
// the request itself takes to arrive: the next attempt, over the
// connection which is open by then, may arrive in time. Not when the
// clocks differ by more than Core tolerates (timeRefusal.clocksAlone),
// which no attempt gets past: the call stops at the first then.
const timeAttempts = 4

// sendTimed is send with the credential of the client (the api key
// pair, the signature or the JWT), sent again, signed anew (a new
// timestamp and nonce), each time Core refuses it for its timestamp (it
// says so before anything else, and has not read the body), up to
// timeAttempts in all. Each attempt is timed, from before it is signed
// to Core's answer: the last one refused is a *timeRefusal, which tells
// clocks that differ from a slow network by that time and what Core
// says.
func (c *Client) sendTimed(ctx context.Context, path string, body []byte) ([]byte, error) {
	for attempt := 1; ; attempt++ {
		// Taken before send signs: the time to Core's answer is then at
		// least the time the request took to reach Core.
		start := time.Now()
		resBody, err := c.send(ctx, path, body, "")
		if c.signer == nil || !IsSignedAtAnotherTime(err) {
			return resBody, err
		}
		refusal := newTimeRefusal(err, attempt, time.Since(start))
		if attempt == timeAttempts || refusal.clocksAlone() {
			return nil, refusal
		}
	}
}

// timeRefusal is the error of a call Core refused for the time its
// request was signed at, at every attempt: Core's refusal of the last
// one, how many were sent, and how long the last took.
type timeRefusal struct {
	// err is Core's refusal of the last attempt (a *Error).
	err      error
	attempts int
	// took is how long the last attempt took, from before it was signed
	// to Core's answer: at least the time the request took to reach
	// Core. On this machine's monotonic clock, which no clock
	// adjustment moves.
	took time.Duration
	// offMs is how far Core says the timestamp was from its clock, and
	// toleranceMs how far it tolerates: -1 when its answer does not say
	// (another wording, or something else answering in its place).
	offMs, toleranceMs int64
}

// timeRefusalNumbers reads the offset and the tolerance from Core's
// refusal (mogh_auth_server::middleware). The offset has no sign: Core
// does not say whether the timestamp was behind its clock or ahead of
// it.
var timeRefusalNumbers = regexp.MustCompile(`X-API-TIMESTAMP is (\d+)ms from it, (\d+)ms are tolerated`)

// msRounding is the most that rounding to milliseconds adds to what
// Core says over the time an attempt took: Core's offset is the
// difference of two millisecond timestamps, each truncated, and the
// time taken is truncated to milliseconds too.
const msRounding = 2

func newTimeRefusal(err error, attempts int, took time.Duration) *timeRefusal {
	r := &timeRefusal{err: err, attempts: attempts, took: took, offMs: -1, toleranceMs: -1}
	var apiErr *Error
	if !errors.As(err, &apiErr) {
		return r
	}
	if m := timeRefusalNumbers.FindStringSubmatch(apiErr.Error()); m != nil {
		off, offErr := strconv.ParseInt(m[1], 10, 64)
		tolerance, toleranceErr := strconv.ParseInt(m[2], 10, 64)
		if offErr == nil && toleranceErr == nil {
			r.offMs, r.toleranceMs = off, tolerance
		}
	}
	return r
}

// clockGapMs is how much the clocks differ by at least: Core saw the
// timestamp offMs from its clock, and the request took at most took to
// reach it, so the clocks account for at least the rest (whichever of
// the two clocks is ahead). 0 when the time taken accounts for all of
// it, which a slow network alone would do; -1 when Core does not say.
func (r *timeRefusal) clockGapMs() int64 {
	if r.offMs < 0 {
		return -1
	}
	return max(r.offMs-r.took.Milliseconds()-msRounding, 0)
}

// clocksAlone reports whether the clocks differ by more than Core
// tolerates: Core would refuse a request which reached it at once, so
// no attempt gets through.
func (r *timeRefusal) clocksAlone() bool {
	return r.toleranceMs >= 0 && r.clockGapMs() > r.toleranceMs
}

func (r *timeRefusal) Error() string {
	var b strings.Builder
	last := "the request"
	if r.attempts == 1 {
		b.WriteString("refused for the time it was signed at")
	} else {
		fmt.Fprintf(&b, "sent %d times, signed anew each time, and refused each time for the time it was signed at",
			r.attempts)
		last = "the last attempt"
	}
	took := r.took.Milliseconds()
	saw := fmt.Sprintf("Core saw the timestamp of %s %dms from its clock, %dms are tolerated, and %s took %dms to "+
		"get Core's answer", last, r.offMs, r.toleranceMs, last, took)
	switch gap := r.clockGapMs(); {
	case gap < 0:
		fmt.Fprintf(&b, ": the clock of this machine and the clock of Cicada Core differ by more than Core "+
			"tolerates (its signed_request_timestamp_tolerance_ms), or requests take that long to reach it: %s "+
			"took %dms to get Core's answer", last, took)
	case gap == 0:
		fmt.Fprintf(&b, ": %s, which accounts for all of it: requests take longer to reach Cicada Core than it "+
			"tolerates (its signed_request_timestamp_tolerance_ms), over a slow or lossy network between this "+
			"machine and Core, and the clocks need not differ", saw)
	case r.clocksAlone():
		fmt.Fprintf(&b, ": %s: the clock of this machine and the clock of Cicada Core differ by at least %dms, "+
			"more than Core tolerates (its signed_request_timestamp_tolerance_ms) however fast a request reaches "+
			"it", saw, gap)
	default:
		fmt.Fprintf(&b, ": %s: the clock of this machine and the clock of Cicada Core differ by at least %dms, "+
			"which with the time requests take to reach Core is more than it tolerates (its "+
			"signed_request_timestamp_tolerance_ms)", saw, gap)
	}
	b.WriteString(": ")
	b.WriteString(r.err.Error())
	return b.String()
}

func (r *timeRefusal) Unwrap() error { return r.err }

// IsSlowToReachCore reports whether err is a call Core refused for its
// timestamp at every attempt, where the time the last attempt took to
// get Core's answer accounts for all Core saw: requests take longer to
// reach Core than it tolerates, and the clocks need not differ.
func IsSlowToReachCore(err error) bool {
	var r *timeRefusal
	return errors.As(err, &r) && r.clockGapMs() == 0
}

// send makes one request to `path` with `body`, and returns the body
// of a 2xx answer or the *Error of any other. The request carries the
// api token `token`, or the credential of the client when token is
// empty.
func (c *Client) send(ctx context.Context, path string, body []byte, token string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.address+path, bytes.NewReader(body))
	if err != nil {
		// Not net/http's own error: it quotes the url, and with it the
		// userinfo of the address.
		return nil, fmt.Errorf("failed to build the request to %s%s", c.shown, path)
	}
	req.Header.Set("Content-Type", "application/json")
	switch {
	case token != "":
		// In X-Api-Token, not as the bearer of Authorization: the
		// `Authorization: Basic` that net/http makes of the userinfo of
		// the address goes along, for a proxy in front of Core. Core
		// reads the token from X-Api-Token on each of its APIs.
		req.Header.Set("X-Api-Token", token)
	case c.signer != nil:
		// Signed last, right before sending: Core refuses a timestamp
		// further than its tolerance (10 seconds by default) from its
		// clock. Never alongside the other credentials' headers, which
		// Core would take instead; the `Authorization: Basic` net/http
		// makes of the address's userinfo goes along, which Core passes
		// over. Every request is signed anew (a fresh timestamp and
		// nonce): Core refuses a signature it has already seen.
		if err := c.sign(req, path, body); err != nil {
			return nil, err
		}
	case c.jwt != "":
		req.Header.Set("Authorization", c.jwt)
	default:
		req.Header.Set("X-Api-Key", c.apiKey)
		req.Header.Set("X-Api-Secret", c.apiSecret)
	}
	res, err := c.http.Do(req)
	if err != nil {
		// net/http's error quotes the url, with the user name of the
		// address: only its cause is passed on.
		var urlErr *url.Error
		if errors.As(err, &urlErr) {
			err = urlErr.Err
		}
		return nil, fmt.Errorf("failed to reach cicada api at %s: %w", c.shown, err)
	}
	defer res.Body.Close()
	limit := maxAnswerBytes
	if res.StatusCode < 200 || res.StatusCode > 299 {
		limit = maxErrorAnswerBytes
	}
	// One byte past the bound tells an answer at the bound from a
	// longer one.
	resBody, err := io.ReadAll(io.LimitReader(res.Body, int64(limit)+1))
	if err != nil {
		return nil, fmt.Errorf("failed to read response body: %w", err)
	}
	cut := len(resBody) > limit
	if cut {
		resBody = resBody[:limit]
	}
	if res.StatusCode < 200 || res.StatusCode > 299 {
		return nil, answerError(res.StatusCode, resBody, cut)
	}
	if cut {
		return nil, fmt.Errorf("the answer to %s is larger than %d MiB, more than this provider reads: check that "+
			"%s is the address of Cicada Core", path, maxAnswerBytes>>20, c.shown)
	}
	return resBody, nil
}

// answerError is the *Error of an error answer (status) with body,
// which is cut when the answer was longer. Core's error json is taken
// as it is; any other body (a gateway's html page, another error
// shape) is the message, its first maxErrorTextBytes with a note when
// longer. Either way the text comes from the network and ends up in a
// terminal or a CI log, so its control characters are escaped
// (escapeControl): a trace line keeps its line breaks.
func answerError(status int, body []byte, cut bool) *Error {
	apiErr := &Error{Status: status}
	if !cut && json.Unmarshal(body, apiErr) == nil && apiErr.Error_ != "" {
		apiErr.Error_ = escapeControl(apiErr.Error_, false)
		for i, line := range apiErr.Trace {
			apiErr.Trace[i] = escapeControl(line, true)
		}
		return apiErr
	}
	apiErr.Trace = nil
	text := strings.TrimSpace(string(body))
	if cut || len(text) > maxErrorTextBytes {
		end := min(len(text), maxErrorTextBytes)
		// Cut between two characters.
		for end > 0 && end < len(text) && !utf8.RuneStart(text[end]) {
			end--
		}
		text = strings.TrimSpace(text[:end]) + " [cut: the answer is longer]"
	}
	if text == "" {
		text = http.StatusText(status)
	}
	apiErr.Error_ = escapeControl(text, false)
	return apiErr
}

// escapeControl spells each control character of text as an escape,
// as Core's escape_control does (Rust's escape_debug: `\n`, `\t`,
// `\u{1b}`), line breaks included unless keepLineBreaks: a text from
// the network must not drive the terminal or the log it is printed to
// (colors, a carriage return writing over a line, a title change).
func escapeControl(text string, keepLineBreaks bool) string {
	if !strings.ContainsFunc(text, unicode.IsControl) {
		return text
	}
	var b strings.Builder
	for _, r := range text {
		switch {
		case r == '\n' && keepLineBreaks:
			b.WriteRune(r)
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\r':
			b.WriteString(`\r`)
		case r == '\t':
			b.WriteString(`\t`)
		case r == 0:
			b.WriteString(`\0`)
		case unicode.IsControl(r):
			fmt.Fprintf(&b, `\u{%x}`, r)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// sign sets the headers of a signed request to `path` (relative to the
// address, as Core receives it: a proxy serving Core under a path
// prefix has to strip it) with `body`, exactly the bytes sent: the
// signature, and what it was made with and for, each given once. The
// host it is signed for is the address's (SigningHost), which Core
// reads from X-Api-Host and never from where the request arrives.
// The signature is made with both keys of the signing key, and goes
// with the ML-DSA-65 public key (X-Api-Pq-Public-Key):
// mogh_auth_client::signature::signed_request_headers.
func (c *Client) sign(req *http.Request, path string, body []byte) error {
	timestamp := time.Now().UnixMilli()
	nonce := newNonce()
	signature, err := signRequestHybrid(c.signer, c.signingHost, req.Method, path, timestamp, nonce, body)
	if err != nil {
		return err
	}
	req.Header.Set(apiTypeHeader, "User")
	req.Header.Set(apiPublicKeyHeader, c.signer.publicKey)
	req.Header.Set(apiPQPublicKeyHeader, c.signer.pqPublicKey)
	req.Header.Set(apiHostHeader, c.signingHost)
	req.Header.Set(apiTimestampHeader, strconv.FormatInt(timestamp, 10))
	req.Header.Set(apiNonceHeader, nonce)
	req.Header.Set(apiSignatureHeader, signature)
	return nil
}

// headerLost is err, saying what to change when Core refused a signed
// request because its X-Api-Pq-Public-Key header did not arrive
// (IsPostQuantumHeaderLost). Any other error is passed on as it is.
func (c *Client) headerLost(err error) error {
	if c.signer == nil || !IsPostQuantumHeaderLost(err) {
		return err
	}
	return fmt.Errorf("the request was signed with both keys of the signing key (post-quantum), and its "+
		"X-Api-Pq-Public-Key header did not reach Cicada Core: something in between (a proxy) drops it. Let "+
		"the header through: %w", err)
}
