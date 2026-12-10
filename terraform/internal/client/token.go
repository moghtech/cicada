package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"
)

// The token login (Config.TokenLogin): the API key pair or the signing
// key authenticates only the request that makes a short lived api token
// (CreateApiToken), and the token authenticates the other requests. A
// signing key then signs one request for each token, so the clock of
// this machine and the network to Core are important for that request
// only. An API key pair crosses the network once for each token.

// TokenName is the name of each api token that a client makes
// (CreateApiToken's `name`). The list of api tokens on the profile page
// shows it.
const TokenName = "Terraform provider"

// tokenPrefix starts each api token (T_<40 characters>_T).
const tokenPrefix = "T_"

const (
	createTokenPath = "/write/CreateApiToken"
	revokeTokenPath = "/write/RevokeApiToken"
)

// tokenTTL is the life of each api token that a client makes, from the
// time Core makes it. Variables, so that the tests can make them
// shorter.
var tokenTTL = 15 * time.Minute

// tokenMargin is how long before the end of tokenTTL the client makes
// the next token. The client counts tokenTTL on the monotonic clock of
// this machine, from before it sends the request that makes the token:
// the token is then replaced at least tokenMargin before Core ends it,
// however far the two clocks are apart.
var tokenMargin = time.Minute

// tokenLogin is the api token of a client with Config.TokenLogin.
type tokenLogin struct {
	// lock is held while the token is read, made or revoked. A channel
	// (of one), so that a request which waits for a new token stops when
	// its context ends.
	lock chan struct{}
	// token is the current api token: empty before the first one, and
	// after RevokeTokens.
	token string
	// replaceAt is when the client makes the next token.
	replaceAt time.Time
}

// live holds the clients that have an api token, which RevokeTokens
// revokes.
var live = struct {
	sync.Mutex
	clients map[*Client]bool
}{clients: map[*Client]bool{}}

// acquire takes the lock of t, or gives the error of ctx when ctx ends
// first.
func (t *tokenLogin) acquire(ctx context.Context) error {
	select {
	case t.lock <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (t *tokenLogin) release() { <-t.lock }

// Login checks the credential with Core before any other request, so
// that a bad credential stops the provider when it is configured. With
// TokenLogin it makes the first api token, which the next requests use.
// Without TokenLogin it reads GetVersion.
func (c *Client) Login(ctx context.Context) error {
	if c.login == nil {
		var version Version
		return c.Read(ctx, "GetVersion", nil, &version)
	}
	_, err := c.token(ctx, "")
	return c.headerLost(err)
}

// sendAs is send with the credential of the client. With TokenLogin
// that is the api token: when Core refuses the token (401), the client
// makes a new one and sends the request one more time. Core refuses a
// token before it reads the request, so the first attempt changed
// nothing. Core refuses a token that it ended before this client
// expected (its clock jumped forward), or that was revoked (the token
// itself, or its key or user deleted). When Core refuses the key too,
// the error is the refusal of the new token. When Core refuses the
// new token too, something between this machine and Core (a proxy)
// can drop the X-Api-Token header: the error says so.
func (c *Client) sendAs(ctx context.Context, path string, body []byte) ([]byte, error) {
	if c.login == nil {
		return c.sendTimed(ctx, path, body)
	}
	token, err := c.token(ctx, "")
	if err != nil {
		return nil, err
	}
	resBody, err := c.send(ctx, path, body, token)
	var apiErr *Error
	if !errors.As(err, &apiErr) || apiErr.Status != http.StatusUnauthorized {
		return resBody, err
	}
	if token, err = c.token(ctx, token); err != nil {
		return nil, err
	}
	resBody, err = c.send(ctx, path, body, token)
	if errors.As(err, &apiErr) && apiErr.Status == http.StatusUnauthorized {
		return nil, fmt.Errorf("refused with a new api token too (`token_login`): check that something between this "+
			"machine and Cicada Core (a proxy) lets the X-Api-Token header through, or set `token_login = false`: %w",
			err)
	}
	return resBody, err
}

// token is the api token to send a request with: the current one, or a
// new one when there is none yet, when the current one is due
// (replaceAt), or when the current one is stale (the token that Core
// just refused). A stale token that another request has already
// replaced is not replaced again: requests that Core refused together
// get one new token.
func (c *Client) token(ctx context.Context, stale string) (string, error) {
	t := c.login
	if err := t.acquire(ctx); err != nil {
		return "", err
	}
	defer t.release()
	if t.token != "" && t.token != stale && time.Now().Before(t.replaceAt) {
		return t.token, nil
	}
	start := time.Now()
	token, err := c.mint(ctx)
	if err != nil {
		return "", err
	}
	// The token that this one replaces is not revoked: requests that
	// are on the way may still use it, and it ends within tokenMargin.
	t.token, t.replaceAt = token, start.Add(tokenTTL-tokenMargin)
	live.Lock()
	live.clients[c] = true
	live.Unlock()
	return token, nil
}

// mint makes a new api token from the API key pair or the signing key
// of the client (CreateApiToken), signed anew when Core refuses the
// time it was signed at (sendTimed).
func (c *Client) mint(ctx context.Context) (string, error) {
	body, err := json.Marshal(map[string]any{
		"name":        TokenName,
		"ttl_seconds": int64(tokenTTL / time.Second),
	})
	if err != nil {
		return "", err
	}
	resBody, err := c.sendTimed(ctx, createTokenPath, body)
	if err != nil {
		return "", fmt.Errorf("making a short lived api token (CreateApiToken, `token_login`): %w", err)
	}
	var minted struct {
		Token string `json:"token"`
	}
	if json.Unmarshal(resBody, &minted) != nil || !strings.HasPrefix(minted.Token, tokenPrefix) {
		return "", fmt.Errorf("the answer to %s holds no api token: check that %s is the address of Cicada "+
			"Core", createTokenPath, c.shown)
	}
	return minted.Token, nil
}

// RevokeTokens revokes the api token of each client that has one
// (RevokeApiToken, sent with the token), so that no token stays usable
// after the provider stops. The provider calls it when Terraform has
// stopped it. It is best effort, and stops when ctx ends: a token that
// Core does not revoke (Core is out of reach, or the process is
// stopped first) ends at the end of its life (tokenTTL). The error
// joins the error of each revoke that failed.
func RevokeTokens(ctx context.Context) error {
	live.Lock()
	clients := make([]*Client, 0, len(live.clients))
	for c := range live.clients {
		clients = append(clients, c)
	}
	clear(live.clients)
	live.Unlock()
	errs := make([]error, len(clients))
	var wg sync.WaitGroup
	for i, c := range clients {
		wg.Go(func() { errs[i] = c.revokeToken(ctx) })
	}
	wg.Wait()
	return errors.Join(errs...)
}

// revokeToken revokes the api token of the client, if it has one, and
// forgets it.
func (c *Client) revokeToken(ctx context.Context) error {
	t := c.login
	if err := t.acquire(ctx); err != nil {
		return err
	}
	token := t.token
	t.token = ""
	t.release()
	if token == "" {
		return nil
	}
	if _, err := c.send(ctx, revokeTokenPath, []byte("{}"), token); err != nil {
		return fmt.Errorf("revoking the api token of %s: %w", c.shown, err)
	}
	return nil
}
