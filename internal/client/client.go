// Package client is the typed HTTP client for the Secrets Bridge
// control plane.
//
// Hard rules:
//   - The session value goes in a header and appears in no log line,
//     error or response shape this package produces.
//   - No tool-facing method returns a secret value. The read surface
//     is metadata; the collect path writes bytes to a destination and
//     is deliberately not part of this scaffold.
package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/secrets-bridge/mcp/internal/session"
)

// SessionCookieName is the cookie the control plane reads a user
// session from. It accepts no other form: `Authorization: Bearer` is
// deliberately unread (api#191), so that logout, revocation and expiry
// apply to every way in.
//
// A headless client has no cookie jar, but setting the request header
// directly is all a cookie jar would have done. Presenting the session
// this way means the control plane needs no header path at all, and
// the one credential shape keeps its one code path.
const SessionCookieName = "sb_session"

// Errors the caller distinguishes.
var (
	// ErrUnauthorized means the session is absent, expired or revoked.
	// The caller re-runs the device flow rather than retrying.
	ErrUnauthorized = errors.New("client: unauthorized")
	// ErrForbidden means the session is valid but lacks the
	// permission. Retrying will not help; the person needs a wider
	// grant, which is not something this server can ask for.
	ErrForbidden = errors.New("client: forbidden")
	// ErrNotFound is a missing resource.
	ErrNotFound = errors.New("client: not found")
	// ErrRateLimited means the control plane asked for a pause.
	ErrRateLimited = errors.New("client: rate limited")
)

// Client talks to one control plane.
type Client struct {
	endpoint string
	http     *http.Client
	token    func() string
}

// New binds a client to an endpoint and an HTTP client. tokenFn is
// consulted per request so a re-authorization takes effect without
// rebuilding anything; it returns the empty string before the first
// flow completes.
func New(endpoint string, hc *http.Client, tokenFn func() string) *Client {
	if tokenFn == nil {
		tokenFn = func() string { return "" }
	}
	return &Client{
		endpoint: strings.TrimRight(endpoint, "/"),
		http:     hc,
		token:    tokenFn,
	}
}

// Endpoint returns the control plane this client is bound to.
func (c *Client) Endpoint() string { return c.endpoint }

// do performs a request and decodes a JSON body into out when non-nil.
// authed controls whether the session header is attached: the device
// flow routes must not carry one, since the whole point is that there
// is not a session yet.
func (c *Client) do(ctx context.Context, method, path string, body, out any, authed bool) error {
	var rdr io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return fmt.Errorf("client: encode request: %w", err)
		}
		rdr = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.endpoint+path, rdr)
	if err != nil {
		return fmt.Errorf("client: build request: %w", err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	if authed {
		tok := c.token()
		if tok == "" {
			return ErrUnauthorized
		}
		req.AddCookie(&http.Cookie{Name: SessionCookieName, Value: tok})
	}

	resp, err := c.http.Do(req)
	if err != nil {
		// A transport error can quote the URL; the endpoint may carry
		// userinfo, so report the method and path only.
		return fmt.Errorf("client: %s %s failed", method, path)
	}
	defer func() { _ = resp.Body.Close() }()

	if err := statusError(resp.StatusCode); err != nil {
		return err
	}
	if out == nil || resp.StatusCode == http.StatusNoContent {
		return nil
	}
	if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
		return fmt.Errorf("client: decode %s %s response: %w", method, path, err)
	}
	return nil
}

// statusError maps a status code to a sentinel, or nil for success.
func statusError(code int) error {
	switch {
	case code >= 200 && code < 300:
		return nil
	case code == http.StatusUnauthorized:
		return ErrUnauthorized
	case code == http.StatusForbidden:
		return ErrForbidden
	case code == http.StatusNotFound:
		return ErrNotFound
	case code == http.StatusTooManyRequests:
		return ErrRateLimited
	default:
		return fmt.Errorf("client: control plane returned %d", code)
	}
}

// --- device authorization grant -------------------------------------

type startDeviceRequest struct {
	ClientName string   `json:"client_name"`
	Scope      []string `json:"scope,omitempty"`
}

type startDeviceResponse struct {
	DeviceCode              string `json:"device_code"`
	UserCode                string `json:"user_code"`
	VerificationURI         string `json:"verification_uri"`
	VerificationURIComplete string `json:"verification_uri_complete"`
	ExpiresIn               int    `json:"expires_in"`
	Interval                int    `json:"interval"`
}

// StartDeviceAuth opens a flow and returns what the person must act on
// plus the device code to poll with. The device code is a credential:
// it is returned to the caller and never logged.
func (c *Client) StartDeviceAuth(
	ctx context.Context,
	clientName string,
	scope []string,
) (*session.Prompt, string, error) {
	var out startDeviceResponse
	err := c.do(ctx, http.MethodPost, "/api/v1/auth/device/start",
		startDeviceRequest{ClientName: clientName, Scope: scope}, &out, false)
	if err != nil {
		return nil, "", err
	}
	if out.DeviceCode == "" || out.UserCode == "" {
		return nil, "", errors.New("client: control plane returned an incomplete device authorization")
	}
	return &session.Prompt{
		VerificationURI:         out.VerificationURI,
		VerificationURIComplete: out.VerificationURIComplete,
		UserCode:                out.UserCode,
		ExpiresIn:               out.ExpiresIn,
	}, out.DeviceCode, nil
}

type tokenRequest struct {
	DeviceCode string `json:"device_code"`
	GrantType  string `json:"grant_type"`
}

type tokenResponse struct {
	SessionToken string `json:"session_token"`
	TokenType    string `json:"token_type"`
	ExpiresAt    string `json:"expires_at"`
	Error        string `json:"error"`
}

// deviceGrantType is the value RFC 8628 section 3.4 defines.
const deviceGrantType = "urn:ietf:params:oauth:grant-type:device_code"

// PollDeviceAuth exchanges a device code for a session once approved.
// The RFC 8628 conditions come back as the session package's
// sentinels so the caller's loop can act on them.
func (c *Client) PollDeviceAuth(
	ctx context.Context,
	deviceCode string,
) (string, time.Time, error) {
	// The pending and slow-down conditions arrive as 400 with a body,
	// so this path reads the response itself rather than going through
	// do()'s status mapping.
	raw, err := json.Marshal(tokenRequest{DeviceCode: deviceCode, GrantType: deviceGrantType})
	if err != nil {
		return "", time.Time{}, fmt.Errorf("client: encode token request: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		c.endpoint+"/api/v1/auth/device/token", bytes.NewReader(raw))
	if err != nil {
		return "", time.Time{}, fmt.Errorf("client: build token request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	resp, err := c.http.Do(req)
	if err != nil {
		return "", time.Time{}, errors.New("client: device token request failed")
	}
	defer func() { _ = resp.Body.Close() }()

	var out tokenResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return "", time.Time{}, fmt.Errorf("client: decode device token response: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return "", time.Time{}, deviceGrantError(out.Error)
	}
	if out.SessionToken == "" {
		return "", time.Time{}, errors.New("client: control plane approved the device but returned no session")
	}
	expiresAt, err := time.Parse(time.RFC3339, out.ExpiresAt)
	if err != nil {
		return "", time.Time{}, fmt.Errorf("client: device session expiry is not RFC 3339: %w", err)
	}
	return out.SessionToken, expiresAt, nil
}

// deviceGrantError maps an RFC 8628 error code to a sentinel.
func deviceGrantError(code string) error {
	switch code {
	case "authorization_pending":
		return session.ErrAuthorizationPending
	case "slow_down":
		return session.ErrSlowDown
	case "access_denied":
		return session.ErrAccessDenied
	case "expired_token":
		return session.ErrCodeExpired
	case "":
		return errors.New("client: device token request refused without a reason")
	default:
		return fmt.Errorf("client: device token request refused: %s", code)
	}
}

// Healthz reports whether the control plane answers. Used at startup to
// fail fast on a wrong endpoint rather than at the first tool call.
func (c *Client) Healthz(ctx context.Context) error {
	return c.do(ctx, http.MethodGet, "/healthz", nil, nil, false)
}
