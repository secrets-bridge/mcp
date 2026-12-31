package client

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/secrets-bridge/mcp/internal/session"
)

func newClient(t *testing.T, h http.HandlerFunc, token string) (*Client, func()) {
	t.Helper()
	srv := httptest.NewServer(h)
	return New(srv.URL, srv.Client(), func() string { return token }), srv.Close
}

func TestStartDeviceAuth_ReturnsThePromptAndTheDeviceCode(t *testing.T) {
	c, done := newClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/auth/device/start" {
			t.Errorf("path = %s", r.URL.Path)
		}
		var body startDeviceRequest
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Errorf("decode: %v", err)
		}
		if body.ClientName != "mcp on test" {
			t.Errorf("client_name = %q", body.ClientName)
		}
		_ = json.NewEncoder(w).Encode(startDeviceResponse{
			DeviceCode:              "dev-code",
			UserCode:                "BCDF-GHJK",
			VerificationURI:         "https://cp.example.com/device",
			VerificationURIComplete: "https://cp.example.com/device?user_code=BCDF-GHJK",
			ExpiresIn:               600,
			Interval:                5,
		})
	}, "")
	defer done()

	prompt, deviceCode, err := c.StartDeviceAuth(context.Background(), "mcp on test", nil)
	if err != nil {
		t.Fatalf("StartDeviceAuth: %v", err)
	}
	if deviceCode != "dev-code" {
		t.Fatalf("device code = %q", deviceCode)
	}
	if prompt.UserCode != "BCDF-GHJK" || prompt.ExpiresIn != 600 {
		t.Fatalf("prompt = %+v", prompt)
	}
}

// The device-flow routes exist precisely because there is no session
// yet, so sending one would be a contradiction and, on a shared
// endpoint, would hand a credential to a route that never needs it.
func TestDeviceFlowRoutes_CarryNoSession(t *testing.T) {
	for _, tc := range []struct {
		name string
		call func(c *Client) error
	}{
		{"start", func(c *Client) error {
			_, _, err := c.StartDeviceAuth(context.Background(), "mcp on test", nil)
			return err
		}},
		{"token", func(c *Client) error {
			_, _, err := c.PollDeviceAuth(context.Background(), "dev-code")
			return err
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, done := newClient(t, func(w http.ResponseWriter, r *http.Request) {
				if cookie, err := r.Cookie(SessionCookieName); err == nil {
					t.Errorf("%s sent a session cookie (%s)", tc.name, cookie.Name)
				}
				if r.URL.Path == "/api/v1/auth/device/start" {
					_ = json.NewEncoder(w).Encode(startDeviceResponse{
						DeviceCode: "dev-code", UserCode: "BCDF-GHJK",
					})
					return
				}
				_ = json.NewEncoder(w).Encode(tokenResponse{
					SessionToken: "tok", TokenType: "session",
					ExpiresAt: time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
				})
			}, "a-live-session-token")
			defer done()
			if err := tc.call(c); err != nil {
				t.Fatalf("%s: %v", tc.name, err)
			}
		})
	}
}

func TestPollDeviceAuth_MapsEveryRFC8628Condition(t *testing.T) {
	for _, tc := range []struct {
		code string
		want error
	}{
		{"authorization_pending", session.ErrAuthorizationPending},
		{"slow_down", session.ErrSlowDown},
		{"access_denied", session.ErrAccessDenied},
		{"expired_token", session.ErrCodeExpired},
	} {
		t.Run(tc.code, func(t *testing.T) {
			c, done := newClient(t, func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(tokenResponse{Error: tc.code})
			}, "")
			defer done()
			_, _, err := c.PollDeviceAuth(context.Background(), "dev-code")
			if !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestPollDeviceAuth_ApprovedReturnsTheSession(t *testing.T) {
	expiry := time.Now().Add(12 * time.Hour).UTC().Truncate(time.Second)
	c, done := newClient(t, func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(tokenResponse{
			SessionToken: "session-token",
			TokenType:    "session",
			ExpiresAt:    expiry.Format(time.RFC3339),
		})
	}, "")
	defer done()

	tok, got, err := c.PollDeviceAuth(context.Background(), "dev-code")
	if err != nil {
		t.Fatalf("PollDeviceAuth: %v", err)
	}
	if tok != "session-token" {
		t.Fatalf("token = %q", tok)
	}
	if !got.Equal(expiry) {
		t.Fatalf("expiry = %s, want %s", got, expiry)
	}
}

// An approval with no session, or an unparseable expiry, is a broken
// control plane. Treating either as success would store a session the
// server cannot reason about.
func TestPollDeviceAuth_RefusesAnIncompleteApproval(t *testing.T) {
	for _, tc := range []struct {
		name string
		body tokenResponse
	}{
		{"no session token", tokenResponse{TokenType: "session", ExpiresAt: time.Now().Format(time.RFC3339)}},
		{"unparseable expiry", tokenResponse{SessionToken: "tok", ExpiresAt: "next tuesday"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, done := newClient(t, func(w http.ResponseWriter, _ *http.Request) {
				_ = json.NewEncoder(w).Encode(tc.body)
			}, "")
			defer done()
			if _, _, err := c.PollDeviceAuth(context.Background(), "dev-code"); err == nil {
				t.Fatal("an incomplete approval was accepted")
			}
		})
	}
}

// Every authenticated call presents the session as the cookie the
// control plane already reads, so no header path is needed there.
func TestAuthenticatedCalls_PresentTheSessionCookie(t *testing.T) {
	var seen string
	c, done := newClient(t, func(w http.ResponseWriter, r *http.Request) {
		if cookie, err := r.Cookie(SessionCookieName); err == nil {
			seen = cookie.Value
		}
		w.WriteHeader(http.StatusNoContent)
	}, "a-live-session-token")
	defer done()

	if err := c.do(context.Background(), http.MethodGet, "/api/v1/requests", nil, nil, true); err != nil {
		t.Fatalf("do: %v", err)
	}
	if seen != "a-live-session-token" {
		t.Fatalf("session cookie = %q, want the held token", seen)
	}
}

func TestAuthenticatedCalls_RefuseEarlyWithoutASession(t *testing.T) {
	var reached bool
	c, done := newClient(t, func(w http.ResponseWriter, _ *http.Request) {
		reached = true
		w.WriteHeader(http.StatusNoContent)
	}, "")
	defer done()

	err := c.do(context.Background(), http.MethodGet, "/api/v1/requests", nil, nil, true)
	if !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("err = %v, want ErrUnauthorized", err)
	}
	if reached {
		t.Fatal("a request went out without a session")
	}
}

func TestStatusError_MapsWhatTheCallerActsOn(t *testing.T) {
	for _, tc := range []struct {
		code int
		want error
	}{
		{http.StatusOK, nil},
		{http.StatusNoContent, nil},
		{http.StatusUnauthorized, ErrUnauthorized},
		{http.StatusForbidden, ErrForbidden},
		{http.StatusNotFound, ErrNotFound},
		{http.StatusTooManyRequests, ErrRateLimited},
	} {
		if got := statusError(tc.code); !errors.Is(got, tc.want) {
			t.Fatalf("statusError(%d) = %v, want %v", tc.code, got, tc.want)
		}
	}
	if err := statusError(http.StatusInternalServerError); err == nil {
		t.Fatal("a 500 was treated as success")
	}
}

// A transport failure must not quote the URL: the endpoint can carry
// userinfo, and this error reaches the logs.
func TestTransportFailure_DoesNotEchoTheEndpoint(t *testing.T) {
	const secret = "hunter2-should-never-appear"
	c := New("https://user:"+secret+"@127.0.0.1:1", http.DefaultClient, func() string { return "tok" })
	err := c.do(context.Background(), http.MethodGet, "/api/v1/requests", nil, nil, true)
	if err == nil {
		t.Fatal("expected a transport error")
	}
	if strings.Contains(err.Error(), secret) {
		t.Fatalf("error leaked the embedded credential: %q", err)
	}
}
