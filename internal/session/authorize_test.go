package session

import (
	"bytes"
	"context"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeFlow scripts the control plane side of the grant.
type fakeFlow struct {
	mu         sync.Mutex
	prompt     *Prompt
	deviceCode string
	startErr   error
	// replies are returned in order; the last one repeats.
	replies []error
	calls   int
	token   string
	expiry  time.Time
}

func (f *fakeFlow) StartDeviceAuth(context.Context, string, []string) (*Prompt, string, error) {
	if f.startErr != nil {
		return nil, "", f.startErr
	}
	return f.prompt, f.deviceCode, nil
}

func (f *fakeFlow) PollDeviceAuth(context.Context, string) (string, time.Time, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	i := f.calls
	f.calls++
	if i >= len(f.replies) {
		i = len(f.replies) - 1
	}
	if err := f.replies[i]; err != nil {
		return "", time.Time{}, err
	}
	return f.token, f.expiry, nil
}

func newAuthorizer(t *testing.T, flow DeviceFlow, out *bytes.Buffer) (*Authorizer, *Store) {
	t.Helper()
	store := NewStore(filepath.Join(t.TempDir(), "session.json"))
	a := NewAuthorizer(store, flow, "https://cp.example.com", "mcp on test", nil, out)
	// Collapse the poll interval so the loop does not take real
	// seconds; the back-off arithmetic is asserted separately.
	a.sleep = func(time.Duration) {}
	return a, store
}

func TestAuthorize_WaitsThroughPendingThenStoresTheSession(t *testing.T) {
	var out bytes.Buffer
	flow := &fakeFlow{
		prompt:     &Prompt{VerificationURI: "https://cp.example.com/device", UserCode: "BCDF-GHJK", ExpiresIn: 600},
		deviceCode: "dev-code",
		replies:    []error{ErrAuthorizationPending, ErrAuthorizationPending, nil},
		token:      "session-token",
		expiry:     time.Now().Add(12 * time.Hour).UTC().Truncate(time.Second),
	}
	a, store := newAuthorizer(t, flow, &out)

	got, err := a.Authorize(context.Background())
	if err != nil {
		t.Fatalf("Authorize: %v", err)
	}
	if got.Token != "session-token" {
		t.Fatalf("token = %q, want session-token", got.Token)
	}
	if flow.calls != 3 {
		t.Fatalf("polled %d times, want 3", flow.calls)
	}
	stored, err := store.Load()
	if err != nil {
		t.Fatalf("Load after Authorize: %v", err)
	}
	if stored.Token != "session-token" {
		t.Fatal("the approved session was not persisted")
	}
}

// The prompt is the one place a person is addressed, so it must carry
// the user code and the URL. It must NOT carry the device code, which
// is this process's own credential.
func TestAuthorize_PromptShowsTheUserCodeAndNotTheDeviceCode(t *testing.T) {
	var out bytes.Buffer
	flow := &fakeFlow{
		prompt: &Prompt{
			VerificationURI:         "https://cp.example.com/device",
			VerificationURIComplete: "https://cp.example.com/device?user_code=BCDF-GHJK",
			UserCode:                "BCDF-GHJK",
			ExpiresIn:               600,
		},
		deviceCode: "SECRET-DEVICE-CODE",
		replies:    []error{nil},
		token:      "session-token",
		expiry:     time.Now().Add(time.Hour),
	}
	a, _ := newAuthorizer(t, flow, &out)
	if _, err := a.Authorize(context.Background()); err != nil {
		t.Fatalf("Authorize: %v", err)
	}

	text := out.String()
	if !strings.Contains(text, "BCDF-GHJK") {
		t.Fatalf("prompt omits the user code:\n%s", text)
	}
	if !strings.Contains(text, "https://cp.example.com/device?user_code=BCDF-GHJK") {
		t.Fatalf("prompt omits the verification URL:\n%s", text)
	}
	if strings.Contains(text, "SECRET-DEVICE-CODE") {
		t.Fatalf("prompt leaked the device code:\n%s", text)
	}
	if strings.Contains(text, "session-token") {
		t.Fatalf("prompt leaked the session token:\n%s", text)
	}
}

func TestAuthorize_BacksOffWhenToldToSlowDown(t *testing.T) {
	var out bytes.Buffer
	flow := &fakeFlow{
		prompt:     &Prompt{UserCode: "BCDF-GHJK"},
		deviceCode: "dev-code",
		replies:    []error{ErrSlowDown, ErrSlowDown, nil},
		token:      "session-token",
		expiry:     time.Now().Add(time.Hour),
	}
	a, _ := newAuthorizer(t, flow, &out)
	var waits []time.Duration
	a.sleep = func(d time.Duration) { waits = append(waits, d) }

	if _, err := a.Authorize(context.Background()); err != nil {
		t.Fatalf("Authorize: %v", err)
	}
	if len(waits) != 3 {
		t.Fatalf("slept %d times, want 3", len(waits))
	}
	if waits[0] >= waits[1] || waits[1] >= waits[2] {
		t.Fatalf("intervals did not grow across slow_down: %v", waits)
	}
}

func TestAuthorize_BackOffIsCapped(t *testing.T) {
	var out bytes.Buffer
	// Enough slow_down replies to blow past the cap if it were absent.
	replies := make([]error, 20)
	for i := range replies {
		replies[i] = ErrSlowDown
	}
	replies[19] = nil
	flow := &fakeFlow{
		prompt: &Prompt{UserCode: "BCDF-GHJK"}, deviceCode: "dev-code",
		replies: replies, token: "t", expiry: time.Now().Add(time.Hour),
	}
	a, _ := newAuthorizer(t, flow, &out)
	var maxWait time.Duration
	a.sleep = func(d time.Duration) {
		if d > maxWait {
			maxWait = d
		}
	}
	if _, err := a.Authorize(context.Background()); err != nil {
		t.Fatalf("Authorize: %v", err)
	}
	if maxWait > maxPollInterval {
		t.Fatalf("interval reached %s, want it capped at %s", maxWait, maxPollInterval)
	}
}

func TestAuthorize_TerminalConditionsStopTheLoop(t *testing.T) {
	for _, tc := range []struct {
		name  string
		reply error
	}{
		{"the person refused", ErrAccessDenied},
		{"the code expired", ErrCodeExpired},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			flow := &fakeFlow{
				prompt: &Prompt{UserCode: "BCDF-GHJK"}, deviceCode: "dev-code",
				replies: []error{tc.reply},
			}
			a, _ := newAuthorizer(t, flow, &out)
			if _, err := a.Authorize(context.Background()); !errors.Is(err, tc.reply) {
				t.Fatalf("Authorize err = %v, want %v", err, tc.reply)
			}
			if flow.calls != 1 {
				t.Fatalf("polled %d times after a terminal answer, want 1", flow.calls)
			}
		})
	}
}

func TestEnsure_ReusesAUsableStoredSessionWithoutAFlow(t *testing.T) {
	var out bytes.Buffer
	flow := &fakeFlow{startErr: errors.New("a flow should not have started")}
	a, store := newAuthorizer(t, flow, &out)
	if err := store.Save(&Stored{
		Token:     "existing",
		ExpiresAt: time.Now().Add(time.Hour),
		Endpoint:  "https://cp.example.com",
	}); err != nil {
		t.Fatalf("Save: %v", err)
	}

	got, err := a.Ensure(context.Background())
	if err != nil {
		t.Fatalf("Ensure: %v", err)
	}
	if got.Token != "existing" {
		t.Fatalf("token = %q, want the stored session reused", got.Token)
	}
	if out.Len() != 0 {
		t.Fatalf("Ensure prompted the person despite a usable session:\n%s", out.String())
	}
}

func TestEnsure_RunsAFlowWhenTheStoredSessionIsForAnotherEndpoint(t *testing.T) {
	var out bytes.Buffer
	flow := &fakeFlow{
		prompt: &Prompt{UserCode: "BCDF-GHJK"}, deviceCode: "dev-code",
		replies: []error{nil}, token: "fresh", expiry: time.Now().Add(time.Hour),
	}
	a, store := newAuthorizer(t, flow, &out)
	if err := store.Save(&Stored{
		Token:     "stale",
		ExpiresAt: time.Now().Add(time.Hour),
		Endpoint:  "https://a-different-install.example.com",
	}); err != nil {
		t.Fatalf("Save: %v", err)
	}

	got, err := a.Ensure(context.Background())
	if err != nil {
		t.Fatalf("Ensure: %v", err)
	}
	if got.Token != "fresh" {
		t.Fatalf("token = %q, want a fresh session rather than the other install's", got.Token)
	}
}

func TestAuthorize_HonoursACancelledContext(t *testing.T) {
	var out bytes.Buffer
	flow := &fakeFlow{
		prompt: &Prompt{UserCode: "BCDF-GHJK"}, deviceCode: "dev-code",
		replies: []error{ErrAuthorizationPending},
	}
	a, _ := newAuthorizer(t, flow, &out)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := a.Authorize(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("Authorize err = %v, want context.Canceled", err)
	}
}
