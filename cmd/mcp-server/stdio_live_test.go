package main_test

// End-to-end test: build the server, point it at a fake control plane,
// drive it over the stdio transport as a real MCP client would, and
// assert the handshake completes.
//
// This is the test that proves the pieces fit: config, TLS posture,
// device flow, session storage and the MCP transport all run together
// in a real process.

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// safeBuffer collects a subprocess's stderr. exec.Cmd writes it from a
// copier goroutine, so a plain strings.Builder would race with any read
// the test does while the process is still running.
type safeBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *safeBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *safeBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// buildServer compiles the server once per test binary.
func buildServer(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "mcp-server")
	cmd := exec.Command("go", "build", "-o", bin, ".")
	cmd.Dir = "."
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}
	return bin
}

// fakeControlPlane serves the handful of routes startup touches. polls
// counts how many times the token endpoint was hit, so a test can make
// the approval arrive on a later poll.
type fakeControlPlane struct {
	polls          atomic.Int32
	approveAfter   int32
	sessionToken   string
	sessionExpires time.Time
}

func (f *fakeControlPlane) handler(t *testing.T) http.Handler {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})
	mux.HandleFunc("/api/v1/auth/device/start", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"device_code":               "dev-code",
			"user_code":                 "BCDF-GHJK",
			"verification_uri":          "https://cp.example.test/device",
			"verification_uri_complete": "https://cp.example.test/device?user_code=BCDF-GHJK",
			"expires_in":                600,
			"interval":                  1,
		})
	})
	mux.HandleFunc("/api/v1/auth/device/token", func(w http.ResponseWriter, _ *http.Request) {
		if f.polls.Add(1) <= f.approveAfter {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "authorization_pending"})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"session_token": f.sessionToken,
			"token_type":    "session",
			"expires_at":    f.sessionExpires.UTC().Format(time.RFC3339),
		})
	})
	return mux
}

func TestLive_StdioHandshakeCompletesAfterApproval(t *testing.T) {
	bin := buildServer(t)
	cp := &fakeControlPlane{
		approveAfter:   1, // pending once, then approved
		sessionToken:   "live-session-token",
		sessionExpires: time.Now().Add(12 * time.Hour),
	}
	srv := httptest.NewServer(cp.handler(t))
	defer srv.Close()

	sessionFile := filepath.Join(t.TempDir(), "session.json")
	cmd := exec.Command(bin)
	cmd.Env = append(os.Environ(),
		"SB_CP_ENDPOINT="+srv.URL,
		"SB_INSECURE_TRANSPORT=true", // httptest serves plain http
		"SB_SESSION_FILE="+sessionFile,
		"SB_CLIENT_NAME=mcp on test",
		"LOG_LEVEL=debug",
	)
	var stderr safeBuffer
	cmd.Stderr = &stderr

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	client := mcp.NewClient(&mcp.Implementation{Name: "test-harness", Version: "0"}, nil)
	cs, err := client.Connect(ctx, &mcp.CommandTransport{Command: cmd}, nil)
	if err != nil {
		t.Fatalf("Connect: %v\nstderr:\n%s", err, stderr.String())
	}
	defer func() { _ = cs.Close() }()

	init := cs.InitializeResult()
	if init == nil || init.ServerInfo == nil {
		t.Fatalf("no initialize result\nstderr:\n%s", stderr.String())
	}
	if init.ServerInfo.Name != "secrets-bridge" {
		t.Fatalf("server name = %q, want secrets-bridge", init.ServerInfo.Name)
	}

	// The scaffold registers no tools on purpose; mcp#3 and mcp#4 add
	// them. Asserting zero keeps a later change honest about when the
	// surface actually appears.
	tools, err := cs.ListTools(ctx, nil)
	if err != nil {
		t.Fatalf("ListTools: %v\nstderr:\n%s", err, stderr.String())
	}
	if len(tools.Tools) != 0 {
		t.Fatalf("server advertises %d tools, want 0 in the scaffold", len(tools.Tools))
	}

	// The device flow really ran: pending once, then approved.
	if got := cp.polls.Load(); got < 2 {
		t.Fatalf("token endpoint polled %d times, want at least 2", got)
	}

	// The session was persisted at owner-only permissions.
	info, err := os.Stat(sessionFile)
	if err != nil {
		t.Fatalf("Stat session file: %v", err)
	}
	if got := info.Mode().Perm(); got != 0o600 {
		t.Fatalf("session file mode = %04o, want 0600", got)
	}

	// Nothing on stderr may carry the session or the device code. The
	// person-facing prompt and every log line go there, so this is the
	// one stream that could leak either.
	logs := stderr.String()
	for _, secret := range []string{"live-session-token", "dev-code"} {
		if strings.Contains(logs, secret) {
			t.Fatalf("stderr leaked %q:\n%s", secret, logs)
		}
	}
	// The prompt a person needs must still be there.
	if !strings.Contains(logs, "BCDF-GHJK") {
		t.Fatalf("stderr omits the user code a person has to type:\n%s", logs)
	}
}

// A stored session is reused, so an assistant restarting does not make
// the person approve again.
func TestLive_StoredSessionIsReusedWithoutAnotherApproval(t *testing.T) {
	bin := buildServer(t)
	cp := &fakeControlPlane{
		sessionToken:   "live-session-token",
		sessionExpires: time.Now().Add(12 * time.Hour),
	}
	srv := httptest.NewServer(cp.handler(t))
	defer srv.Close()

	sessionFile := filepath.Join(t.TempDir(), "session.json")
	stored, err := json.Marshal(map[string]any{
		"token":      "already-approved",
		"expires_at": time.Now().Add(6 * time.Hour).UTC().Format(time.RFC3339),
		"endpoint":   srv.URL,
	})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if err := os.WriteFile(sessionFile, stored, 0o600); err != nil {
		t.Fatalf("seed session: %v", err)
	}

	cmd := exec.Command(bin)
	cmd.Env = append(os.Environ(),
		"SB_CP_ENDPOINT="+srv.URL,
		"SB_INSECURE_TRANSPORT=true",
		"SB_SESSION_FILE="+sessionFile,
	)
	var stderr safeBuffer
	cmd.Stderr = &stderr

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	client := mcp.NewClient(&mcp.Implementation{Name: "test-harness", Version: "0"}, nil)
	cs, err := client.Connect(ctx, &mcp.CommandTransport{Command: cmd}, nil)
	if err != nil {
		t.Fatalf("Connect: %v\nstderr:\n%s", err, stderr.String())
	}
	defer func() { _ = cs.Close() }()

	if got := cp.polls.Load(); got != 0 {
		t.Fatalf("token endpoint polled %d times, want 0 when a usable session is stored", got)
	}
	if strings.Contains(stderr.String(), "BCDF-GHJK") {
		t.Fatalf("the person was prompted despite a usable stored session:\n%s", stderr.String())
	}
}

// A plaintext endpoint must stop the server at startup, not at the
// first tool call.
func TestLive_PlainHTTPIsRefusedWithoutTheOverride(t *testing.T) {
	bin := buildServer(t)
	cmd := exec.Command(bin)
	cmd.Env = append(os.Environ(),
		"SB_CP_ENDPOINT=http://cp.example.test",
		"SB_SESSION_FILE="+filepath.Join(t.TempDir(), "session.json"),
	)
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatal("the server started against a plaintext endpoint")
	}
	if !strings.Contains(string(out), "plain http://") {
		t.Fatalf("output does not explain the refusal:\n%s", out)
	}
}
