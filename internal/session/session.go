// Package session obtains and stores the control plane session this
// server acts under.
//
// The server has no identity of its own. It holds a session belonging
// to the person who authorized it, obtained through the device
// authorization grant (RFC 8628, api#374): this process asks the
// control plane to start a flow, shows the person a URL and a short
// code, and polls until they approve it in a browser where login and
// MFA already apply.
//
// Hard rules:
//   - The session value is written at mode 0600 and never logged, at
//     any level, including in an error.
//   - The file is written atomically, so a crash mid-write leaves
//     either the old session or the new one, never half of either.
package session

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// ErrNoSession means nothing usable is stored and a flow must run.
var ErrNoSession = errors.New("session: no stored session")

// Stored is the on-disk shape.
type Stored struct {
	// Token is the session credential. Never log this field.
	Token string `json:"token"`
	// ExpiresAt is the absolute deadline the control plane set. The
	// server re-runs the flow once it passes rather than discovering
	// the expiry through a 401 mid-task.
	ExpiresAt time.Time `json:"expires_at"`
	// Endpoint records which control plane issued it, so a session is
	// not replayed against a different install after a config change.
	Endpoint string `json:"endpoint"`
}

// Usable reports whether the stored session can still be presented.
// A session inside its last minute is treated as spent: a tool call
// that starts now would likely outlive it.
func (s *Stored) Usable(now time.Time, endpoint string) bool {
	if s == nil || s.Token == "" {
		return false
	}
	if s.Endpoint != endpoint {
		return false
	}
	return s.ExpiresAt.After(now.Add(time.Minute))
}

// Store reads and writes the session file.
type Store struct {
	path string
}

// NewStore binds a store to a path.
func NewStore(path string) *Store { return &Store{path: path} }

// Path returns the file the store manages.
func (s *Store) Path() string { return s.path }

// Load returns the stored session, or ErrNoSession when the file is
// absent. A malformed file is reported as an error rather than
// silently discarded, so a broken state is visible instead of looking
// like a first run.
func (s *Store) Load() (*Stored, error) {
	raw, err := os.ReadFile(s.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, ErrNoSession
		}
		return nil, fmt.Errorf("session: read %s: %w", s.path, err)
	}
	var out Stored
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("session: %s is not valid JSON: %w", s.path, err)
	}
	if out.Token == "" {
		return nil, ErrNoSession
	}
	return &out, nil
}

// Save writes the session atomically at mode 0600.
func (s *Store) Save(in *Stored) error {
	raw, err := json.Marshal(in)
	if err != nil {
		return fmt.Errorf("session: encode: %w", err)
	}
	dir := filepath.Dir(s.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("session: create %s: %w", dir, err)
	}
	// Create the temp file in the destination directory so the rename
	// stays on one filesystem and is therefore atomic.
	tmp, err := os.CreateTemp(dir, ".session-*")
	if err != nil {
		return fmt.Errorf("session: create temp file: %w", err)
	}
	tmpName := tmp.Name()
	defer func() {
		// Harmless once the rename has happened; cleans up every
		// failure path before it.
		_ = os.Remove(tmpName)
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("session: set permissions: %w", err)
	}
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("session: write: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("session: close: %w", err)
	}
	if err := os.Rename(tmpName, s.path); err != nil {
		return fmt.Errorf("session: install %s: %w", s.path, err)
	}
	return nil
}

// Clear removes the stored session. A missing file is not an error.
func (s *Store) Clear() error {
	if err := os.Remove(s.path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("session: remove %s: %w", s.path, err)
	}
	return nil
}

// Prompt is what the person must act on to approve this client.
type Prompt struct {
	VerificationURI         string
	VerificationURIComplete string
	UserCode                string
	ExpiresIn               int
}

// DeviceFlow is the control plane side of the grant, satisfied by
// internal/client. It is an interface so the authorizer can be tested
// without a server.
type DeviceFlow interface {
	StartDeviceAuth(ctx context.Context, clientName string, scope []string) (*Prompt, string, error)
	PollDeviceAuth(ctx context.Context, deviceCode string) (token string, expiresAt time.Time, err error)
}

// Errors the poll loop acts on. They mirror the RFC 8628 conditions.
var (
	// ErrAuthorizationPending means nobody has decided yet.
	ErrAuthorizationPending = errors.New("session: authorization pending")
	// ErrSlowDown means the server wants a longer gap between polls.
	ErrSlowDown = errors.New("session: polling too fast")
	// ErrAccessDenied means the person refused.
	ErrAccessDenied = errors.New("session: access denied")
	// ErrCodeExpired means the flow ran out of time.
	ErrCodeExpired = errors.New("session: device code expired")
)
