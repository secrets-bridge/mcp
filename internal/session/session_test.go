package session

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestStore_SaveWritesOwnerOnlyPermissions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nested", "session.json")
	store := NewStore(path)
	if err := store.Save(&Stored{
		Token:     "tok",
		ExpiresAt: time.Now().Add(time.Hour),
		Endpoint:  "https://cp.example.com",
	}); err != nil {
		t.Fatalf("Save: %v", err)
	}

	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("Stat: %v", err)
	}
	if got := info.Mode().Perm(); got != 0o600 {
		t.Fatalf("session file mode = %04o, want 0600", got)
	}
	// The directory must not be world-readable either: a 0600 file in a
	// 0755 directory still advertises that a session exists.
	dirInfo, err := os.Stat(filepath.Dir(path))
	if err != nil {
		t.Fatalf("Stat dir: %v", err)
	}
	if got := dirInfo.Mode().Perm(); got&0o077 != 0 {
		t.Fatalf("session directory mode = %04o, want no group or other bits", got)
	}
}

func TestStore_SaveLeavesNoTemporaryFileBehind(t *testing.T) {
	dir := t.TempDir()
	store := NewStore(filepath.Join(dir, "session.json"))
	if err := store.Save(&Stored{Token: "tok", ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatalf("Save: %v", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".session-") {
			t.Fatalf("a temporary file survived the save: %s", e.Name())
		}
	}
}

func TestStore_RoundTrip(t *testing.T) {
	store := NewStore(filepath.Join(t.TempDir(), "session.json"))
	want := &Stored{
		Token:     "tok",
		ExpiresAt: time.Now().Add(time.Hour).UTC().Truncate(time.Second),
		Endpoint:  "https://cp.example.com",
	}
	if err := store.Save(want); err != nil {
		t.Fatalf("Save: %v", err)
	}
	got, err := store.Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got.Token != want.Token || got.Endpoint != want.Endpoint || !got.ExpiresAt.Equal(want.ExpiresAt) {
		t.Fatalf("round trip lost data: got %+v, want %+v", got, want)
	}
}

func TestStore_AbsentFileIsNoSessionButGarbageIsAnError(t *testing.T) {
	dir := t.TempDir()
	absent := NewStore(filepath.Join(dir, "nothing.json"))
	if _, err := absent.Load(); !errors.Is(err, ErrNoSession) {
		t.Fatalf("Load on an absent file = %v, want ErrNoSession", err)
	}

	// A malformed file must not look like a first run: silently
	// replacing it would hide a real problem.
	broken := filepath.Join(dir, "broken.json")
	if err := os.WriteFile(broken, []byte("{not json"), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	_, err := NewStore(broken).Load()
	if err == nil || errors.Is(err, ErrNoSession) {
		t.Fatalf("Load on a malformed file = %v, want a real error", err)
	}
}

func TestStored_UsableRefusesWhatItShould(t *testing.T) {
	now := time.Now().UTC()
	const endpoint = "https://cp.example.com"
	for _, tc := range []struct {
		name string
		in   *Stored
		want bool
	}{
		{"a fresh session", &Stored{Token: "t", ExpiresAt: now.Add(time.Hour), Endpoint: endpoint}, true},
		{"nil", nil, false},
		{"no token", &Stored{ExpiresAt: now.Add(time.Hour), Endpoint: endpoint}, false},
		{"already expired", &Stored{Token: "t", ExpiresAt: now.Add(-time.Second), Endpoint: endpoint}, false},
		// A session with seconds left would likely die mid-task, so it
		// is treated as spent rather than handed out.
		{"expiring within the minute", &Stored{Token: "t", ExpiresAt: now.Add(30 * time.Second), Endpoint: endpoint}, false},
		// A session must never be replayed against a different install.
		{"issued by another control plane", &Stored{Token: "t", ExpiresAt: now.Add(time.Hour), Endpoint: "https://other.example.com"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.in.Usable(now, endpoint); got != tc.want {
				t.Fatalf("Usable = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestStore_ClearToleratesAnAbsentFile(t *testing.T) {
	store := NewStore(filepath.Join(t.TempDir(), "session.json"))
	if err := store.Clear(); err != nil {
		t.Fatalf("Clear on an absent file: %v", err)
	}
	if err := store.Save(&Stored{Token: "t", ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatalf("Save: %v", err)
	}
	if err := store.Clear(); err != nil {
		t.Fatalf("Clear: %v", err)
	}
	if _, err := store.Load(); !errors.Is(err, ErrNoSession) {
		t.Fatalf("Load after Clear = %v, want ErrNoSession", err)
	}
}
