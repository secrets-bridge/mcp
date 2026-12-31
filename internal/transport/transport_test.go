package transport

import (
	"bytes"
	"crypto/tls"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestValidateEndpoint_RefusesPlaintextUnlessOptedIn(t *testing.T) {
	for _, tc := range []struct {
		name     string
		endpoint string
		insecure bool
		wantErr  string
	}{
		{"https is the default", "https://cp.example.com", false, ""},
		{"http is refused", "http://cp.example.com", false, "plain http://"},
		{"http with the override", "http://localhost:8080", true, ""},
		{"empty is refused", "", false, "is required"},
		{"another scheme is refused", "ftp://cp.example.com", false, "must be https://"},
		{"another scheme is refused even with the override", "ftp://cp.example.com", true, "must be https://"},
		{"a malformed URL is refused", "https://cp.example.com:not-a-port", false, "not a valid URL"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ValidateEndpoint(tc.endpoint, tc.insecure)
			switch {
			case tc.wantErr == "" && err != nil:
				t.Fatalf("unexpected error: %v", err)
			case tc.wantErr != "" && err == nil:
				t.Fatalf("expected an error containing %q", tc.wantErr)
			case tc.wantErr != "" && !strings.Contains(err.Error(), tc.wantErr):
				t.Fatalf("error = %q, want it to contain %q", err, tc.wantErr)
			}
		})
	}
}

// A credential embedded in the endpoint must not survive into an error
// string, because that string is logged at startup.
func TestValidateEndpoint_DoesNotEchoTheRawURL(t *testing.T) {
	const secret = "hunter2-should-never-appear"
	_, err := ValidateEndpoint("https://user:"+secret+"@cp.example.com:not-a-port", false)
	if err == nil {
		t.Fatal("expected an error")
	}
	if strings.Contains(err.Error(), secret) {
		t.Fatalf("error leaked the embedded credential: %q", err)
	}
}

func TestRedactEndpoint_StripsCredentialsAndQuery(t *testing.T) {
	got := RedactEndpoint("https://user:pw@cp.example.com/path?token=abc#frag")
	if strings.Contains(got, "pw") || strings.Contains(got, "token") || strings.Contains(got, "frag") {
		t.Fatalf("redacted endpoint still carries something sensitive: %q", got)
	}
	if !strings.Contains(got, "cp.example.com") {
		t.Fatalf("redacted endpoint lost the host: %q", got)
	}
}

func TestBuildTLSConfig_PinnedCAReplacesSystemRoots(t *testing.T) {
	dir := t.TempDir()
	// A PEM that parses but certifies nothing still proves the pool was
	// installed, which is what this asserts.
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()
	caPath := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(caPath, pemOf(t, srv), 0o600); err != nil {
		t.Fatalf("write CA: %v", err)
	}

	cfg, err := buildTLSConfig(Options{CAFile: caPath})
	if err != nil {
		t.Fatalf("buildTLSConfig: %v", err)
	}
	if cfg.RootCAs == nil {
		t.Fatal("a pinned CA file did not install a root pool")
	}
	if len(cfg.RootCAs.Subjects()) != 1 { //nolint:staticcheck // the count is the point
		t.Fatalf("root pool holds %d subjects, want exactly 1 (system roots must not be mixed in)",
			len(cfg.RootCAs.Subjects())) //nolint:staticcheck // the count is the point
	}
}

func TestBuildTLSConfig_MissingOrGarbageCAIsAnError(t *testing.T) {
	if _, err := buildTLSConfig(Options{CAFile: filepath.Join(t.TempDir(), "absent.pem")}); err == nil {
		t.Fatal("a missing CA file was accepted")
	}
	garbage := filepath.Join(t.TempDir(), "garbage.pem")
	if err := os.WriteFile(garbage, []byte("not a certificate"), 0o600); err != nil {
		t.Fatalf("write garbage: %v", err)
	}
	_, err := buildTLSConfig(Options{CAFile: garbage})
	if err == nil || !strings.Contains(err.Error(), "no usable certificates") {
		t.Fatalf("err = %v, want it to mention no usable certificates", err)
	}
}

func TestBuildTLSConfig_PostQuantumPosture(t *testing.T) {
	relaxed, err := buildTLSConfig(Options{})
	if err != nil {
		t.Fatalf("buildTLSConfig: %v", err)
	}
	if relaxed.MinVersion != tls.VersionTLS12 {
		t.Fatalf("default MinVersion = %x, want TLS 1.2", relaxed.MinVersion)
	}
	if relaxed.CurvePreferences[0] != tls.X25519MLKEM768 {
		t.Fatal("the hybrid post-quantum group is not preferred by default")
	}

	strict, err := buildTLSConfig(Options{RequirePQ: true})
	if err != nil {
		t.Fatalf("buildTLSConfig strict: %v", err)
	}
	if strict.MinVersion != tls.VersionTLS13 {
		t.Fatalf("strict MinVersion = %x, want TLS 1.3", strict.MinVersion)
	}
	if len(strict.CurvePreferences) != 1 || strict.CurvePreferences[0] != tls.X25519MLKEM768 {
		t.Fatalf("strict CurvePreferences = %v, want only the hybrid group", strict.CurvePreferences)
	}
}

func TestNewHTTPClient_StrictPQAndInsecureContradict(t *testing.T) {
	_, err := NewHTTPClient(Options{RequirePQ: true, InsecureTransport: true})
	if err == nil || !strings.Contains(err.Error(), "contradict") {
		t.Fatalf("err = %v, want the two settings to be reported as contradictory", err)
	}
}

// Redirects are refused because Go re-sends custom headers to the
// Location host, including on an https to http downgrade.
func TestNewHTTPClient_DoesNotFollowRedirects(t *testing.T) {
	var reached bool
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		reached = true
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()
	src := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusFound)
	}))
	defer src.Close()

	hc, err := NewHTTPClient(Options{InsecureTransport: true})
	if err != nil {
		t.Fatalf("NewHTTPClient: %v", err)
	}
	resp, err := hc.Get(src.URL)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("status = %d, want the 302 returned as-is", resp.StatusCode)
	}
	if reached {
		t.Fatal("the client followed the redirect")
	}
}

// pemOf encodes the test server's certificate as PEM.
func pemOf(t *testing.T, srv *httptest.Server) []byte {
	t.Helper()
	cert := srv.Certificate()
	if cert == nil {
		t.Fatal("test server has no certificate")
	}
	var buf bytes.Buffer
	if err := pem.Encode(&buf, &pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}); err != nil {
		t.Fatalf("encode PEM: %v", err)
	}
	return buf.Bytes()
}
