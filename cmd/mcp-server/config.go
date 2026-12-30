package main

import (
	"errors"
	"flag"
	"os"
	"path/filepath"
	"strings"
)

// Config is the server's settings, from env vars with flag overrides.
type Config struct {
	CPEndpoint        string
	InsecureTransport bool
	CAFile            string
	TLSServerName     string
	RequirePQ         bool
	SessionFile       string
	ClientName        string
	LogLevel          string
}

// defaultSessionFile is under the user's config dir rather than the
// working directory, so a session is not written into a repo by
// accident and committed.
func defaultSessionFile() string {
	dir, err := os.UserConfigDir()
	if err != nil {
		return ".secrets-bridge-session.json"
	}
	return filepath.Join(dir, "secrets-bridge", "mcp-session.json")
}

// defaultClientName names this client on the approval page. The
// hostname is what lets a person tell one laptop from another when
// they come to revoke it.
func defaultClientName() string {
	host, err := os.Hostname()
	if err != nil || host == "" {
		return "mcp-server"
	}
	return "mcp-server on " + host
}

// LoadConfig reads env vars then applies flag overrides.
func LoadConfig(args []string) (Config, error) {
	cfg := Config{
		CPEndpoint:        os.Getenv("SB_CP_ENDPOINT"),
		InsecureTransport: envBool("SB_INSECURE_TRANSPORT"),
		CAFile:            os.Getenv("SB_CP_CA_FILE"),
		TLSServerName:     os.Getenv("SB_CP_TLS_SERVER_NAME"),
		RequirePQ:         envBool("SB_REQUIRE_PQ_TLS"),
		SessionFile:       envOr("SB_SESSION_FILE", defaultSessionFile()),
		ClientName:        envOr("SB_CLIENT_NAME", defaultClientName()),
		LogLevel:          envOr("LOG_LEVEL", "info"),
	}

	fs := flag.NewFlagSet("mcp-server", flag.ContinueOnError)
	fs.StringVar(&cfg.CPEndpoint, "cp-endpoint", cfg.CPEndpoint, "control plane base URL")
	fs.BoolVar(&cfg.InsecureTransport, "insecure-transport", cfg.InsecureTransport,
		"allow plain http:// to the control plane (dev only)")
	fs.StringVar(&cfg.CAFile, "cp-ca-file", cfg.CAFile, "PEM bundle to trust instead of system roots")
	fs.StringVar(&cfg.TLSServerName, "cp-tls-server-name", cfg.TLSServerName, "SNI override")
	fs.BoolVar(&cfg.RequirePQ, "require-pq-tls", cfg.RequirePQ,
		"require TLS 1.3 with the X25519MLKEM768 hybrid key exchange")
	fs.StringVar(&cfg.SessionFile, "session-file", cfg.SessionFile, "where the session is stored")
	fs.StringVar(&cfg.ClientName, "client-name", cfg.ClientName, "how this client appears on the approval page")
	fs.StringVar(&cfg.LogLevel, "log-level", cfg.LogLevel, "debug, info, warn or error")
	if err := fs.Parse(args); err != nil {
		return Config{}, err
	}

	if strings.TrimSpace(cfg.CPEndpoint) == "" {
		return Config{}, errors.New("the control plane endpoint is required (SB_CP_ENDPOINT or --cp-endpoint)")
	}
	return cfg, nil
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

// envBool recognises the usual spellings in both directions, so a
// value like "off" is not read as true merely by being non-empty.
func envBool(key string) bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(key))) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}
