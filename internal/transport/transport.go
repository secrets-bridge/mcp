// Package transport builds the HTTPS client this server uses to reach
// the control plane: https only unless explicitly opted out for dev,
// TLS 1.2 minimum, post-quantum key exchange preferred and required in
// strict mode, an optional pinned CA and SNI override, and no
// redirects.
//
// This is a port of `agent/internal/transport`, minus the transport
// recorder, which exists to report negotiated TLS back to the control
// plane and is the agent's job rather than this server's. Keeping two
// copies of security-critical code is a real cost: a fix here will not
// reach the agent. The right home is `core`, which is infra-free and
// already shared. Promoting it is secrets-bridge/core#53, kept out of
// this scaffold so it does not block on a three-repo change.
package transport

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// Options are the transport settings.
type Options struct {
	CPEndpoint        string
	InsecureTransport bool
	CAFile            string
	TLSServerName     string
	// RequirePQ is strict mode (SB_REQUIRE_PQ_TLS): TLS 1.3 with the
	// X25519MLKEM768 hybrid key exchange only. A control plane that
	// cannot negotiate it fails the handshake.
	RequirePQ bool
}

// ValidateEndpoint enforces the transit-security posture:
//
//   - Default: the endpoint must use https://. Anything else is a hard
//     error at startup, so a misconfigured install fails to come up
//     rather than silently leaking plaintext.
//   - Opt-in dev override: SB_INSECURE_TRANSPORT=true allows http://.
//     The caller is expected to log a loud warning when it is set.
//
// Returns the parsed URL on success.
func ValidateEndpoint(endpoint string, insecure bool) (*url.URL, error) {
	if endpoint == "" {
		return nil, errors.New("the control plane endpoint (SB_CP_ENDPOINT or --cp-endpoint) is required")
	}
	u, err := url.Parse(endpoint)
	if err != nil {
		// url.Parse errors quote the whole raw URL, userinfo included;
		// keep only the reason so a startup error cannot carry a
		// credential embedded in the endpoint.
		var uerr *url.Error
		if errors.As(err, &uerr) {
			err = uerr.Err
		}
		return nil, fmt.Errorf("the control plane endpoint is not a valid URL: %w", err)
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return u, nil
	case "http":
		if !insecure {
			return nil, errors.New(
				"the control plane endpoint uses plain http://, refusing; " +
					"use https://, or set SB_INSECURE_TRANSPORT=true (--insecure-transport) for dev only")
		}
		return u, nil
	default:
		return nil, fmt.Errorf(
			"the control plane endpoint scheme %q must be https:// (or http:// with --insecure-transport)",
			u.Scheme)
	}
}

// NewHTTPClient constructs the client used for all control plane
// traffic. It never follows redirects.
func NewHTTPClient(cfg Options) (*http.Client, error) {
	if cfg.RequirePQ && cfg.InsecureTransport {
		return nil, errors.New(
			"SB_REQUIRE_PQ_TLS and SB_INSECURE_TRANSPORT contradict each other: " +
				"strict post-quantum TLS needs https://")
	}
	tlsCfg, err := buildTLSConfig(cfg)
	if err != nil {
		return nil, err
	}
	base := &http.Transport{
		TLSClientConfig:       tlsCfg,
		ResponseHeaderTimeout: 30 * time.Second,
		IdleConnTimeout:       60 * time.Second,
		MaxIdleConns:          16,
	}
	return &http.Client{
		Timeout:       30 * time.Second,
		Transport:     base,
		CheckRedirect: refuseRedirect,
	}, nil
}

// refuseRedirect stops the client following any redirect. Go re-sends
// custom headers to the Location host, including on an https to http
// downgrade to another host, so a 3xx is returned as-is and treated as
// an error by the caller.
func refuseRedirect(*http.Request, []*http.Request) error {
	return http.ErrUseLastResponse
}

// buildTLSConfig returns the *tls.Config to install on the client.
//
//   - CAFile empty: trust system roots only, the default.
//   - CAFile set: load that PEM bundle as the ONLY trust anchor.
//     System roots are deliberately not mixed in, to keep the trust
//     boundary tight.
//   - TLSServerName set: overrides SNI and cert-name verification.
func buildTLSConfig(cfg Options) (*tls.Config, error) {
	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
		// Set explicitly so a GODEBUG cannot silently drop the hybrid
		// post-quantum group.
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256},
	}
	if cfg.RequirePQ {
		tlsCfg.MinVersion = tls.VersionTLS13
		tlsCfg.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}
	}
	if cfg.TLSServerName != "" {
		tlsCfg.ServerName = cfg.TLSServerName
	}
	if cfg.CAFile != "" {
		pem, err := os.ReadFile(cfg.CAFile)
		if err != nil {
			return nil, fmt.Errorf("read CA file %q: %w", cfg.CAFile, err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("CA file %q contained no usable certificates", cfg.CAFile)
		}
		tlsCfg.RootCAs = pool
	}
	return tlsCfg, nil
}

// RedactEndpoint returns the endpoint for logging with userinfo, query
// and fragment removed, so a credential embedded in it never reaches
// the logs.
func RedactEndpoint(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return "<unparseable endpoint>"
	}
	u.User = nil
	u.RawQuery = ""
	u.ForceQuery = false
	u.Fragment = ""
	u.RawFragment = ""
	return u.String()
}
