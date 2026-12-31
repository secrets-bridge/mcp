// Command mcp-server exposes Secrets Bridge to an AI assistant over
// the Model Context Protocol.
//
// It runs on a developer's own machine and speaks the stdio transport,
// so stdout carries the protocol and nothing else: every log line and
// every prompt goes to stderr.
//
// The server has no identity of its own. It holds a session belonging
// to the person who approved it, obtained through the device
// authorization grant, so a request it opens is attributable to that
// person rather than to a shared robot account.
//
// This scaffold registers no tools. The read surface is mcp#3 and the
// write surface is mcp#4.
package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"sync"
	"syscall"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/secrets-bridge/mcp/internal/client"
	"github.com/secrets-bridge/mcp/internal/observability"
	"github.com/secrets-bridge/mcp/internal/session"
	"github.com/secrets-bridge/mcp/internal/transport"
)

// version is stamped at build time; the default keeps a dev build
// honest about what it is.
var version = "dev"

func main() {
	if err := run(os.Args[1:]); err != nil {
		// Context cancellation is the ordinary shutdown path, not a
		// failure worth a non-zero exit.
		if errors.Is(err, context.Canceled) {
			return
		}
		fmt.Fprintf(os.Stderr, "mcp-server: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	cfg, err := LoadConfig(args)
	if err != nil {
		return err
	}
	logger := observability.NewLogger(cfg.LogLevel)

	// Refuse a plaintext endpoint before anything else, so a
	// misconfigured install fails to start rather than leaking.
	if _, err := transport.ValidateEndpoint(cfg.CPEndpoint, cfg.InsecureTransport); err != nil {
		return err
	}
	if cfg.InsecureTransport {
		logger.Warn("transport security is disabled; the control plane connection is plaintext",
			"endpoint", transport.RedactEndpoint(cfg.CPEndpoint))
	}

	httpClient, err := transport.NewHTTPClient(transport.Options{
		CPEndpoint:        cfg.CPEndpoint,
		InsecureTransport: cfg.InsecureTransport,
		CAFile:            cfg.CAFile,
		TLSServerName:     cfg.TLSServerName,
		RequirePQ:         cfg.RequirePQ,
	})
	if err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	// held is read on every request and replaced when a flow completes,
	// so a re-authorization takes effect without rebuilding the client.
	var (
		mu   sync.RWMutex
		held string
	)
	cp := client.New(cfg.CPEndpoint, httpClient, func() string {
		mu.RLock()
		defer mu.RUnlock()
		return held
	})

	// Fail fast on an endpoint that is not a control plane, rather than
	// at the first tool call, when the assistant would report it as a
	// tool failure instead of a setup problem.
	if err := cp.Healthz(ctx); err != nil {
		return fmt.Errorf("cannot reach the control plane at %s: %w",
			transport.RedactEndpoint(cfg.CPEndpoint), err)
	}

	store := session.NewStore(cfg.SessionFile)
	authorizer := session.NewAuthorizer(
		store, cp, cp.Endpoint(), cfg.ClientName, nil, os.Stderr,
	)
	stored, err := authorizer.Ensure(ctx)
	if err != nil {
		switch {
		case errors.Is(err, session.ErrAccessDenied):
			return errors.New("the approval was refused")
		case errors.Is(err, session.ErrCodeExpired):
			return errors.New("the approval request expired before it was answered")
		default:
			return err
		}
	}
	mu.Lock()
	held = stored.Token
	mu.Unlock()
	logger.Info("authorized",
		"endpoint", transport.RedactEndpoint(cfg.CPEndpoint),
		"session_expires_at", stored.ExpiresAt,
		"session_file", store.Path(),
	)

	srv := mcp.NewServer(&mcp.Implementation{
		Name:    "secrets-bridge",
		Title:   "Secrets Bridge",
		Version: version,
	}, nil)

	logger.Info("serving over stdio", "tools", 0)
	if err := srv.Run(ctx, &mcp.StdioTransport{}); err != nil {
		if errors.Is(err, context.Canceled) {
			logger.Info("shutting down")
			return nil
		}
		return fmt.Errorf("serve: %w", err)
	}
	logger.Info("client disconnected")
	return nil
}
