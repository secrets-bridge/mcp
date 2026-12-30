package session

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"
)

// Authorizer obtains a session, reusing a stored one when it is still
// usable and running a device flow when it is not.
type Authorizer struct {
	store    *Store
	flow     DeviceFlow
	endpoint string
	name     string
	scope    []string

	// out is where the person is told what to approve. It is stderr in
	// practice: stdout carries the MCP protocol and a prompt written
	// there would corrupt the stream.
	out io.Writer

	// sleep is time.Sleep in production; a test substitutes it so the
	// poll loop does not take real seconds.
	sleep func(time.Duration)
}

// NewAuthorizer binds an authorizer.
func NewAuthorizer(store *Store, flow DeviceFlow, endpoint, clientName string, scope []string, out io.Writer) *Authorizer {
	return &Authorizer{
		store:    store,
		flow:     flow,
		endpoint: endpoint,
		name:     clientName,
		scope:    scope,
		out:      out,
		sleep:    time.Sleep,
	}
}

// pollInterval is the gap between polls. RFC 8628 lets the server
// dictate it; this client starts here and backs off when told to.
const pollInterval = 5 * time.Second

// maxPollInterval caps the back-off so a server that keeps answering
// slow_down cannot stretch the gap without bound.
const maxPollInterval = 30 * time.Second

// Ensure returns a usable session, running a flow if needed.
func (a *Authorizer) Ensure(ctx context.Context) (*Stored, error) {
	stored, err := a.store.Load()
	switch {
	case err == nil && stored.Usable(time.Now().UTC(), a.endpoint):
		return stored, nil
	case err != nil && !errors.Is(err, ErrNoSession):
		// A malformed file is surfaced rather than silently replaced:
		// overwriting it would hide a problem worth seeing. The person
		// can delete it to start over.
		return nil, err
	}
	return a.Authorize(ctx)
}

// Authorize always runs a fresh flow, replacing any stored session.
func (a *Authorizer) Authorize(ctx context.Context) (*Stored, error) {
	prompt, deviceCode, err := a.flow.StartDeviceAuth(ctx, a.name, a.scope)
	if err != nil {
		return nil, fmt.Errorf("session: start device authorization: %w", err)
	}
	a.render(prompt)

	wait := pollInterval
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	for {
		a.sleep(wait)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		token, expiresAt, err := a.flow.PollDeviceAuth(ctx, deviceCode)
		switch {
		case err == nil:
			out := &Stored{Token: token, ExpiresAt: expiresAt, Endpoint: a.endpoint}
			if saveErr := a.store.Save(out); saveErr != nil {
				// The session is good but could not be persisted. Use
				// it for this run rather than failing, and say so: the
				// next start will need another approval.
				_, _ = fmt.Fprintf(a.out,
					"warning: approved, but the session could not be saved to %s (%v).\n"+
						"You will be asked to approve again next time.\n",
					a.store.Path(), saveErr)
			}
			return out, nil
		case errors.Is(err, ErrAuthorizationPending):
			// Keep waiting at the current interval.
		case errors.Is(err, ErrSlowDown):
			wait += pollInterval
			if wait > maxPollInterval {
				wait = maxPollInterval
			}
		case errors.Is(err, ErrAccessDenied):
			return nil, ErrAccessDenied
		case errors.Is(err, ErrCodeExpired):
			return nil, ErrCodeExpired
		default:
			return nil, fmt.Errorf("session: poll device authorization: %w", err)
		}
	}
}

// render tells the person what to do. The device code is never shown:
// it is this process's credential, and only the short user code is
// meant for a human to carry to a browser.
func (a *Authorizer) render(p *Prompt) {
	target := p.VerificationURIComplete
	if target == "" {
		target = p.VerificationURI
	}
	_, _ = fmt.Fprintf(a.out, "\nSecrets Bridge needs your approval for this client.\n")
	if target != "" {
		_, _ = fmt.Fprintf(a.out, "  Open:  %s\n", target)
	}
	_, _ = fmt.Fprintf(a.out, "  Code:  %s\n", p.UserCode)
	if p.ExpiresIn > 0 {
		_, _ = fmt.Fprintf(a.out, "  This expires in %d minutes.\n", p.ExpiresIn/60)
	}
	_, _ = fmt.Fprintf(a.out, "Waiting for approval...\n\n")
}
