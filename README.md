# secrets-bridge/mcp

Model Context Protocol server for Secrets Bridge, for developers.

Status: scaffold. The server starts, authorizes against a control plane and speaks MCP over stdio, but registers no tools yet. The read surface is [#3](https://github.com/secrets-bridge/mcp/issues/3) and the write surface is [#4](https://github.com/secrets-bridge/mcp/issues/4). See [#1](https://github.com/secrets-bridge/mcp/issues/1) for the whole sequence.

## What this is

A developer connects this server to an AI assistant in their IDE and can:

- Ask what happened to their own access request.
- Have the assistant open a request on their behalf.
- Collect an approved secret into a local file.

It runs locally over stdio and is a client of the control plane, the same way `agent` is. It does not import api storage packages and has no Postgres or Redis.

## How a secret reaches a file without reaching the model

The question is not whether an assistant can retrieve a secret. It is which process holds the bytes.

| Path | Where the value lands | Verdict |
|---|---|---|
| A tool returns the value in its response | Model context, then the transcript, then any logging downstream | Forbidden |
| This server writes it to a configured destination | The server's own memory | Allowed |

An MCP server is code, not a model. A tool may have a side effect whose content the model never sees. `collect_secret` returns only a confirmation:

```
wrote DB_PASSWORD to .env  (32 bytes, sha256 a3f1...)
```

This is the role the browser already plays in the read flow, moved into a local process.

Four conditions hold that separation up:

1. Local stdio only. A hosted server would carry the value across a network to a shared service. The hosted deployment serves read tools and cannot collect.
2. No read-back. No tool reads a file, and none reports what was written beyond the hash.
3. The destination is a logical name from an operator-configured allowlist, never a path the model supplies. A model choosing a path can be steered into writing a secret where it gets committed.
4. Approval stays with a human.

## What it cannot do

| Capability | Reason |
|---|---|
| Return a value to the model | The table above |
| Approve a request | Approval is the human control point the workflow exists to create. A developer who is also an approver cannot approve through an assistant |
| Supply a value | The developer would type a secret into a tool call |
| Reveal a value directly | Bypasses the request trail. Collect uses an approved request instead |
| Anything administrative | Policy, roles and workflows are not an assistant's business |

The control plane enforces this as a permission ceiling on the session, so it holds whatever this server asks for.

## Authentication

The server holds a real user session obtained through an OAuth 2.0 device authorization grant. The assistant starts the flow, the developer authorizes in a browser where existing login and MFA already apply, and the server stores the session at mode 0600.

It does not have a machine identity of its own. "What happened to my request" needs to know which human is asking, and a request must be attributable to a person.

The session is an ordinary session, so logout, revocation and expiry already work. That preserves the reason the control plane has no user-level API token rather than working around it.

## Running it

```bash
go build ./cmd/mcp-server
SB_CP_ENDPOINT=https://secrets.example.com ./mcp-server
```

On first run it prints a URL and a short code to stderr and waits. Open the URL, enter the code, approve, and the session is stored. Later runs reuse it until it expires.

Point an MCP client at the binary. stdout carries the protocol, so every log line and the approval prompt go to stderr.

## Configuration

| Variable | Flag | Default | Purpose |
|---|---|---|---|
| `SB_CP_ENDPOINT` | `--cp-endpoint` | required | Control plane base URL |
| `SB_SESSION_FILE` | `--session-file` | under the user config dir | Where the session is stored, at mode 0600 |
| `SB_CLIENT_NAME` | `--client-name` | `mcp-server on <hostname>` | How this client appears on the approval page, and in the list a person revokes from |
| `SB_INSECURE_TRANSPORT` | `--insecure-transport` | false | Allow plain `http://`. Dev only; the server refuses it otherwise |
| `SB_CP_CA_FILE` | `--cp-ca-file` | unset | PEM bundle to trust instead of system roots, not in addition to them |
| `SB_CP_TLS_SERVER_NAME` | `--cp-tls-server-name` | unset | SNI override |
| `SB_REQUIRE_PQ_TLS` | `--require-pq-tls` | false | Require TLS 1.3 with the X25519MLKEM768 hybrid key exchange |
| `LOG_LEVEL` | `--log-level` | info | debug, info, warn or error |

## Layout

| Path | Purpose |
|---|---|
| `cmd/mcp-server` | Entry point, configuration, stdio transport |
| `internal/client` | Typed control plane HTTP client |
| `internal/session` | Device flow and session storage |
| `internal/transport` | TLS posture for control plane traffic |
| `internal/observability` | Structured logger, stderr only |

## Rules

- No Postgres, no Redis. CI enforces this with the same `no-db-or-redis` job the agent uses.
- Never log or return a secret value. Zero plaintext buffers, including on error paths.
- Imports `github.com/secrets-bridge/core` for shared types. Never imports api storage.
- Feature branch, conventional commits, PR review. Never push to `main`.

This repo is public. Keep account IDs, hostnames, cluster names and real secret paths out of code, commits and issues. Use placeholders such as `123456789012`, `vault.example.com` and `tenant-a-uat`.
