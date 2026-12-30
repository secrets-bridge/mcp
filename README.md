# secrets-bridge/mcp

Model Context Protocol server for the Secrets Bridge control plane.

Status: planning. The repo holds no implementation yet. See the epic issue for the
build sequence.

## What this is

An MCP server that lets an AI agent ask the control plane what secrets exist, where
they have drifted, what jobs have run, and what happened in the audit log. It can also
open an access request for a human to approve and trigger a discovery or sync run.

It is a client of the control plane, the same way `agent` is. It is not part of the
control plane and does not import its storage packages.

## What it cannot do

Secrets Bridge is built so that only the agent touches secret values. An MCP server
hands tools to a language model, and anything a tool returns enters that model's
context. A read tool that could return a value would become an exfiltration path the
first time a prompt injection landed.

So four capabilities are absent by construction, not merely left ungranted:

| Capability | Reason |
|---|---|
| `secret.reveal.direct` | Would put plaintext in model context |
| Wrap retrieval | Same, through the read flow |
| `secret.value.provide` | An operator would type a secret into a tool call |
| `secret.approve`, `secret.security.approve` | Approval is the human control point that the workflow exists to create |

The control plane refuses these permissions for an MCP client at grant time and at
request time. An `archguard` rule fails the build if a route reaches a wrap or reveal
path.

## Planned tools

Read:

- `list_secrets`, `get_secret_metadata` (catalog and labels, no values)
- `list_agents`, `list_gateways` (health)
- `list_jobs`, `get_job` (sync status)
- `read_audit`
- `list_policies`, `list_workflows`
- `list_requests`, `get_request` (workflow state, never wrap contents)
- `get_drift`

Write:

- `submit_read_request`, `submit_patch_request`. A patch request names keys only; the
  operator supplies values through the dashboard.
- `enqueue_job`, restricted to the `discover` and `sync` job types. Routing `patch` or
  `read` jobs through this tool would bypass approval.

Every write is rate limited per client and emits an audit event with a correlation ID.

## Authentication

The server is a machine principal, enrolled like an agent or a gateway. It presents
`X-MCP-Secret` and its audit actor is `mcp:<name>`.

The control plane has no user-level API token. The session cookie is the only user
credential, so that logout, revocation and expiry apply uniformly. That is why the
server carries its own identity rather than acting as a signed-in operator.

## Layout

| Path | Purpose |
|---|---|
| `cmd/mcp-server` | Entry point, configuration, transport selection |
| `internal/client` | Typed control plane HTTP client |
| `internal/tools` | One file per tool group |

## Rules

- No Postgres, no Redis. CI enforces this with the same `no-db-or-redis` job the agent uses.
- Never log or return a secret value.
- Imports `github.com/secrets-bridge/core` for shared types. Never imports api storage.
- Feature branch, conventional commits, PR review. Never push to `main`.

This repo is public. Keep account IDs, hostnames, cluster names and real secret paths
out of code, commits and issues. Use placeholders such as `123456789012`,
`vault.example.com` and `tenant-a-uat`.
