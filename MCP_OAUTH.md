# Personal OAuth for saved remote MCP servers

This change adds personal authorization to saved Streamable HTTP/SSE MCP servers.
It does not change static header authentication or stdio/builtin transports.

## Setup and use

Set a strong, stable `APP_SECRET` for encrypted SQLite storage. Set `TOOL_BASE_URL`
to the browser-reachable StaffDeck origin (HTTPS in deployments, or an HTTP
loopback URL for local installations). The callback is under
`/api/enterprise/mcp-oauth/callback`; reverse proxies must route this path to the
backend and must not record callback query strings in access logs.

Save a remote server in the tools page, choose **Prepare OAuth authorization**, then
use the visible authorization link in the system browser. A copy-link fallback is
provided for desktop webviews; no automatic popup is required. Return to StaffDeck
to discover/synchronize the tools. Authorization controls are also in server edit.
On an employee’s Tools page, open **Test** for a saved remote MCP tool to
authorize as that employee’s current operator. Members can authorize servers
used by tools they can access in the selected employee scope. Each user
authorizes separately.

The implementation supports protected resource discovery, public dynamic client
registration, authorization code with PKCE S256, exact resource binding, a
single-use state with a ten-minute deadline, encrypted persistent token storage,
expiry-based refresh, and optional provider revocation on disconnect. The OAuth
client name is `StaffDeck`. Metadata, authorization, registration and token
endpoints require direct public HTTPS connectivity. The client checks resolved
addresses, dials a validated public address and verifies TLS for the original
hostname. Personal credentials stay within the configured MCP origin,
including the SSE message endpoint. Static pre-registered client configuration is not yet
supported. Providers without DCR or S256 return a configuration error.

Stored credentials are keyed by tenant, user and server. Changing the resource
URL fails closed. No access/refresh token is returned by the status API or written
into shared server headers. Saved discovery, tool sync, MCP Apps resource reads
and tool execution use personal credentials. Harness execution derives the user
from its persisted chat session. Deleting a server removes its local credentials;
remote grants may still need revoking at the provider.

Refresh serialization is **single-process only**. StaffDeck's SQLite runtime lock
already enforces one application process per database. This implementation is not
a distributed refresh lease; multi-worker deployment requires additional work.
Disconnect removes local tokens first and records the disconnected user's
state so later calls require fresh authorization. StaffDeck reports whether
the provider confirmed revocation. Providers may keep already-issued access
tokens alive.

## Validation boundary

Automated tests cover encryption, tenant/user isolation, resource changes, state
replay, refresh rotation, concurrent refresh, persistent recovery, local disconnect,
provider errors and existing MCP transports. React tests cover visible link,
failure and disconnect states. No real SMS authorization, paid query, desktop
installation, or model conversation is claimed by these tests. In particular,
unexpected provider-side token invalidation (401 before expiry) requires a fresh
authorization; business tool calls are not automatically replayed.

The two-account regression completes independent administrator and member
OAuth flows against a local provider fixture, then invokes the tools and unlinks
one account. For a new deployment, verify the browser-reachable callback origin
and proxy log redaction.

## Scoped MCP parent access for SOPs

In `OSS_LOCAL`, a member may have access to a bound MCP tool while its parent
connection remains unavailable. Operators can opt in to using an existing
shared HTTP/SSE connection for one web member, one employee, one SOP and one
tool per listed step. The default deployment grants no additional access.

Review the shared connection and the data each tool can return first. The grant
does not filter arguments or results. Enforce any application or record limits
on the MCP service. The operator must already have configured authentication
for the connection. Use personal OAuth instead if the provider requires it.

The tool must be enabled and bound to the employee and the active SOP step.
An existing parent binding or personal OAuth record (including pending and
disconnected states) prevents this additional grant. Existing permissions,
including administrator access, continue to apply. The grant only permits use
through the specified step and gives no management permissions.

### Enable and check

Use the deployment's normal Compose project and data volume. Build and start the
updated service first. Keep private files outside the checkout and Docker build
context. Copy [the example](scripts/mcp_parent_grant.example.json) to
`../staffdeck-mcp-grant.json` and replace its values with the saved IDs,
server name and remote tool names. Use the SOP's `skill_id` and its step IDs.
Omit digests from this input.

From the checkout root, run the following after reviewing the grant. The script
opens SQLite read-only and pins tool and server settings to their current
digests. Pass `--db` to both script calls for a nondefault database location.

```sh
docker compose exec -T staffdeck python scripts/mcp_parent_policy.py \
  < ../staffdeck-mcp-grant.json > ../staffdeck-mcp-policy.json.tmp &&
  mv ../staffdeck-mcp-policy.json.tmp ../staffdeck-mcp-policy.json
```

Continue only if every step reports `pinned`. Ensure the container user (UID
10001) can read the generated file and only trusted operators can modify it.
The next command recreates the application container, briefly interrupting service.

```sh
docker compose -f compose.yaml -f compose.mcp.yaml up -d --no-build --no-deps --force-recreate staffdeck &&
  docker compose exec -T staffdeck python scripts/mcp_parent_policy.py --verify
```

Expect `verified` for each step. This checks discovery and execution permissions
locally without calling the remote service. Run a new SOP conversation with
the intended account to check the remote response. Include both Compose files
when recreating the service to keep the grant enabled.

### Update or revoke

The process reads `STAFFDECK_MCP_PARENT_POLICY` when its security profile starts.
A missing or invalid policy grants nothing extra. Changing a tool or connection
can invalidate its digest. Review changes before regenerating the policy and
recreating the service. To remove the grant, recreate with the base file alone.
No database restore is needed.

```sh
docker compose -f compose.yaml up -d --no-build --no-deps --force-recreate staffdeck
```
