# agent-gateway

A self-hosted MCP proxy that gives agents access to approved tools while keeping
upstream credentials on the gateway. Connect multiple agents to one endpoint,
grant access per connection, and require human approval for selected operations.

[Product requirements](docs/requirements.md) · [Design](docs/design.md) ·
[Deployment](docs/deployment.md) · [MIT license](LICENSE)

## Why use it

| Need | What the gateway provides |
|---|---|
| Connect several agents to several services | One MCP endpoint with named upstream connections |
| Keep service credentials out of agent environments | Separate gateway tokens; upstream secrets stay in an encrypted store |
| Control which accounts and operations an agent can use | Default-deny grants per agent, connection and tool, with argument restrictions |
| Require a person to authorize an operation | One-use Passkey approval bound to the exact account, tool and arguments |
| Keep large tool catalogs out of the agent's initial context | Searchable tool and connection metadata, filtered by current permissions |
| Diagnose access and execution failures | Actionable administration errors and metadata-only audit logs |

```text
MCP clients                 agent-gateway                 Upstream MCP servers
  Agent A ── token A ──┐     authenticate                  account / credential A
  Agent B ── token B ──┼──►  authorize + approve  ──────►  account / credential B
  Agent C ── token C ──┘     route + audit                 shared service account
                            /mcp                          stdio or Streamable HTTP
```

Agents interpret and combine results. Upstream servers provide service operations.
The gateway handles access and execution; it does not build a business database,
aggregate service data, or call an LLM. It uses the official
[MCP Python SDK](https://github.com/modelcontextprotocol/python-sdk).

## Capabilities

- **Explicit access.** New agents, connections and newly introduced tools start
  without grants. Account ownership and group membership do not grant tool access.
- **Independent read and write policies.** Each can be denied, allowed directly,
  or require approval for every call. A connection's approver can be a member or
  any member of its group, independently of its owner.
- **Account-bound routing.** Each connection uses one service account and its
  credentials. Each agent token identifies a client, not the person chatting with it.
- **Reviewed tools.** Names, descriptions and schemas are locked. Changes to remote
  definitions disable affected tools until reviewed. Bundled connector definitions
  reconcile on upgrade; new tools stay denied and existing restrictions are preserved.
- **Argument restrictions.** Fixed parameters and allowed values constrain resources
  such as a mailbox or calendar. Callers cannot override fixed parameters.
- **Mailbox access.** Restrict each agent to selected IMAP folders or Gmail
  labels. Pick them from the connected mailbox in the permission editor.
- **Web administration.** Passkey onboarding, members, agent tokens, connector setup,
  permission editing and connection checks. Changes apply atomically after active
  calls finish.
- **Audit.** Records include client, connection, tool, outcome and timing. They omit
  argument values, message bodies and tool results.
- **Read-only diagnostics.** Grant a dedicated Agent read access to the built-in
  `gateway_diagnostics` connector. `gateway_diagnostics_inspect` reads approval,
  permission, queue and OAuth metadata. Select `connection` to include parameter
  schema shapes without fixed values, examples or descriptions. Optional `client`
  and `tool` selectors narrow the output. `tool` requires `connection`.
  `probe_oauth_identity` defaults to `false`. With `true` and one approved
  connection (`kurisu-docs`, `kurisu-sheets`, or `kurisu-drive`), inspect returns
  only `oauth_identity`. The gateway uses the loaded, unexpired grant for one
  fixed Drive `about.get` request with `fields=user(permissionId)`.
  The result contains issuer, requested and granted scopes, the system-client
  alias, and SHA-256 fingerprints of the client ID and user permission ID.
  Missing evidence is `unknown`. A fixed `status` describes failures without
  provider error text. The probe never refreshes tokens or changes OAuth state.
  HTTP has a 10-second deadline and a 64-KiB response limit, with no environment
  proxy, redirect following, or retries. Ordinary inspect makes no such request.
  Matching fingerprints establish identity equality, not file authorization or
  the Google Cloud project. The probe does not read files.
  `gateway_diagnostics_audit` filters the existing safe audit view by `client`,
  `connection` and `result`, bounded to 200 records, 2 MiB and 8 files.
  Its returned timestamp range describes the returned records. Existing missing
  audit categories remain tracked in [#36](https://github.com/gregwym/agent-gateway/issues/36).
  Both tools start denied. A diagnostics-only Agent has no business, provisioning
  or approval rights. Unknown refresh history is returned as `null`.

## Discover and call tools

The default MCP tool list contains three connector entry points. Start with the
connection, then search within it so the Agent sees only relevant tool schemas.

| Tool | Purpose |
|---|---|
| `gateway_search_connections` | Find the account or website and its connection ID |
| `gateway_search_tools` | Find tools and parameter schemas for the selected connection |
| `gateway_call_tool` | Call a tool on a selected connection |

Example `tools/call` parameters for a configured mailbox:

```json
{"name":"gateway_search_connections","arguments":{"query":"mail"}}
{"name":"gateway_search_tools","arguments":{"connection":"icloud-mail-a","query":"list_messages"}}
{"name":"gateway_call_tool","arguments":{"idempotency_key":"example-mail-list-1","tool":"mail_list_messages","connection":"icloud-mail-a","arguments":{"mailbox":"INBOX","limit":10}}}
```

Searches operate on metadata, not account contents. Both support `query`, `offset`
and `limit` (1–25). Use the returned `next_offset` to continue. Omit the
`connection` filter only when exploring across accounts. If a tool is already
known, filter connection search by `tool` for its variants and approval rules. Supply `variant` when a connection has
multiple restricted bindings for the same tool.

For IMAP and Gmail, connection search also matches known mailbox addresses. In
the IMAP connector's **Mailbox addresses** settings, add one alias per line.
The primary address and aliases point to the same connection. Gmail addresses
are recorded when the account is authorized through the web UI.

Use **Rename** on a connector to change its connection ID. Credentials and
permissions carry over. Update workflows that pass the old connection ID and
request unfinished approvals again.

Each `gateway_call_tool` submission requires an `idempotency_key`. Generate a
fresh UUID for each intended operation. If the response is lost, retry with the
same key and inputs, or call `gateway_call_tool` with only that key to check the
status and result. A key cannot be reused for different inputs.

If an operation needs approval, share the returned `approval_url` with the
approver. Gateway checks permissions again and executes it once after Passkey
approval. Clients that support
[MCP Tasks](https://tasks.extensions.modelcontextprotocol.io/specification/2026-07-28/tasks)
and URL elicitation can also follow the original call through the protocol.

For a local background wait, install this repository on the Agent's computer
and run the client command with the **same Agent token** that submitted the call:

```sh
agw status --wait \
  --url https://gateway.example.ts.net/mcp \
  --token-file '/private/path/to/agent-token' \
  -- 'original-idempotency-key'
```

The `--` ends option parsing, so a key beginning with `-` is read literally.
The command only queries the saved operation. It waits through approval and
execution, then prints the Gateway response as JSON. Without `--wait`, it takes
one snapshot. Each request waits up to 20 seconds; `--wait` has no overall time
limit. Approval expiry still applies. Exit codes are 0 for success or an active
snapshot, 1 for an unsuccessful terminal state, and 2 for a client/query error.
An error querying progress does not establish whether the business action ran.
Keep the original key when checking again.

With OpenBot local scripts, start this command in the background and arrange
the host's completion callback for both successful and failed exits. Share the
approval link and end the assistant turn; let the command wait instead of
repeated model calls. See [client setup and credential handling](docs/deployment.md#本地后台等待).

Use **Members → Add member** to add someone and create a private Passkey link.
For an existing member, use **Get passkey link**. The link works once for 15 minutes.
The recipient registers on their own device; the key is active immediately.

Set `background: true` to return as soon as a call is queued. Gateway retains the
key and execution status across restarts according to the configured retention
period. Original results stay in memory for up to 10 minutes. If a connector may
already have executed a call, Gateway reports the uncertain result and does not
replay it. Refresh the MCP tool list after upgrading to pick up the new schema.

## Current status

The core proxy, web administration, Passkey approval and bundled connectors are
implemented. Automated acceptance uses isolated simulated accounts, local service
implementations and virtual WebAuthn authenticators. This does not establish full
compatibility with every provider or physical authenticator.

| Connector | Available operations | Limits |
|---|---|---|
| IMAP + SMTP | Search, paginated listing, message and attachment reads, batch reads, read/star flags, move/archive/trash, send | One connection per account; SMTP sending has no attachment support |
| CalDAV | List calendars and events, read events, check conflicts | Read-only; event listing has a result limit and no continuation cursor |
| Gmail | Search and read; optional labels, read/star, move, archive, trash/restore, and sending | No search continuation, batch reading, or permanent deletion |

IMAP reads use `EXAMINE` and `BODY.PEEK`, so reading does not mark mail as seen.
Pagination uses an in-memory UID snapshot; new arrivals need a new listing, and
restart invalidates cursors. Batch operations report a result for each requested
message, including unknown or unattempted outcomes. SMTP acceptance does not prove
delivery. See [deployment and connector behavior](docs/deployment.md) for limits.

Both mail senders use the same approval page: readable sender, final To/Cc/Bcc,
subject, your body and, when replying, the quoted original. Use `reply_source`
with `text` to reply. Replies default to reply-all (`reply_all=true`: Reply-To or
From plus the original To in To, original Cc plus your Cc in Cc, leaving out your
own configured addresses) and quote the original text below yours (`quote=true`);
pass `reply_all=false` or `quote=false` to turn either off. Hide My Email replies
go only to the relay address. The gateway derives the reply headers and binds
recipients, quote and both options to approval, then checks the original again
before sending. Submission, partial refusal and unknown outcomes are shown
separately from delivery and Sent.

Built-in connectors save directly using the tools shipped with Gateway. Use
**Edit settings** to change a connection's settings while keeping its tool grants.

For a remote Streamable HTTP MCP server, select **Remote MCP** and search the
[MCP Registry](https://registry.modelcontextprotocol.io/) to find a published
HTTPS endpoint. Review the tools when adding or changing an endpoint. Choose
which tools to expose and classify them before granting Agent access. Remote
connections support OAuth, Bearer or API-key headers, and unauthenticated
endpoints. OAuth tokens stay encrypted and refresh automatically.

Host-installed [connector manifests](docs/deployment.md#connector-plugins)
add stdio MCP servers, fixed CLI operations, and website origins. Website
connections share `web_http_request` and `web_graphql_request`. An Agent selects
a connection, supplies the relative path and request, and interprets the
response. The Gateway attaches the saved session and applies the connection's
read/write policy. Sign in from the admin page on a phone or computer.
Choose a sign-in preset or enter a public HTTPS origin. Administrators can approve additional API origins for the same
connection. A designated Agent can publish an optional OpenAPI or GraphQL description through `gateway_call_tool`;
descriptions never change grants. See [website setup and API descriptions](docs/deployment.md#网站会话).

See [product requirements](docs/requirements.md) and
[remote connection setup](docs/deployment.md#remote-mcp).

## Quick start

Python 3.11+. Run from a checkout of this repository; installation is from local
source, not a package with the same name on PyPI.

```sh
python3 -m venv .venv
. .venv/bin/activate
pip install -e '.[connectors]'

mkdir -p run/config
cp deploy/gateway.web.example.yaml run/config/gateway.yaml
export AGW_CONFIG=run/config/gateway.yaml
agw secret init
agw serve
```

Open the private setup link created on first start. Add accounts and agents
from the admin page.

Configure a client with:

- Endpoint: `http://127.0.0.1:8080/mcp` for local use; an HTTPS endpoint for remote use.
- Transport: Streamable HTTP.
- Header: `Authorization: Bearer <gateway-client-token>`.

For browser administration, use
[gateway.web.example.yaml](deploy/gateway.web.example.yaml). The host creates a
private, one-time setup link; complete Passkey registration, then use `/admin/`
to connect accounts and grant agent access. Agent tokens cannot access the console.
See [deployment instructions](docs/deployment.md) for setup, Docker Compose,
HTTPS, connector credentials, approvals and backups.


Sensitive administration changes require a new Passkey confirmation. Built-in
mail connectors set send approval separately from mailbox organization. Existing
direct-send grants require approval until explicitly changed.

## Security boundaries

- The gateway host, administrator and local stdio connectors are trusted. Anyone
  who controls that host or runtime can access credentials and change policy.
  A stdio connector whose manifest names a sidecar `socket` runs in that separate
  container instead and holds only its own connection's credentials.
- A shared agent token provides one permission set for everyone using it. Tool
  arguments and prompts cannot establish an end-user identity.
- Gmail OAuth defaults to provider-enforced read-only access. Sending and organizing are opt-in. The Gmail `gmail.modify` scope also permits sending upstream; the Gateway exposes only the selected tools and still requires Agent grants. IMAP app passwords and other
  upstream credentials can permit writes even when the gateway grants only reads.
- Tool results can contain prompt injection. The gateway enforces access boundaries
  but does not interpret content or control the agent's downstream data handling.
- TLS is provided by a reverse proxy or encrypted private network. General rate
  limiting and OAuth authentication for gateway clients are not implemented.
- Only MCP tools are proxied. Resources, prompts, sampling and elicitation are not.
  The gateway exposes no unrestricted HTTP, shell or SSH tool.

## Development and acceptance

```sh
pip install -e '.[dev,browser-tests]'
python -m playwright install chromium
python scripts/acceptance.py --docker
```

The suite covers account isolation, permissions, secret handling, tool definition
changes, approval replay, connector operations, browser flows and container
recovery. It uses temporary fixtures rather than production accounts. Reports,
logs and screenshots are written to `run/acceptance/`. Provider-specific checks
are documented separately in [deployment.md](docs/deployment.md).
