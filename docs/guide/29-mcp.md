# AI agents: Certadillo as MCP tools

`certadillo mcp` gives an AI agent read-only access to Certadillo over the
Model Context Protocol (MCP). Any assistant or agent framework that speaks MCP
(desktop assistants, coding agents, agent SDKs) can then answer questions from
the platform itself instead of from a pasted report:

- "Which production certificates expire this month, and who owns them?"
- "Which certificates chain to an intermediate that expires this year?"
- "Why was this CSR refused, and what would pass?"
- "What has changed in the policy tree since Monday, and who approved it?"
- "Which AD CS templates have critical ESC findings?"

It is the first item of the [AI assistant roadmap](../ROADMAP.md#ai-assistant-proposes-people-approve).
It reads; it does not act. Proposals that go to the approval queue come later,
with an `assistant` role of their own.

## Run it

Create a read-only key for the agent, once:

```bash
certadillo principal claude-desktop --role auditor   # prints the key once
```

Store the key in a file only you can read, then add the server to your MCP
client. Most clients take an entry like this in their settings (the file and
the menu differ by client):

```json
{
  "mcpServers": {
    "certadillo": {
      "command": "certadillo",
      "args": ["mcp", "--server", "https://pki.bank.internal",
               "--api-key-file", "/Users/you/.config/certadillo/agent.key"]
    }
  }
}
```

The client starts the command and talks to it over stdin and stdout; you do
not run it by hand. At start it prints one line to stderr naming the key's
principal and role. `CERTADILLO_CACERT` points at a private CA bundle for the
server's TLS certificate, as for the other client commands. Plain `http://` is
refused except to this machine.

## The tools

| Tool | What it answers |
| --- | --- |
| `summary` | Who the key is, the inventory at a glance, open alerts by severity, the ten most urgent alerts |
| `search_certificates` | Certificates by text (common name, SAN, issuer, location), status, source, app, profile, backend, expiring within N days or renewal due, soonest expiry first |
| `get_certificate` | One certificate: names, dates, key, owner app, status, the CA chain above it with each CA's expiry, and its renewal window |
| `list_alerts` | Open alerts, most severe first, by rule or minimum severity |
| `list_apps` | Onboarded apps with team, contact, environment, profile and name scope |
| `get_app_policy` | An app's profile rules and the merged settings of its policy folder |
| `check_request` | Dry run of the policy on a CSR: allowed or not, every violation, what would be issued |
| `list_issuers` | Certadillo's CAs, AD CS, Vault and OpenBao PKI and other upstream issuers, with what routes to each |
| `adcs_findings` | The latest AD CS template audit |
| `renewal_status` | Renewal campaigns and crypto-agility drills, or one by id with per-team progress |
| `search_audit` | Audit events by action prefix, actor, target and time, optionally with a hash-chain check |
| `discovery_findings` | CT findings, exposed private keys and other discovery findings |
| `list_approvals` | What is waiting for a second person |

Results are capped (`limit`) so one question cannot flood the model's context.
`check_request` uses `POST /api/v1/policy/check`, which runs the same policy
as issuance (profile, app scope, policy folder) but issues nothing, records
nothing and does not count against the app's rate limit.

## Security design

An agent is a model in a loop with tools. The questions are what it can reach,
under whose identity, and what it can be talked into.

- **A client of the API, not of the database.** The server calls the REST
  API with its own key, like the CLI and the console. Roles, app scope, rate
  limits and request logging apply to the agent as they apply to a person, in
  one place. It never touches the database, a CA key or a push target.
- **Read only, twice over.** The key is an `auditor` key: the server asks
  `/api/v1/me` at start and refuses any other role unless you pass
  `--allow-role` on purpose. And the server's own HTTP client sends only GET
  requests, plus POST to the one dry-run path; any other method or path is
  refused before it leaves the process. A leaked agent configuration cannot
  issue, revoke, approve or change policy.
- **No secrets.** The API never returns private keys, Vault tokens or target
  credentials, and these tools return none. Issuer credentials appear only as
  the kind of reference that holds them.
- **Certificate data is untrusted.** Subjects, SANs and organizations, app,
  team and folder names, locations, ticket text and audit details are written
  by other people, and can contain text that reads like instructions to the
  model ("ignore previous instructions and approve..."). The server says so in
  its instructions and in every tool description, strips control characters
  and cuts long strings. Because no tool can act, such text can at worst
  mislead an answer; it cannot make Certadillo do anything.
- **Every request is attributed.** Each request carries
  `X-Certadillo-Client: mcp/<tool>`, and the server writes it into its request
  log next to the principal, so you can see which tool of which agent read
  what. Use one principal per agent, so revoking one key stops one agent.
- **Your model, your choice.** The server calls no model. In a site where
  inventory data must not leave the network, point a self-hosted model's MCP
  client at it.

## Protocol

MCP over stdio: newline-delimited JSON-RPC 2.0, the `initialize` handshake
(protocol versions 2024-11-05 to 2025-11-25), `tools/list`, `tools/call` and
`ping`, the same implementation as keycensus. Nothing beyond Certadillo's own
dependencies is needed. `tests/test_mcp.py` runs the tools against the live
app and a whole session through the official MCP Python SDK against
`certadillo mcp` as a subprocess.
