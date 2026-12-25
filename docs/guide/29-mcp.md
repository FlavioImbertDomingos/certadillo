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
| `evidence_query` | Answer an audit question with records: certificates or audit events by filters, every row with its citation |
| `pci_evidence` | A draft PCI DSS v4.0 4.2.1.1 evidence pack, with the gaps to resolve |
| `triage_alert` | For a certificate or CA alert: what depends on it, who acts and by when, and drafts of the change (a campaign, a CA request, a ticket) |
| `find_owner` | For an unmanaged certificate, the apps it probably belongs to, with evidence from approved domains, related certificates, the scan host, and optionally DNS and the ServiceNow CMDB; only apps whose approved domains cover a name are proposable |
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

## The assistant role and proposals

An agent should have its own identity, not a person's key. Give it the
`assistant` role:

```bash
certadillo principal claude-agent --role assistant   # prints the key once
```

An assistant key reads what an auditor reads. Its only writes are the
dry-run policy check and `POST /api/v1/proposals`. Anything else is refused
before it reaches a handler, and it can never approve, sign, revoke or change
policy. It cannot be named as operator or witness in a key ceremony. Every
call it makes, refused attempts included, is in the audit trail
(`assistant.call`, `assistant.refused`) with the client, model and prompt
version it reports in `X-Certadillo-Client`, `X-Certadillo-Model` and
`X-Certadillo-Prompt-Version`.

To let an agent propose changes, start the MCP server with an assistant key
and `--allow-proposals`:

```bash
certadillo mcp --server https://pki.bank.internal --api-key-file ~/.config/certadillo/assistant.key \
  --allow-proposals --model claude-opus-5-5 --prompt-version owner-finder-3
```

That adds four tools. Each one creates an ordinary approval request, and
nothing changes until a person approves it:

| Tool | Becomes | What the approver decides |
| --- | --- | --- |
| `propose_owner` | `assign_certificate` | an unmanaged certificate belongs to this app |
| `propose_renewal_campaign` | `create_campaign` | open a renewal campaign (never an immediate revocation) |
| `propose_ca_successor` | `create_ca` | an issuing CA's standby successor, now; two approvers, as with the approve-ahead rollover |
| `propose_folder_setting` | `policy_change` | one setting of a policy folder |

Each proposal must carry its evidence (what the agent looked at) and its
reasoning. The console's approvals page shows both, with the reasoning
labelled as the agent's own text, not checked by Certadillo, and marks the
request as coming from an AI assistant. A proposal is checked when it is
made (the certificate is unmanaged, the CA can roll over, the folder accepts
the setting) and again when it is approved, so one that the world has
overtaken is refused.

So approvers are not trained to click yes:

| Setting | Default | Meaning |
| --- | --- | --- |
| batch size | 5 | proposals per `POST /api/v1/proposals` (all or nothing) |
| `CERTADILLO_ASSISTANT_OPEN_PROPOSALS` | `10` | proposals an assistant may have waiting for a person |
| `CERTADILLO_ASSISTANT_DAILY_PROPOSALS` | `20` | proposals an assistant may make in 24 hours |
| rate limit | `120/m` | requests per assistant key (`CERTADILLO_RATE_LIMITS`) |

To stop an agent at once, deactivate its key
(`POST /api/v1/principals/NAME/deactivate`), or set
`CERTADILLO_ASSISTANT_DISABLED=true` to refuse every assistant key on the
server. People are unaffected. Pending proposals stay in the queue for a
person to reject.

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
  and cuts long strings. Every tool result also carries `origins`, which says
  who wrote each kind of field in it ("certificate subject, set by whoever
  requested the certificate"), and `suspicious_text`, which lists the values
  that read like instructions, by path, with a note to treat them as data
  and mention them to the user. The values themselves are not changed.
  Without proposals, such text can at worst mislead an answer.
- **Proposals must be supported by what Certadillo can check.** With
  `--allow-proposals`, an agent that has been talked into something could
  try to propose it. The proposals service does not take the agent's word:
  an owner proposal is refused unless one of the certificate's names is in
  the app's allowed domains, a renewal campaign unless its criteria match
  active certificates, a folder setting unless the folder rules accept it,
  and a CA successor unless the CA's rollover allows one. When a supported
  proposal's reasoning or evidence, or the certificate it is about, contains
  text that reads like instructions, the approver sees a warning next to it.
  `tests/test_untrusted_input.py` plays an agent that obeys a corpus of
  injected values (`tests/data/prompt_injection.yaml`: in CN, OU, DNS and URI
  SANs, discovery locations, team names and ticket text) and checks that
  none of its proposals gets through.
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
