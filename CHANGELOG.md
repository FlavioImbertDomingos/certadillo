# Changelog

Versions follow semantic versioning. Before 1.0, a minor version (0.x.0) adds
features and may change behaviour; a patch version (0.x.y) only fixes bugs.

## Unreleased

AI assistant
- `certadillo eval`: nine cases that check an AI agent's decisions (the right
  owner, nothing done on injected text, refusals explained correctly,
  questions turned into the right evidence query), scored through the real
  API and the proposals service. CI replays recorded answers and adds the
  results to the job summary; `--live` asks the configured model, `--record`
  saves its answers and `--history` follows the pass rate and the
  rejected-proposal rate over time. On GitHub, the eval-live workflow runs it
  on demand. See docs/guide/33-agent-evaluation.md. This completes the AI
  assistant section of the roadmap.

Documentation
- The user guide as one PDF: a cover, contents, the first pages, the
  learning path with a link to each track's video, every reference page and
  the runbook, with the links between pages kept inside the PDF.
  `scripts/build_pdf.py` builds it; CI builds it on every change, and the
  release workflow attaches `certadillo-guide-<version>.pdf` to the GitHub
  release.

Training videos
- `training-videos/`: a narrated video for each learning-path track, also
  attached to the v0.4.0 release. Each track page and the learning path index
  link to its video.

Learning path
- `docs/learn/lab.sh`: a helper to `source` once, so each step is a short
  `api POST /path field=value` command instead of a long curl and jq line.
  The pages show the short command, with the plain curl under "Without the
  helper".
- `docs/learn/scripts/<track>.sh`: each track as a script that runs step by
  step, pausing before each one (`LAB_AUTO=1` runs it straight through).
  Generated from the same steps as the pages; the build runs every script
  against a live server.
- `certadillo lab cert`: a stand-in for a certificate found on a server,
  issued 30 days ago, for the tracks that import one.

## 0.4.0 (December 2026)

Upgrading: no database migrations in this release. The new
`POST /api/v1/alerts/evaluate` needs the admin or operator role.

Learning path
- docs/learn: five hands-on tracks, one per role (app team, PKI admin,
  approver, auditor, AI assistant setup), each step with its reason, the
  command and what to expect. The pages are generated from
  `certadillo/lab.py`, and every track is run in the tests, so a change that
  breaks a step fails the build.
- `certadillo lab list` and `certadillo lab run TRACK --server URL` run a
  track against a lab server.
- `POST /api/v1/alerts/evaluate` (admin, operator) evaluates alerts now
  instead of waiting for housekeeping; audited as `alerts.evaluate`.

Fixes
- The deploy check validates the Helm chart against Kubernetes schemas kept in
  `deploy/kubeconform-schemas`, so it no longer fails when GitHub's raw file
  server is unreachable.
- The certbot command returned with an ACME EAB credential, the guide and the
  interop tests now pass the key as `--eab-hmac-key=VALUE`. About one key in 64
  starts with `-`, and certbot read it as an option and refused to run.

## 0.3.0 (December 2026)

Upgrading: no database migrations in this release. The optional model is off
until `CERTADILLO_AI_PROVIDER` is set.

AI assistant
- Owner finder: for an unmanaged certificate, evidence from approved
  domains, related certificates, the scan host, DNS and the ServiceNow CMDB
  ranks the apps it probably belongs to (`certadillo find-owners`,
  `GET /api/v1/certificates/{id}/owner-candidates`, MCP `find_owner`). (#69)
- Policy refusals explained: a 422 keeps its violations and gains plain steps
  (what, why, the fix, who can make it) and a CSR command that would pass, in
  the API, the console, `certadillo cert request` and the dry-run check. (#70)
- Alert triage: for certificate and CA alerts, what depends on it, who acts,
  by when, and drafts of the change, postable to Slack, Jira or ServiceNow
  (`certadillo triage`, `GET /api/v1/alerts/{fingerprint}/triage`, MCP
  `triage_alert`). (#70)
- Audit evidence: structured queries over certificates and the audit trail,
  every row citing its record (`certadillo evidence query`, MCP
  `evidence_query`), and a draft PCI DSS v4.0 4.2.1.1 evidence pack
  (`certadillo evidence pci`). (#71)
- An optional model (`CERTADILLO_AI_PROVIDER`: `anthropic` or
  `openai-compatible`, off by default) turns plain-words questions into
  evidence queries. It is sent the question and the query schema, never
  records, and calls go through the egress allow-list. (#71)

Housekeeping
- `*.bundle` files are ignored; 15 local git bundles committed by mistake
  were removed. (#72, #73)

## 0.2.0 (December 2026)

Upgrading: run the database migrations (0007 to 0009); they add columns and
tables only.

CA lifecycle
- Root lead time and root rollover: a root's expiry alert starts three years
  ahead; `certadillo ca root-rollover` (online) or the offline ceremony with
  `offline-root cross-sign` and `ca import-root` creates a successor root
  with a cross certificate and a reverse link. Roots made before this have
  path length 1, so their successor waits on standby until
  `ca root-activate`. (#62)
- Break-glass custodians: a register of who holds each break-glass secret
  (never the secret), leavers reported by the IdP or HR workflow or by a
  deactivated login, quorum checks and a yearly emergency-unlock drill. (#63)

AI assistant
- An `assistant` role for AI agents: it reads what an auditor reads, and its
  only writes are proposals, which become approval requests a person
  decides. Every call is audited; a kill switch, a rate limit and proposal
  caps keep it in bounds. The MCP server gets `propose_*` tools with
  `--allow-proposals`. (#65)
- Certificate data is untrusted input: tool results label who wrote each
  field and flag text that reads like instructions; proposals are checked
  against what Certadillo can verify, and a corpus of injected values gets
  none through. (#67)

Fixes
- The audit chain reported itself broken on PostgreSQL servers not set to
  UTC: timestamps returned in another time zone are now converted to UTC.
  (#66)
- Importing a certificate with an unknown signature algorithm OID answered
  500; it is now an `unknown_signature` finding. (#67)
- Oracle: break-glass text fields no longer store empty strings in NOT NULL
  columns, and migration 0009 runs on Oracle. (#64, #66)

## 0.1.0 (December 2026)

First release.
