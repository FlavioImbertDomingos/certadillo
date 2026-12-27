# Roadmap

Ordered by what a bank PKI team would ask for next. Each item names the
interface it plugs into so contributors can pick one up.

## Status at a glance

| Area | Status | Done |
| --- | --- | --- |
| [Phase 2: enrollment coverage](#phase-2-enrollment-coverage) | Core done, extras open | 4 of 8 |
| [Phase 3: Windows and AD CS](#phase-3-windows-and-ad-cs) | Core done, auto-enrollment open | 3 of 4 |
| [Phase 3: more issuers and inventory connectors](#phase-3-more-issuers-and-inventory-connectors) | Four issuers and keycensus done; Google CAS and four inventory imports open | 5 of 10 |
| [Phase 3.5: zero-trust access](#phase-35-zero-trust-access) | Done (console SSO shipped in Phase 6) | 4 of 4 |
| [Security hardening](#security-hardening-from-the-threat-model) | Done except a separate signing service | 9 of 10 |
| [Phase 7: enterprise CLM features](#phase-7-enterprise-clm-features) | Core features, console, code signing and SSH key discovery done; IIS/NetScaler/Key Vault push, native signing clients, SSH key rotation and follow-ups open | 8 of 15 |
| [CA lifecycle: intermediates that do not expire unnoticed](#ca-lifecycle-intermediates-that-do-not-expire-unnoticed) | Done | 7 of 7 |
| [AI assistant: proposes, people approve](#ai-assistant-proposes-people-approve) | Done | 10 of 10 |
| [Phase 4: workload identity](#phase-4-workload-identity) | Not started | 0 of 3 |
| [Phase 5: post-quantum](#phase-5-post-quantum) | ML-DSA issuance and the agility drill done; composite certificates and hybrid key exchange tracking open | 2 of 4 |
| [Phase 6: production hardening](#phase-6-production-hardening) | Done | 8 of 8 |
| Total | | 60 of 83 |

Below, every item is marked done (shipped and tested) or open (not built
yet). GitHub shows them as ticked and empty checkboxes, the knowledge base as
Done and Open tags. The full list of what works today, with the test that proves
each row, is the table in the [README](../README.md#what-works-today).

## Phase 2: enrollment coverage

Done:

- [x] ACME dns-01 with split-horizon resolver views and CNAME delegation, wildcards, ARI (RFC 9773) with renewal campaigns, key-change, and account and authorization deactivation.
- [x] SCEP RenewalReq, PENDING with CertPoll for dual-control profiles, per-app URLs and an Intune-style validation webhook.
- [x] EST client certificates forwarded by the load balancer, IDevID bootstrap, `csrattrs` and `serverkeygen`.
- [x] CMP following the RFC 9483 lightweight profile.

Open, in rough order of demand:

- [ ] A small Intune connector that turns the SCEP webhook calls into Microsoft's validation API.
- [ ] EST `fullcmc`, and serverkeygen keys encrypted to a key named in the request.
- [ ] CMP central key generation, PBMAC1, and the `certReqTemplate` and `rootCaCert` general messages.
- [ ] dns-01 checks from more than one resolver per view, for zones served by several providers.

## Phase 3: Windows and AD CS

Shipped September 2026 (commits 4f61eb0 to eb8869f, verified on PostgreSQL 16,
live on the demo). See [Windows and AD CS](guide/20-windows-adcs.md).

- [x] **AD CS template security audit.** Reads AD CS templates and CA
  configuration (over LDAP, or from an offline export) and flags the ESC
  misconfigurations from the SpecterOps "Certified Pre-Owned" catalogue:
  ESC1-4, ESC6, ESC8, ESC9, ESC11, ESC13, ESC15 and ESC16.
- [x] **Smart-card / PKINIT logon profiles.** `windows-logon` issues logon
  certificates with a UPN otherName and the SID security extension
  (szOID_NTDS_CA_SECURITY_EXT) for strong certificate mapping (KB5014754). The
  SID is resolved from the directory, never the request, disabled accounts are
  refused, and sensitive accounts force dual control. `windows-kdc` covers KDC
  authentication certificates.
- [x] **AD CS as an issuer backend and inventory source.** The `adcs` issuer
  queues jobs for a domain-joined gateway worker that submits to a Microsoft
  CA with certreq / certutil and posts the result back. Certadillo stays the
  registration authority; AD CS signs. The same gateway ingests the CA
  database as inventory.
- [ ] **Windows auto-enrollment through CEP/CES (MS-XCEP / MS-WSTEP).** Publish
  Certadillo as a policy and enrollment web service so Group Policy
  auto-enrollment points at it directly, without the gateway worker. The
  larger protocol effort (WS-Trust, the enrollment policy schema, Kerberos on
  IIS).

## Phase 3: more issuers and inventory connectors

Issuer backends (`CABackend`):

- [x] ACME CAs (Let's Encrypt and others), see Phase 7
- [x] DigiCert CertCentral, see Phase 7
- [x] AWS Private CA, see Phase 7
- [x] EJBCA, see Phase 7
- [ ] Google CAS: `projects.locations.caPools.certificates.create`

Inventory connectors (`InventoryConnector`):

- [x] keycensus: import its `inventory.json` (November 2026). Certificates matched by fingerprint get the applications keycensus linked; unknown ones become findings; HSM, KMS and Vault keys go into the CBOM. See [discovery](guide/12-discovery-inventory.md#keys-and-applications-from-keycensus)
- [ ] Venafi TLS Protect Datacenter: Web SDK `GET /vedsdk/Certificates/` with an OAuth token
- [ ] Keyfactor Command: `GET /KeyfactorAPI/Certificates`
- [ ] DigiCert CertCentral inventory: `GET /services/v2/order/certificate`
- [ ] F5 BIG-IP inventory: `GET /mgmt/tm/sys/crypto/cert`

## Phase 3.5: zero-trust access

Shipped September 2026. Certadillo validates short-lived OIDC/JWT tokens
minted by the organization's own identity provider, so access follows the same
controls (MFA, conditional access, device posture, session revocation) as
everything else the bank runs. See [Zero-trust access](guide/21-zero-trust-auth.md).

- [x] **OIDC / JWT bearer auth.** Every token is validated against the IdP's
  JWKS (signature, issuer, audience, exp/nbf/iat with clock skew, allowed
  algorithms, never `none`), then its role claim maps to a Certadillo role and,
  for an app token, to an onboarded app. Every check fails closed. Delegated to
  PyJWT rather than hand-rolled.
- [x] **Microsoft Entra ID.** A preset builds the issuer and JWKS from a tenant
  id; app-role or group claims map to admin / approver / operator / auditor /
  app. Workload identity federation covers CI jobs and pods.
- [x] **HashiCorp Vault.** A preset trusts Vault's OIDC provider, so a workload
  that already authenticates to Vault reuses that identity.
- [x] **Authenticator chain** (`auth/`). The OIDC token first, then the API key,
  so keys and tokens work side by side during a migration. The audit actor
  becomes the IdP subject; dual control, scope and the audit trail are
  unchanged.

Browser single sign-on for the console builds on this; it shipped in Phase 6.

## Security hardening from the threat model

[THREAT_MODEL.md](THREAT_MODEL.md) ranks what an attacker wants and how they
would get it. Each shipped control has a test that fails when the control is
removed.

- [x] **P1 database and audit controls** (September 2026). Integrity seals on
  principals, approvals and certificate status with an audit-trail rollback
  check; an append-only audit table with the PostgreSQL role split
  (`certadillo db harden`); off-host anchoring of the audit chain; encryption of
  secret columns (local key or Vault Transit); name constraints on new issuing
  CAs; alerts for a broken seal, an anchor mismatch and a new privileged
  credential.
- [x] **CA keys in an HSM** (PKCS#11, tested on SoftHSM2). See [key custody](HSM.md).
- [x] **CA keys in Vault Transit** (September 2026). Non-exportable keys with
  pinned versions, every signature verified before use, the shipped policy
  keeps the root unusable by the application, new CAs from a two-person
  ceremony with an exact-path token. Tested against a real Vault in CI.
- [x] **Container hardening** (November 2026). Non-root user, read-only root
  filesystem, all capabilities dropped, `no-new-privileges`, a pids limit,
  Dependabot on the base image.
- [x] **Audit shipping** (November 2026). Every event to syslog over TLS,
  Splunk HEC, HTTPS or S3 Object Lock, signed with Ed25519, with chain-break
  detection and `audit verify-export`. See [audit shipping](guide/25-audit-shipping.md).
- [x] **Console and API browser hardening.** Escaping template, CSP without
  inline script, Trusted Types; deny-all CSP on the API.
- [x] **Offline root ceremony** (November 2026). The root key lives on an
  air-gapped machine (`certadillo offline-root`); the server generates the
  issuing key in the HSM or Vault, sends a CSR, and imports the signed
  certificate only if it carries that key, chains to the root and keeps the
  required name constraints. The root CRL is signed offline and imported, with
  replay refused. See [offline root ceremony](guide/26-offline-root.md).
- [x] **Encrypted, off-host backups** (November 2026). `deploy/server/backup.sh`
  encrypts the database and data volume to age public keys (private keys off
  the server), ships each file with `BACKUP_COPY_CMD`, runs daily from cron;
  `restore.sh` takes the decrypted stream and checks a hash manifest first.
- [ ] **Separate signing service.** Move CA signing into a small process with
  its own credential (or keep it entirely in the HSM or Vault), so the
  web-facing process can ask for signatures under policy but never holds key
  material.
- [x] **Supply chain** (November 2026). Base image pinned by digest,
  dependencies installed only from a hash-pinned lock, `pip-audit` in CI,
  release images signed with Sigstore keyless signing with the SBOM as a
  signed attestation, and Hypothesis fuzzing of the SCEP, CMP, EST, OCSP, ACME
  and CSR parsers (which found and fixed four crashes). See
  [supply chain](SECURITY.md#supply-chain).

## Phase 7: enterprise CLM features

Commercial machine-identity platforms (CyberArk Certificate Manager, formerly
Venafi TLS Protect, is the one most banks run) combine things Certadillo did
not have together. This phase builds those capabilities in Certadillo's own
design. Nothing of those products' code, names or interfaces is copied.

Done (November 2026), in the API, the CLI and the knowledge base:

- [x] **Push provisioning.** Targets, installations and runs; SSH (nginx,
  Apache, HAProxy), Kubernetes TLS secrets, F5 BIG-IP and AWS ACM; key
  generated in memory or on the host; endpoint validation before the old
  certificate is retired; renewal, retries with backoff and a
  `ProvisioningFailed` alert. See [Push provisioning](guide/22-push-provisioning.md).
- [x] **Policy folder tree.** Folders with inherited and locked settings
  (zones, key sizes and curves, validity, issuing CA, approvals), apps placed
  in folders, the effective policy shown for every app, every change through a
  second person. Apps and folders are sealed. See [The policy tree](guide/23-policy-tree.md).
- [x] **Public and enterprise CA drivers.** ACME CAs (dns-01 through RFC 2136
  or an HTTP hook, EAB), DigiCert CertCentral, AWS Private CA and EJBCA,
  routed per profile or per policy folder. See [Upstream issuers](guide/24-upstream-issuers.md).
- [x] **Vault and OpenBao, both supported and tested** (December 2026). A
  configurable `vault-pki` issuer and discovery source; on OpenBao the
  profiles compile into CEL roles (`certadillo issuers push-cel`) so the rules
  hold inside the CA for direct callers too; least-privilege ACL policies
  shipped and loaded by the tests; an OpenBao Compose lab
  (`make up-openbao`); a CI job per product. See
  [Vault and OpenBao](guide/28-vault-openbao.md).
- [x] **Wider discovery.** A host agent for PEM, DER, PKCS#12, JKS and the
  Windows store that flags world-readable private keys; AWS ACM, Azure Key
  Vault and GCP Certificate Manager on a schedule; Certificate Transparency
  monitoring for public certificates Certadillo did not issue. See
  [Discovery and inventory](guide/12-discovery-inventory.md).

Still missing compared with Venafi:

- [x] **Console screens for all of the above** (November 2026). Provisioning
  (installations, run steps, push now, targets), the policy tree with locked
  rules and the effective policy per app, code-signing keys and requests,
  static SSH keys with owners, the discovery findings queue with acknowledge
  and scheduled sources, audit shipping status, CAs with key health, and an
  issuers view (local CAs, AD CS, Vault PKI and upstream CAs, with the
  profiles and folders that route to each). Forms create and edit folders,
  move apps, add targets and installations, and request signing keys, all
  through the approval flow. Same escaping template and CSP; controls a role
  cannot use are hidden.
- [ ] **Pushing to IIS, NetScaler and Azure Key Vault.** IIS bindings and the
  Windows certificate store over WinRM, or through the domain-joined AD CS
  gateway worker so no new inbound access is needed; Citrix NetScaler through
  NITRO (key, certificate and chain objects, then the vserver binding, old
  objects kept for rollback); Azure Key Vault certificate import with a
  managed identity. Each with endpoint validation like the existing drivers.
- [x] **A code-signing service** (November 2026). Signing keys generated in
  the HSM or Vault and never exported; artifact digests signed on request as
  CMS detached signatures with the certificate and an RFC 3161 timestamp;
  every key and every release signature approved by a second person; an RFC
  3161 time-stamping unit at `/tsa`; `certadillo sign` for pipelines. See
  [code signing](guide/10-code-signing-smime.md#the-signing-service-keys-that-never-leave-the-hsm).
- [ ] **Native signing clients**: a PKCS#11 module or Windows KSP that forwards
  to the signing service, so signtool (Authenticode), jarsigner, cosign and GPG
  can use the HSM-held keys directly.
- [x] **SSH key discovery and ownership** (November 2026). The host agent
  reports authorized_keys and host keys with fingerprints, sizes, accounts and
  restrictions; keys get owners; findings and alerts for weak, shared,
  root-from-anywhere, orphaned and unrotated keys. See
  [static SSH keys](guide/08-ssh.md#static-ssh-keys).
- [ ] **SSH key rotation** for keys that cannot move to certificates yet:
  push a new key and remove the old one through the provisioning engine.

Smaller follow-ups to the four shipped features:

- [ ] More push targets: Java keystores over SSH, Palo Alto, Fortinet.
- [ ] Per-folder notification contacts.
- [ ] More issuers: Sectigo, Entrust; DNS provider APIs (Route 53, Azure DNS, Cloudflare) for ACME.
- [ ] A signed agent package with a systemd unit and a Windows service.

## CA lifecycle: intermediates that do not expire unnoticed

From a review (December 2026) of a well-known outage pattern: every leaf
certificate is renewed automatically and in date, the intermediate above them
expires, and the tool that would renew it cannot authenticate because its own
credential chains to the intermediate that just expired. Each item names what
Certadillo does today and what closes the gap.

- [x] **Never sign with an expired CA, and say when certificates are cut
  short** (December 2026). The issuing CA for a new certificate is the newest
  valid one that outlives the requested validity, never an expired one or one
  not valid yet; a policy folder pinned to an expired CA gets HTTP 503 instead
  of certificates born expired. A certificate shortened to its CA's expiry is
  counted (`certadillo_issuance_truncated_total`) and marked in the audit
  trail. Alerts: `IssuanceTruncated` once every valid issuing CA expires
  sooner than the longest profile, `NoValidIssuingCA`, `PinnedIssuingCAUnusable`.
  Interface: `CAService.default_issuing()`, `alerting/evaluator.py`.
- [x] **Watch the CAs Certadillo does not hold** (December 2026).
  `UpstreamCAExpiring` warns a year ahead (critical at 180 days, and once
  expired) about each CA certificate in the chains returned by upstream
  issuers (Vault and OpenBao PKI, ACME CAs, DigiCert, AWS Private CA, EJBCA)
  and about CA certificates found by discovery or import, with the number of
  active certificates and teams that depend on it; also exported as
  `certadillo_upstream_ca_expiry_timestamp_seconds` with Prometheus rules.
  Tested against real Vault and OpenBao roots.
- [x] **Approve-ahead rollover of issuing CAs** (December 2026). At half its
  life (earlier when the longest profile needs it), housekeeping asks for a
  successor through the approval queue; with no human requester, it needs two
  different approvers. The successor is created as a standby CA that signs
  nothing, and takes over once the old CA has less life left than the longest
  profile plus a margin; the old CA keeps publishing CRLs. Where the server
  cannot sign with the parent (an offline root, or `CERTADILLO_CA_ROLLOVER=ceremony`
  for a Vault-held root), it raises `CARolloverDue` with the
  `ca create-issuing --standby --successor-of` or `ca import-issuing --standby`
  command instead. Interface: `ca/rollover.py`, `certadillo ca rollover`,
  `GET /api/v1/cas/rollover`, `POST /api/v1/cas/{name}/switch`.
- [x] **Alerts say who acts** (December 2026). Every CA expiry alert carries
  `action` (automatic or person) and `owner` labels and says the same in its
  text: "renews automatically" with the successor's dates, or "needs a person"
  with the owner's name, or `unassigned` and how to set one. Owners are set per
  CA (`certadillo ca set-owner`, `PUT /api/v1/cas/{name}/owner`, shown in
  `GET /api/v1/cas`) and per upstream issuer (`owner:` in policies.yaml).
  An on-track rollover lowers `CAExpiring` to info. Console display of the
  owner is still to do.
- [x] **Root lead time and root rollover** (December 2026). A root's
  `CAExpiring` starts three years ahead and turns critical in the last year
  (`CERTADILLO_ROOT_EXPIRY_WARN_DAYS`, `_CRITICAL_DAYS`; Prometheus
  `RootCAExpiring*` rules on `kind="root"`). `certadillo ca root-rollover`
  (online) or `offline-root init --cn --pathlen 2`, `offline-root cross-sign`
  and `ca import-root` (offline) create a successor root with the cross
  certificate and the reverse link, published under `/pki/ca/`. Issuing CA
  successors are then made under the new root and served chains carry the
  cross certificate; when the old root's path length rules the cross path out
  (roots made before this, path length 1), the new root waits on standby
  until `ca root-activate`. Checked with OpenSSL both ways.
  Interface: `ca/rootroll.py`.
- [x] **Custodians and the emergency unlock** (December 2026). A register
  of who holds each break-glass secret (HSM PINs and partitions, the
  offline-root passphrase, Vault or OpenBao unseal or recovery shares), never
  the secret itself. A holder counts as gone when the IdP or HR leaver
  workflow reports them (`POST /api/v1/custodians/leavers`) or their
  Certadillo login is deactivated: `CustodianLeft` asks for a re-split that
  week, `BreakGlassQuorumAtRisk` fires when the usable holders only just meet
  or no longer meet the threshold, and `EmergencyUnlockDrillDue` when there
  has been no passed drill for a year. A passed drill needs the quorum of
  different current holders. SCIM itself is not implemented; the leaver call
  is the hook for it. Interface: `breakglass.py`, `certadillo break-glass`,
  [guide](guide/31-break-glass.md).
- [x] **No renewal path that depends on itself** (December 2026). The loops
  to avoid are documented ([guide](guide/30-self-dependency.md)): Vault or
  OpenBao Agent logging in with a Certadillo certificate, Vault's or
  Certadillo's own TLS from its own CA, EST devices that can only re-enroll
  under the expiring CA, the database or IdP behind a Certadillo CA.
  Certadillo warns at startup and raises `SelfDependency` when a CA bundle it
  trusts (Vault, audit sink, database), a credential file listed in
  `CERTADILLO_SELF_DEPENDENCY_FILES`, or the TLS certificate a peer presents
  (Vault, the IdP, audit sinks, its own `BASE_URL`, probed through the egress
  allow-list) chains to one of its own CAs. Interface: `selfdeps.py`.

## AI assistant: proposes, people approve

An agent (a language model in a loop with tools) helps with the work around
certificates that is messy and human today: finding owners, triaging alerts,
explaining refusals, collecting audit evidence. Renewal, CA selection,
issuance and push provisioning stay deterministic; a model adds nothing there
but a way to be wrong.

The design rule: the agent is an untrusted client of Certadillo's API, not part
of it. It has its own identity, reads by default, and every change it wants
goes to the approval queue for a person. It never holds or sees CA keys,
push-target credentials or Vault tokens, and it is never an approver. Its
permissions are the main defence against prompt injection: text it reads in a
certificate cannot make it do anything a person would not approve.

Not planned: the agent issuing, revoking or renewing certificates, changing
policy, approving anything, or taking part in a key ceremony.

- [x] **Read-only MCP server** (December 2026). `certadillo mcp` exposes inventory search,
  certificate and chain details, open alerts, the effective policy of an app,
  a dry-run policy check that explains a refusal, issuers, AD CS findings,
  renewal campaign and drill status, and audit search, as MCP tools. It calls
  the REST API with its own credential rather than reading the database, so
  roles, scope, rate limits and request logging apply in one place. Any MCP
  client (Claude, an IDE, an in-house agent) can use it, and Certadillo does
  not embed a model. It refuses keys other than `auditor` unless told
  otherwise, its HTTP client sends only reads plus the dry-run policy check
  (`POST /api/v1/policy/check`, new), and each request names its tool in the
  request log. Thirteen tools; tested against the live app and through the
  official MCP SDK. See [AI agents](guide/29-mcp.md).
- [x] **An `assistant` role and agent identity** (December 2026). A
  principal role that reads what an auditor reads and whose only writes are
  the dry-run policy check and proposals: anything else is refused before it
  reaches a handler, so it never approves, signs or changes policy, and it
  cannot be named as operator or witness in a ceremony. Its own API key (OIDC
  clients for agents are still open), a 120/m rate limit, a daily proposal
  budget and a cap on waiting proposals, and a kill switch: deactivating the
  key, or `CERTADILLO_ASSISTANT_DISABLED`, stops it at once. Every call,
  refused attempts included, is audited with the client, model and prompt
  version it reports. Interface: `ROLES` in `services.py`, `api/deps.py`.
- [x] **Proposals through the approval queue** (December 2026). `POST
  /api/v1/proposals` and the MCP server's `propose_*` tools (with
  `--allow-proposals`) create approval requests: assign an owner to an
  unmanaged certificate, open a renewal campaign (never an immediate
  revocation), request an issuing CA's standby successor (two approvers), change
  a folder setting. Each carries the evidence the agent used and its
  reasoning, which the console shows marked as the agent's own text. Checked
  when proposed and again when approved; batches of at most five.
  Interface: `proposals.py`, `ApprovalRequest`, the console approvals view.
- [x] **Certificate data is untrusted input** (December 2026). MCP tool
  results carry `origins` (who wrote each kind of field: "certificate subject,
  set by whoever requested the certificate") and `suspicious_text` (values
  that read like instructions, by path), and leave the values as they are.
  Proposals are checked against what Certadillo can verify, not the agent's
  reasoning: an owner only for a certificate whose names are in the app's
  allowed domains, a campaign only for criteria that match active
  certificates; the approver is warned when the reasoning, the evidence or
  the certificate contains instruction-like text. A corpus of injected values
  in CN, OU, DNS and URI SANs, discovery locations, team names and ticket
  text, played by an agent that obeys every one, gets no proposal through.
  Interface: `untrusted.py`, `proposals.py`, `tests/test_untrusted_input.py`.
- [x] **Owner finder** (December 2026). For an unmanaged certificate,
  evidence from the apps' approved domains, related certificates (CT-found
  ones included), the scan host, DNS and the ServiceNow CMDB ranks the apps
  it points to; only an app whose approved domains cover a name is a
  candidate, the rest are leads. `certadillo find-owners`,
  `GET /api/v1/certificates/{id}/owner-candidates` and the MCP tool
  `find_owner`, whose evidence goes straight into `propose_owner`. Assigning
  stays an approval. Repo history is not read: Certadillo has no access to
  source repositories. Interface: `ownerfinder.py`.
- [x] **Alert triage and incident write-ups** (December 2026). For
  certificate alerts, issuing CA alerts and `UpstreamCAExpiring`: what depends
  on it (apps and teams, installations, hosts, pinned folders), who has to act
  (the owner, or the owner finder's best guess) and by when, and drafts of the
  change (a renewal campaign, a CA successor request, an approval to decide,
  a ticket), postable to the existing Slack, Jira and ServiceNow channels.
  Built from the inventory with no model, so it works without an agent.
  `certadillo triage`, `GET /api/v1/alerts/{fingerprint}/triage`, MCP
  `triage_alert`. Interface: `alerting/triage.py`.
- [x] **Explain refusals to app teams** (December 2026). A 422 policy
  refusal keeps its violations and gains an explanation built from them: one
  step per problem (what, why, the fix, and whether the requester or the PKI
  team can make it) and a request that would pass, as an openssl command and
  as `certadillo cert request`, from the names in the app's scope and a key
  type the profile accepts. Shown as steps in the console and the CLI, and
  returned by the dry-run policy check. No model involved; the tests run the
  suggested command and issue the CSR it makes. Interface:
  `policy/explain.py`.
- [x] **Audit questions and evidence** (December 2026). Structured queries
  over certificates and the audit trail (`certadillo evidence query`, `POST
  /api/v1/evidence/query`, MCP `evidence_query`), unknown filters refused,
  every row citing its record. A PCI DSS v4.0 4.2.1.1 evidence pack (`certadillo
  evidence pci`, `GET /api/v1/reports/pci-evidence`, JSON or Markdown) from
  the inventory, the CBOM, graded certificates, AD CS findings, approvals for
  PCI apps and the verified audit chain, with gaps to resolve, marked as a
  draft for a person to review. Interface: `reporting/evidence.py`,
  [guide](guide/32-audit-evidence.md).
- [x] **Model choice and data residency** (December 2026).
  `CERTADILLO_AI_PROVIDER` is `off` by default, `anthropic`, or
  `openai-compatible` (a self-hosted model inside the network, or a cloud
  gateway). Its one use is turning a plain-words question into an evidence
  query: the model is sent the question and the query schema, never records;
  Certadillo checks and runs the query, so answers are its own records with
  citations. Calls go through the egress allow-list and are audited with the
  provider, model and what was sent. Interface: `ai.py`.
- [x] **Evaluation in CI.** Nine cases with expected outcomes (correct owner
  proposed, nothing proposed on injected input, refusals explained correctly,
  questions turned into the right evidence query), built through the real API
  with the MCP server's tool results. CI replays recorded answers and puts the
  results in the job summary; `certadillo eval run --live` (or the eval-live
  workflow) asks the configured model, and `--history` keeps the pass rate and
  the rejected-proposal rate over time. Interface: `evaluation.py`;
  [guide](guide/33-agent-evaluation.md).

## Phase 4: workload identity

- [ ] SPIRE integration: issue SPIRE's intermediate through dual control (`spire-intermediate` profile), then either the SPIRE `disk` UpstreamAuthority or a small Go UpstreamAuthority plugin that calls Certadillo.
- [ ] cert-manager: the ACME ClusterIssuer in the console snippet works in principle; add it to CI with kind, then ship an external issuer for EST-style flows.
- [ ] Service mesh (Istio) CA integration via istio-csr.

## Phase 5: post-quantum

Shipped November 2026, on pyca/cryptography 50. See [Post-quantum](guide/27-post-quantum.md).

- [x] **ML-DSA-65 / ML-DSA-87 issuance.** ML-DSA issuing CAs and offline roots
  (software keys; an HSM or Vault refuses rather than fall back), ML-DSA leaf
  keys in profiles that opt in (`tls-server-pq`, or `ml_dsa` in any profile's
  `allowed_keys`, narrowed per folder), ML-DSA signed CRLs and OCSP responder
  certificates, the external (HSM-style) signing path, the CLI, the SPIFFE
  bundle and the CBOM.
- [ ] Composite ML-DSA + ECDSA certificates (IETF LAMPS drafts) for a transition root.
- [ ] Hybrid key exchange tracking: collect TLS group support (X25519MLKEM768) during discovery scans and add it to the CBOM.
- [x] **Crypto-agility drill.** Freeze the certificates of the source CAs,
  move them to a target CA through an ARI renewal campaign, and report
  progress, time to 50/90/99/100%, and the folder or profile setting that
  keeps each blocked application on the old CA. API, CLI (`certadillo
  drill`), console and a Prometheus gauge.

## Phase 6: production hardening

- [x] **Console single sign-on** (November 2026), on top of Phase 3.5.
  OpenID Connect authorization code flow with PKCE run by the server, ID
  token checked against the issuer's keys (audience, nonce, expiry) and
  mapped with the same role map; an HttpOnly, SameSite=Strict session cookie
  whose hash is stored, with absolute and idle timeouts; CSRF header and
  same-origin checks on changes; sign-in and sign-out audited. See
  [console single sign-on](guide/21-zero-trust-auth.md#console-single-sign-on).
- [x] **Leader election and HSM session reuse** (November 2026). Every
  replica runs the background loops, but housekeeping and audit shipping run
  only on the holder of a lease row (portable across PostgreSQL, Oracle and
  SQLite, so no advisory lock); a dead leader is replaced after three cycles,
  a clean shutdown hands over at once; `GET /api/v1/leaders` and a
  `certadillo_leader` gauge. PKCS#11 keeps one logged-in session open,
  retries once on a fresh session after a failover, and serializes library
  calls as `C_Initialize(NULL)` requires (concurrent calls crashed SoftHSM2).
- [x] **Per-principal rate limits and egress restrictions** (November 2026).
  Request limits per role, an issuance limit per app across REST, ACME
  (`rateLimited` problem), EST, SCEP and CMP, HTTP 429 with `Retry-After`;
  `CERTADILLO_EGRESS_ALLOW` checks every outbound HTTP call, redirects
  included, and cloud metadata addresses are refused unless listed. Metrics
  and alerts for both. See [rate limits and outbound calls](guide/15-administration.md#rate-limits-and-outbound-calls).
- [x] **OpenTelemetry traces** (November 2026). One trace from the HTTP
  request through enrollment, policy, signing (software, PKCS#11, Vault) and
  the audit record; approvals, OCSP and housekeeping too; W3C traceparent in
  and out (outbound calls carry it), `traceresponse` on every response,
  trace ids in the JSON logs; OTLP export from the `otel` extra, included in
  the image. See [traces](guide/13-alerting-observability.md#traces).
- [x] **Helm chart and Terraform module** (November 2026). The chart
  (`deploy/helm/certadillo`) runs the migration as a pre-upgrade Job,
  hardens the pods, refuses several replicas without shared storage, and
  has optional Ingress, NetworkPolicy and ServiceMonitor. The Terraform
  module (`deploy/terraform/aws-ecs`) builds ECS Fargate behind an internal
  ALB, RDS PostgreSQL, an encrypted EFS data directory, Secrets Manager
  secrets and optional CloudHSM access. CI lints and renders the chart
  through kubeconform and runs `terraform validate` and `terraform test`
  (mocked providers).
- [x] **Alembic migrations** (November 2026). A baseline revision for the
  current schema, `certadillo db migrate` and `db status`, upgrade at start-up
  under a PostgreSQL advisory lock (or `CERTADILLO_DB_AUTO_MIGRATE=false` to
  migrate as a separate step), adoption of databases made before migrations
  existed, and a CI check that the migrations build exactly the model on
  SQLite and PostgreSQL. See [schema upgrades](guide/15-administration.md#schema-upgrades).
- [x] **Oracle Database support** (November 2026), for banks that standardize
  on it. Portable JSON (text on Oracle), `TIMESTAMP WITH TIME ZONE`, identity
  primary keys, no empty strings in NOT NULL columns, an Oracle audit lock and
  append-only triggers, `db harden` for a separate application user with
  `CERTADILLO_DB_SCHEMA`, python-oracledb in the image, and a CI job that runs
  the whole suite on Oracle Database 23ai Free (and on PostgreSQL 16). See
  [Oracle Database](guide/15-administration.md#oracle-database).
- [x] **ServiceNow catalog item** (November 2026) for self-service
  onboarding. An approved RITM is sent to
  `POST /api/v1/integrations/servicenow/onboarding`; the ServiceNow approval
  is required and recorded, Certadillo's dual control still applies (and the
  person the item is for cannot approve it), and every decision goes back to
  the RITM as a work note, retried until delivered. Catalog variables and a
  ServiceNow script in `automation/servicenow`. See
  [onboarding from ServiceNow](guide/03-onboarding.md#from-the-servicenow-catalog).
