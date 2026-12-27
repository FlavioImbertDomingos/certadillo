<p align="center"><img src="docs/brand/dilly.svg" width="220" alt="Dilly, the Certadillo armadillo"></p>

# Certadillo

Certadillo is an open source PKI and certificate lifecycle platform for regulated shops. It runs an internal CA hierarchy, enrolls certificates over REST, ACME, EST, SCEP, CMP and SSH, keeps an inventory of every certificate it issued or found on the network, and tells the owning team before anything expires. Dilly, the armadillo on top, rolls into a ball when something is critical.

It was built as a reference implementation of what a bank's certificate management service needs: one registration authority in front of every protocol, dual control on sensitive operations, CA keys in an HSM, a tamper-evident audit trail, and reports an auditor can use (PCI DSS v4.0 4.2.1.1 inventory, a CycloneDX crypto bill of materials).

> **See it running: [certadillo.com](https://certadillo.com)**
> The demo is live and open to anyone. It opens on a read-only auditor view, so you can browse the console, the inventory dashboard, the alerts and the 3D protocol walkthroughs without signing in or installing anything. Have a look around.

![Console overview](docs/screenshots/ui-overview.png)

| Policy tree | Code signing | Static SSH keys |
| --- | --- | --- |
| ![Policy tree with locked rules](docs/screenshots/ui-policy.png) | ![Code-signing keys and requests](docs/screenshots/ui-signing.png) | ![SSH key inventory](docs/screenshots/ui-sshkeys.png) |

## Try it

- Live demo: [certadillo.com](https://certadillo.com), loaded with demo teams, apps, certificates, a few weak legacy certificates and the alerts they raise.
- Documentation and 3D protocol walkthroughs: [certadillo.com/kb](https://certadillo.com/kb/)
- API reference (OpenAPI): [certadillo.com/docs](https://certadillo.com/docs)

The console and the API need an API key. To get one, [open an issue](https://github.com/FlavioImbertDomingos/certadillo/issues/new?template=api-key-request.yml) saying what you want to try. Keys are sent privately by email, never posted in the issue, so either leave an address in the issue or write to manager@pulseai.systems with the issue number. Demo keys are read-only unless you ask for more.

## What works today

Every row below has automated tests. "Interop" means a third-party client was run against it, not only our own code.

| Area | What you get | Evidence |
| --- | --- | --- |
| CA hierarchy | Offline-style root (P-384, 20y, pathlen 1) and issuing CA (5y, pathlen 0); more sub-CAs through dual control | `tests/test_lifecycle.py` |
| Key custody | CA keys in any PKCS#11 HSM (tested on SoftHSM2), generated sensitive and non-extractable, or in HashiCorp Vault Transit (non-exportable, root unusable by the app, two-person ceremony for new CAs); software keys for labs; an offline root ceremony so the root key never touches the server (`certadillo offline-root` on an air-gapped machine, signed CSR imported only if it carries the HSM-held key and chains to the root) | `test_ca_keys_in_pkcs11_hsm`, `tests/test_vault_signer.py` (real Vault and real OpenBao), `tests/test_offline_root.py` |
| Registration authority | Teams, apps, per-app name scope (DNS, SPIFFE IDs, mail domains), profiles, environments | `test_policy_violations` |
| Dual control | Maker-checker for onboarding outside the dev zones, policy changes, code signing, new CAs; the requester cannot approve | `test_prod_onboarding_needs_second_person` |
| Policy engine | Key type and size, curves, SAN scope, wildcards, validity caps, forced key rotation on renewal, change ticket for prod revocations | `test_policy_violations`, `test_renewal_requires_new_key` |
| Policy tree | Folders with inherited and locked settings (zones, key sizes, curves, validity, issuing CA, approvals); apps sit in folders; every issuance narrowed by its folder chain; changes and moves through a second person; effective policy per app | `tests/test_policy_folders.py` (also an upgrade on PostgreSQL 16) |
| ACME (RFC 8555) | EAB-bound accounts, http-01 and dns-01 (split-horizon resolver views, CNAME delegation), wildcards, key rollover, account deactivation, revoke by account or certificate key | certbot interop: `scripts/interop-certbot.sh`, `scripts/interop-acme-dns.sh` |
| ARI (RFC 9773) and renewal campaigns | Server-chosen renewal windows; campaigns pull them forward for a set of certificates, track replacements by team, revoke the replaced ones, and put the cutoff behind dual control | certbot 5.8 renews on the campaign window: `scripts/interop-acme-dns.sh`, `tests/test_acme_phase2.py` |
| EST (RFC 7030) | cacerts, csrattrs, simpleenroll, simplereenroll, serverkeygen; client certificates forwarded by the load balancer; IDevID bootstrap with manufacturer CAs per app | GlobalSign estclient through nginx: `scripts/interop-est.sh`, `tests/test_est_phase2.py` |
| SCEP (RFC 8894) | PKCSReq with one-time challenges or an Intune-style validation webhook, RenewalReq signed by the current certificate, PENDING and CertPoll for dual-control profiles, RSA RA certificate | micromdm scepclient interop incl. polling: `scripts/interop-scep.sh`, `tests/test_scep*.py` |
| CMP (RFC 9483 lightweight profile) | ir, cr, kur, p10cr, certConf, implicitConfirm, pollReq, rr, genm; MAC with one-time secrets or signature protection | OpenSSL `cmp` client: `tests/test_cmp.py` |
| AD CS template audit | Reads Microsoft AD CS templates and CA config (LDAP or offline export) and flags ESC1-4, 6, 8, 9, 11, 13, 15, 16; SD parser cross-checked against impacket | `tests/test_adcs.py` |
| Windows logon | Smart-card / PKINIT logon certificates with UPN otherName and the SID security extension (KB5014754 strong mapping); SID from the directory, disabled accounts refused, admin accounts under dual control | `tests/test_windows_logon.py` |
| AD CS as a backend | `issuer: adcs` hands approved requests to a domain-joined gateway (certreq / certutil) and posts the result back; revoke and inventory too; Certadillo stays the RA | `tests/test_adcs_gateway.py` |
| SSH certificates | User and host certificates from an Ed25519 SSH CA, short-lived, source-address pinning | `test_ssh_user_and_host_certs` |
| Workload identity | SPIFFE X.509-SVIDs (URI SAN, 24h default) and a SPIFFE trust bundle endpoint | `test_spiffe_svid_and_bundle` |
| Code signing, S/MIME | Profiles with the right EKUs; code signing always needs a second approver. A signing service keeps code-signing keys in the HSM or Vault, signs artifact digests (CMS detached, with the certificate and an RFC 3161 timestamp), and puts every release signature behind an approver; an RFC 3161 time-stamping unit at `/tsa` | `test_code_signing_dual_control`, `test_smime_profile`, `tests/test_codesign.py` (verified with `openssl cms` and `openssl ts`, keys in SoftHSM) |
| Revocation | CRL per CA (published on a timer and on every revoke), OCSP with a delegated responder cert | openssl ocsp interop + tests |
| Push provisioning | Installs certificates on hosts over SSH (nginx, Apache, HAProxy), Kubernetes TLS secrets, F5 BIG-IP client-SSL profiles and AWS ACM; key generated in memory or on the host; checks the endpoint serves the new certificate before retiring the old one; renews and retries on its own | real sshd + nginx: `tests/test_provisioning.py`; F5 and Kubernetes against API fakes, ACM against moto |
| Discovery | TLS scanner (host:port, CIDR:port), PEM import, Vault and OpenBao PKI and Kubernetes connectors; a host agent for PEM, DER, PKCS#12, JKS and the Windows store that flags world-readable keys without sending them; AWS ACM, Azure Key Vault and GCP Certificate Manager on a schedule; Certificate Transparency monitoring for public certificates nobody requested; static SSH keys with owners and findings; keycensus imports for HSM, KMS and Vault keys and the applications using them | `test_discovery_scan_*`, `test_inventory_connectors`, `tests/test_discovery_sources.py` (moto for ACM), `tests/test_ssh_keys.py`, `tests/test_keycensus_import.py` (a real keycensus export) |
| Alerting | Lifetime-aware expiry thresholds, weak crypto, unowned certs, CA expiry (Certadillo's own CAs and the CAs in upstream chains), issuance cut short by an expiring CA, stale CRL, broken audit chain; routed per team; Slack, webhook, Jira, ServiceNow. Certadillo never signs with an expired CA | `test_alert_lifecycle_and_routing`, `test_ticketing_notifiers`, `tests/test_ca_expiry.py` |
| CA rollover | Approve-ahead rollover of issuing CAs: a successor asked for at half life, approved by two people, held on standby and switched in before the old CA runs short (or a ceremony task under an offline or Vault-held root). Every CA expiry alert says whether it renews automatically or names the owner who acts. Roots: three years of warning, and rollover to a new root cross-signed both ways, online or offline | `tests/test_ca_rollover.py`, `tests/test_root_rollover.py` |
| Break-glass custodians | A register of who holds each break-glass secret (never the secret), leavers reported by the IdP or HR workflow or by a deactivated login, quorum checks and a yearly emergency-unlock drill. See [break-glass](docs/guide/31-break-glass.md) | `tests/test_break_glass.py` |
| Self-dependency | Warns at startup and alerts when Certadillo's own access (Vault's TLS, a login or client certificate, a peer it relies on) chains to one of its own CAs. See [self-dependency](docs/guide/30-self-dependency.md) | `tests/test_selfdeps.py` |
| Abuse limits | Per-principal request limits by role, a per-app issuance limit across every protocol (429 with Retry-After, ACME `rateLimited`), and an outbound HTTP allow-list that also refuses cloud metadata addresses | `tests/test_limits_egress.py` |
| High availability | Any number of stateless replicas; housekeeping and audit shipping run on one at a time through leases, with failover after three cycles; HSM sessions kept logged in and reopened after an HSM failover | `tests/test_leader.py` (SoftHSM2 with eight signing threads) |
| Observability | Prometheus metrics, JSON logs with request and trace IDs, OpenTelemetry traces from request to signature (W3C traceparent in and out, OTLP export), Prometheus rules, Alertmanager routing, Grafana dashboard | `tests/test_tracing.py`, `promtool check rules`, compose stack |
| Zero-trust access | OIDC/JWT bearer tokens from an external IdP (Entra ID, Vault, or any OIDC issuer) validated against the issuer's JWKS, mapped to roles by claim, fail-closed; console single sign-on (authorization code with PKCE, server-side sessions, CSRF checks); API keys still work alongside | `tests/test_oidc_auth.py`, `tests/test_console_sso.py`; the browser flow checked against a local IdP |
| Audit | SHA-256 hash-chained audit log in an append-only table (database triggers; role split on PostgreSQL and Oracle), anchored off the host daily, verify endpoint, metric and alerts on tampering; every event shipped within seconds to syslog over TLS, Splunk HEC, HTTPS or S3 Object Lock, signed with Ed25519 so receivers can verify but not forge, with an offline `verify-export` | `test_audit_chain_detects_tampering`, `tests/test_integrity.py`, `tests/test_audit_shipping.py` (real TLS syslog receiver, moto for S3 Object Lock) |
| Supply chain | Image pinned by digest, dependencies only from a hash-pinned lock, pip-audit, Trivy and an SBOM in CI, release images signed with Sigstore keyless signing and an SBOM attestation, Hypothesis fuzzing of every unauthenticated parser; encrypted off-host backups with age | `tests/test_fuzz_parsers.py`, `tests/test_backup_scripts.py` |
| Database tamper resistance | HMAC integrity seals on principals, approvals and certificate status (a row changed in SQL cannot log in, cannot be approved, and reads as revoked); secret columns encrypted with a local key or Vault Transit; name constraints on issuing CAs. See the [threat model](docs/THREAT_MODEL.md) | `tests/test_integrity.py` |
| Databases | SQLite for labs; PostgreSQL or Oracle Database in production, each with the append-only audit guard and a least-privilege application role (`certadillo db harden`). Alembic migrations applied at start-up (PostgreSQL advisory lock) or as a separate `certadillo db migrate` step; databases from before migrations are adopted in place | The whole suite runs on PostgreSQL 16 and Oracle Database 23ai Free in CI; `tests/test_migrations.py`, `tests/test_db_harden.py` |
| Crypto agility / PQC | ML-DSA-65 and ML-DSA-87 (FIPS 204) issuing CAs, offline roots and leaf certificates, with ML-DSA signed CRLs and OCSP; crypto-agility drills that move certificates to a new issuing CA through ARI and time it to 100%, naming whatever keeps an app on the old CA; CycloneDX 1.6 CBOM with NIST security levels, PQC readiness report, CA-outlives-2035 check | `tests/test_post_quantum.py`, `tests/test_agility_drill.py`, `test_reports` |
| Web console | Overview, onboarding wizard, inventory, approvals, discovery findings and sources, push provisioning (add targets and installations, push now, run steps), the policy tree (create and edit folders, move apps, effective policy per app), issuers, code signing, static SSH keys, audit and shipping, reports and crypto-agility drills. Every change goes through the same approval flow as the API; buttons a role cannot use are hidden; HTML only through an escaping template under a Trusted Types CSP | `tests/test_web_security.py`; screens checked in a browser for admin, operator and auditor |
| Deployment | Docker Compose for labs; a Helm chart (migration Job, hardened pods, NetworkPolicy, ServiceMonitor) and a Terraform module for AWS (ECS Fargate, RDS, EFS, Secrets Manager, internal ALB, optional CloudHSM) | `scripts/check-deploy.sh` in CI: kubeconform on the rendered chart, `terraform validate` and `terraform test` |
| Automation | CLI (`cert request`, `cert renew-if-due`), Ansible role, PowerShell module, Python demo seeder; a ServiceNow catalog item for self-service onboarding with both approvals recorded and decisions written back to the RITM | Ansible and PowerShell run against a live server; `tests/test_servicenow_catalog.py` against a fake ServiceNow Table API |
| AI agents | `certadillo mcp`: a read-only MCP server for any MCP client, a client of the REST API with an auditor key (other roles refused unless allowed), reads plus a dry-run policy check only, certificate text treated as untrusted, each request attributed to its tool. An `assistant` role for agents: reads, and proposes changes that become approval requests a person decides, with its evidence and reasoning shown to the approver; audited, capped, and stopped by one setting. Tool results say who wrote each field and flag text that reads like instructions; proposals are checked against what Certadillo can verify, and a corpus of injected values gets none through. An owner finder ranks the apps an unmanaged certificate probably belongs to, with evidence an agent can propose from. Audit questions and a PCI DSS 4.2.1.1 evidence pack come from cited records; an optional model (Anthropic or a self-hosted OpenAI-compatible one) turns plain-words questions into queries without seeing any records. See [audit evidence](docs/guide/32-audit-evidence.md). See [AI agents](docs/guide/29-mcp.md) | `tests/test_mcp.py`, including a session through the official MCP Python SDK; `tests/test_assistant.py`, `tests/test_untrusted_input.py`, `tests/test_owner_finder.py`, `tests/test_evidence.py` |
| Upstream issuers | Certadillo's policy in front of other CAs: any ACME CA (Let's Encrypt and others, dns-01 through RFC 2136 or an HTTP hook, EAB), DigiCert CertCentral, AWS Private CA, EJBCA, and HashiCorp Vault / OpenBao PKI (on OpenBao the profiles are also compiled into CEL roles inside the CA, so a stolen token cannot get around them); routed per profile or per policy folder; the returned certificate must match the requested key and approved names | Pebble with real dns-01, moto for AWS PCA, API fakes for DigiCert and EJBCA: `tests/test_issuers.py`; real Vault and OpenBao: `tests/test_vault_openbao.py` |

Not built yet, with the design written down: Venafi / DigiCert / Keyfactor inventory connectors, push to IIS, NetScaler and Azure Key Vault, native signing clients (signtool, jarsigner, cosign), SSH key rotation, Windows auto-enrollment through CEP/CES, a SPIRE UpstreamAuthority, composite ML-DSA + ECDSA certificates, and ML-DSA keys in an HSM. See [docs/ROADMAP.md](docs/ROADMAP.md).

## Quick start

Local, SQLite, software keys:

```bash
pip install -e ".[dev,hsm]"
make test                                      # 270 tests; the HSM test runs if SoftHSM2 is installed
make run                                       # http://localhost:8080, prints a random admin key
make demo                                      # seed teams, apps, certificates and some bad legacy certs
```

Full stack with PostgreSQL, Prometheus, Alertmanager and Grafana:

```bash
cp deploy/.env.example deploy/.env             # set real keys and passwords
make up
# console :8080   prometheus :9090   alertmanager :9093   grafana :3000 (PKI folder)
```

The same stack with OpenBao as an upstream issuer, discovery source and
credential store, its CEL roles compiled from the profiles
([Vault and OpenBao](docs/guide/28-vault-openbao.md)):

```bash
make up-openbao      # needs OPENBAO_DEV_ROOT_TOKEN in deploy/.env
```

## Five-minute tour with curl

```bash
. .certadillo/dev-keys.env   # written by make run
S=http://localhost:8080; A=(-H "X-API-Key: $ADMIN_KEY" -H "Content-Type: application/json")

# 1. onboard a team and an app; the app may only get names under *.cards.bank.internal
curl -s "${A[@]}" -X POST $S/api/v1/teams -d '{"name":"cards","contact_email":"cards-sre@bank.example"}'
curl -s "${A[@]}" -X POST $S/api/v1/apps  -d '{"team_id":1,"name":"card-auth","environment":"dev",
      "profile":"tls-server","allowed_domains":["*.cards.bank.internal"]}'
KEY=$(curl -s "${A[@]}" -X POST $S/api/v1/apps/1/credentials | jq -r .api_key)

# 2. the app requests a certificate with its own key pair
export CERTADILLO_SERVER=$S CERTADILLO_API_KEY=$KEY
certadillo cert request --cn auth.cards.bank.internal --san auth.cards.bank.internal --out ./tls

# 3. or with ACME
curl -s "${A[@]}" -X POST $S/api/v1/apps/1/acme-eab    # prints a ready-to-run certbot command

# 4. look at the estate
curl -s "${A[@]}" $S/api/v1/reports/summary
curl -s "${A[@]}" "$S/api/v1/reports/pci-inventory?format=csv"
curl -s "${A[@]}" $S/api/v1/reports/cbom > cbom.cdx.json
```

Interactive API docs are at `/docs` (OpenAPI).

## Repository layout

```
src/certadillo/
  ca/            CA hierarchy, issuance, CRL (authority.py), SSH CA, agility drills, issuer backends
  crypto/        Signer abstraction: software keys, PKCS#11 HSM, DER re-signing for HSM keys
  policy/        profile evaluation and certificate grading
  services.py    registration authority: onboarding, dual control, issue, renew, revoke, ingest
  enrollment/    ACME (+ dns-01 views, ARI campaigns), EST, SCEP and CMP front ends
  revocation/    OCSP responder
  discovery/     TLS scanner and inventory connectors
  alerting/      evaluator and notifiers (webhook, Slack, Jira, ServiceNow)
  observability/ Prometheus metrics and JSON logging
  reporting/     summary, crypto/PQC report, CycloneDX CBOM, PCI inventory
  api/           FastAPI app, REST v1, PKI repository endpoints, web console
  web/static/    console and mascot
  migrations/    Alembic revisions (the schema's history)
Dockerfile       container image (SoftHSM2 and OpenSC included)
deploy/          compose stack, Helm chart, Terraform module (AWS ECS), Prometheus rules, Alertmanager, Grafana
automation/      Ansible role, PowerShell module, ServiceNow catalog item
scripts/         demo seeder; certbot, EST, SCEP interop tests; a toy DNS server for dns-01
docs/            architecture, runbook, security model, HSM guide, roadmap, standards map
```

## Documentation

- [User guide](docs/guide/README.md): onboarding and every protocol with copy-paste examples
- [Learning path](docs/learn/README.md): a hands-on track for each role, each with a short narrated [training video](training-videos/README.md)
- The user guide as one PDF, with the learning path first: attached to each [GitHub release](https://github.com/FlavioImbertDomingos/certadillo/releases) as `certadillo-guide-<version>.pdf`; build it yourself with `python scripts/build_pdf.py`
- [Knowledge base](https://certadillo.com/kb/) with interactive 3D walkthroughs (ACME, dns-01 and ARI campaigns, EST behind a load balancer, EST and SCEP devices, CMP, Windows and AD CS, OCSP and CRL, push provisioning, the policy tree, a public ACME CA upstream, agent, cloud and CT discovery, tamper-evident audit shipping, platform tour): also served at `/kb` by any running server; rebuild it with `python scripts/build_kb.py`

![3D SCEP walkthrough in the knowledge base](docs/screenshots/kb-scep-3d.png)
- [Architecture](docs/ARCHITECTURE.md): modules, trust model, request flow, deployment topology
- [Runbook](docs/RUNBOOK.md): one section per alert, plus key ceremony and mass-revocation procedures
- [Security model](docs/SECURITY.md): threats, controls, and the known gaps in this MVP
- [HSM guide](docs/HSM.md): SoftHSM2 lab and vendor PKCS#11 setup
- [Standards map](docs/STANDARDS.md): which RFC, NIST, PCI DSS and CA/B Forum requirement each module covers
- [Roadmap](docs/ROADMAP.md)

## License

Apache-2.0. Dilly the armadillo is original artwork in this repository, under the same license.

Built by Flavio Domingos.
