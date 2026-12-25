# Alerting and observability

There are two alerting paths on purpose. The built-in evaluator knows which team owns each certificate and routes to them. Prometheus and Alertmanager keep working even if Certadillo itself is down, and can page on that.

## Built-in alerts

The evaluator runs every `CERTADILLO_ALERT_INTERVAL` seconds (300 by default), and on demand:

```bash
curl -s -H "X-API-Key: $OPERATOR_KEY" -X POST $S/api/v1/alerts/evaluate
curl -s -H "X-API-Key: $OPERATOR_KEY" $S/api/v1/alerts
```

| Alert | Severity | Fires when |
| --- | --- | --- |
| `CertificateExpired` | critical | an active certificate is past notAfter |
| `CertificateExpiringSoon` | critical / warning | less than `min(7d, lifetime/10)` / `min(30d, lifetime/3)` is left |
| `WeakCryptography` | warning | a found certificate has RSA under 2048 or a SHA-1/MD5 signature |
| `UnmanagedCertificate` | info | a found certificate has no owning app |
| `CAExpiring` | info / warning / critical | a CA certificate has under 365 / 180 days (a root: three years / one year, with `kind: root`); info when its approve-ahead rollover is on track. Like every CA alert below, it carries `action` (automatic or person) and `owner` labels |
| `CARolloverAwaitingApproval` | warning / critical | housekeeping asked for an issuing CA's successor and it still lacks one or both of its two approvers (critical near the switch date) |
| `CARolloverDue` | warning / critical | an issuing CA's successor is due and must be made in a ceremony (offline root, or `CERTADILLO_CA_ROLLOVER=ceremony`); the alert gives the command |
| `IssuanceTruncated` | critical | every valid issuing CA expires sooner than the longest profile allows, so new certificates are cut short (or a folder is pinned to such a CA) |
| `NoValidIssuingCA` | critical | no issuing CA is valid, so local issuance and renewal have stopped |
| `PinnedIssuingCAUnusable` | critical | a policy folder is pinned to an issuing CA that has expired or is not valid yet |
| `UpstreamCAExpiring` | warning / critical | a CA certificate Certadillo does not hold (in an upstream issuer's chain, or found by discovery or import) has under 365 / 180 days |
| `SelfDependency` | warning / critical | Certadillo's own access (Vault's TLS, a login or client certificate, a peer it relies on) chains to one of its own CAs; critical within 90 days of that CA's expiry |
| `CustodianLeft` | critical | a holder of a break-glass secret left (reported by the IdP or HR workflow) or their login was deactivated; re-split it |
| `BreakGlassQuorumAtRisk` | warning / critical | a break-glass secret has exactly / fewer than the holders its threshold needs |
| `EmergencyUnlockDrillDue` | warning | no passed emergency-unlock drill for a year |
| `CRLStale` | critical | an issuing CA's CRL was not re-signed for twice the CRL interval |
| `AuditChainBroken` | critical | the audit hash chain fails verification |
| `ApprovalPending` | warning | an approval has waited over 24 hours |
| `RenewalCampaignOverdue` | critical | a renewal campaign passed its deadline with certificates not replaced |
| `AdcsTemplateVulnerable` | critical / warning | the AD CS audit found a critical / high ESC finding |
| `AdcsGatewayJobStuck` | warning | an AD CS gateway job has been pending or claimed for over an hour |
| `CAKeyUnhealthy` | critical | an HSM or Vault CA key failed its health check |
| `IntegritySealBroken` | critical | a sealed row was changed outside Certadillo, or a revoked certificate is active again |
| `AuditAnchorMismatch` | critical | the audit history no longer contains a saved anchor |
| `AuditShippingFailing` | warning / critical | a sink is failing or over 15 minutes behind / five failures in a row, or shipped history was rewritten |
| `PrivilegedPrincipalCreated` | warning | someone created an admin, approver or gateway credential in the last 24 hours |
| `ProvisioningFailed` | warning / critical | a push installation failed / failed three times in a row |
| `PrivateKeyExposed` | critical | the host agent found a private key file readable by every user |
| `UnknownPublicCertificate` | warning | CT shows a public certificate for the bank's zones that Certadillo did not issue |
| `DiscoverySourceFailing` | warning | the last run of a cloud or CT discovery source failed |
| `SshKeyWeak` / `SshKeyShared` / `SshRootKeyUnrestricted` / `SshKeyOrphaned` | warning | a static SSH key found by the host agent is weak, shared, opens root from anywhere, or belongs to a missing account |
| `SshKeyRotationDue` | info | an authorized_keys file has not changed for a year |

Each alert is sent when it starts, repeated every 4 hours (critical), 24 hours (warning) or 7 days (info) while it lasts, and sent once more as resolved. Every alert links to its [runbook](../RUNBOOK.md) section.

## Where alerts go

| Channel | Setting | Sends |
| --- | --- | --- |
| Log | always on | every alert as a JSON log line |
| Webhook | `CERTADILLO_WEBHOOK_URLS` (comma separated) | Alertmanager-compatible JSON |
| Slack | `CERTADILLO_SLACK_WEBHOOK_URLS` | a message with severity, summary and runbook link |
| Jira | `CERTADILLO_JIRA_URL`, `_USER`, `_TOKEN`, `_PROJECT` | one issue per new critical alert |
| ServiceNow | `CERTADILLO_SNOW_URL`, `_USER`, `_PASSWORD`, `_ASSIGNMENT_GROUP` | one incident per new critical alert, `correlation_id` = alert fingerprint |
| Team webhook | the team's `webhook_url` from onboarding | that team's alerts only |

## Triage write-ups

For a certificate or CA alert, Certadillo writes up what an on-call engineer
needs, from the inventory (no model involved):

| Alert | What depends on it | Who acts | By when | Drafts |
| --- | --- | --- | --- | --- |
| `CertificateExpiringSoon`, `CertificateExpired` | the app, push-provisioning installations, the host it was found on | the owning team, or the owner finder's best guess when nobody owns it | two days before it expires | check the installation, renew, or replace; assign an owner; a ticket |
| `CAExpiring`, `IssuanceTruncated`, `NoValidIssuingCA`, `PinnedIssuingCAUnusable`, `CARollover*` | active certificates under the CA by app and team, pinned policy folders | the CA's owner, with the rollover state | the rollover's switch date, or the CA's expiry | approve the waiting successor, run the ceremony command, ask for the successor, switch, repoint folders, a renewal campaign to move certificates off it, a ticket |
| `UpstreamCAExpiring` | certificates that chain to it, by app and team | the issuer's owner (`owner:` in policies.yaml) | the CA's expiry | a ticket to renew it upstream, a renewal campaign to reissue what chains to it |

```bash
certadillo triage <fingerprint>                 # the write-up as text
certadillo triage <fingerprint> --post jira     # and open a Jira issue with it
curl -s "${A[@]}" $S/api/v1/alerts/<fingerprint>/triage
curl -s "${A[@]}" -X POST $S/api/v1/alerts/<fingerprint>/triage/post -d '{"channel": "servicenow"}'
```

Posting sends the write-up through the Slack, Jira or ServiceNow channel
configured for alerts and changes nothing else; the drafts are drafts, and
each change still goes through its own approval. The fingerprint is in
`GET /api/v1/alerts` and in every alert. AI agents read the same write-up with
the MCP tool `triage_alert`.

## Metrics

`GET /metrics` in Prometheus format. The useful ones:

| Metric | Type | Labels |
| --- | --- | --- |
| `certadillo_certificate_expiry_timestamp_seconds` | gauge | serial, common_name, app, team, environment, source, profile |
| `certadillo_certificate_lifetime_seconds` | gauge | same |
| `certadillo_certificates` | gauge | status, source |
| `certadillo_certificates_quantum_vulnerable` | gauge | key_type |
| `certadillo_ca_expiry_timestamp_seconds` | gauge | ca, role (active, standby, replaced), owner, kind (root, intermediate) |
| `certadillo_upstream_ca_expiry_timestamp_seconds` | gauge | subject, fingerprint, via |
| `certadillo_issuance_truncated_total` | counter | ca, profile |
| `certadillo_crl_last_generated_timestamp_seconds` | gauge | ca |
| `certadillo_alerts_active` | gauge | rule, severity |
| `certadillo_audit_chain_valid` | gauge | |
| `certadillo_issuance_total` | counter | profile, protocol, result |
| `certadillo_policy_violations_total` | counter | rule |
| `certadillo_revocations_total` | counter | reason |
| `certadillo_ocsp_requests_total` | counter | status |
| `certadillo_signing_duration_seconds` | histogram | signer (software, pkcs11) |
| `certadillo_http_request_duration_seconds` | histogram | method, route, status |
| `certadillo_leader` | gauge | task (1 on the replica holding the lease) |
| `certadillo_rate_limited_total` | counter | limit (requests, issuance), role |
| `certadillo_egress_denied_total` | counter | purpose |
| `certadillo_agility_drill_progress_ratio` | gauge | drill, target_ca |

Inventory gauges are read from the database at scrape time, so they survive restarts and match the database exactly.

## Prometheus rules, Alertmanager, Grafana

`deploy/prometheus/rules/certadillo.rules.yml` has 14 rules (validated with `promtool` in CI), including `CertadilloDown`, `SigningLatencyHigh` (HSM saturation), `IssuanceErrorsHigh`, `NoHousekeepingLeader`, `RateLimited`, `EgressDenied` and `NotificationFailures`. `deploy/alertmanager/alertmanager.yml` routes critical alerts to on-call and anything with a `team` label to the owning team; fill in the receivers.

The Grafana dashboard (`deploy/grafana/dashboards/certadillo.json`) shows active, expired and critical counts, quantum-vulnerable certificates, audit chain state, the 25 soonest expiries, inventory by source, CA expiry, issuance by protocol, policy rejections by rule, signing latency, OCSP traffic and API latency.

## Logs

One JSON object per line on stdout, ready for Splunk, Elastic or Loki:

```json
{"ts": "2026-09-23T22:28:17.825+00:00", "level": "info", "logger": "certadillo.audit", "msg": "audit",
 "request_id": "461e59da2ab34245",
 "audit": {"actor": "app:card-api:1", "action": "certificate.issue", "target": "7b4c29...", "protocol": "rest"}}
```

Every response carries `X-Request-ID`; send your own to trace a request across systems. With tracing on, every log line written inside a request also carries `trace_id`.

## Traces

Certadillo emits OpenTelemetry traces when `CERTADILLO_TRACING=otlp` (or `console` to print them). Point it at your collector with the standard variables; the container image includes the exporter, and `pip install certadillo[otel]` adds it elsewhere:

```bash
CERTADILLO_TRACING=otlp
OTEL_EXPORTER_OTLP_ENDPOINT=http://otel-collector:4318
OTEL_SERVICE_NAME=certadillo            # the default
```

A certificate request becomes one trace:

```text
POST /api/v1/certificates                      server span: route, status, request id
  certadillo.enrollment.request                app, profile, protocol, role, renewal, outcome
    certadillo.policy.evaluate                 profile, validity, number of names
    certadillo.sign                            signer (software, pkcs11, vault-transit), object, key reference
    certadillo.audit.record                    action
```

Approvals (`certadillo.approval.decide`), OCSP (`certadillo.ocsp.respond`) and each housekeeping cycle (`certadillo.housekeeping`) have spans too. A policy refusal or a signing failure marks its span as an error with the exception attached.

Incoming `traceparent` headers are honored, so a CI pipeline or cert-manager trace continues into Certadillo, and outbound calls (webhooks, upstream CAs, Vault, ServiceNow) carry `traceparent` onward. Each response has a `traceresponse` header naming its trace. Spans never contain CSRs, keys, tokens or certificate bodies.

