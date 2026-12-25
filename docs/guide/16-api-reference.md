# API reference

Generated from the OpenAPI schema by `scripts/gen_api_reference.py`. A running server also serves interactive docs at `/docs` and the raw schema at `/openapi.json`.

Authenticate with `X-API-Key: <key>` or `Authorization: Bearer <key>`. Errors are JSON: `401` bad key, `403` wrong role or another app's resource, `404` not found, `422` policy violation (with a `violations` list), `400` bad input.

| Method | Path | Who may call | Purpose |
| --- | --- | --- | --- |
| `GET` | `/api/v1/me` | any authenticated | who the key belongs to |
| `POST` | `/api/v1/principals` | admin | create a principal; returns its key once |
| `POST` | `/api/v1/principals/{name}/deactivate` | admin | disable a principal's key |
| `GET` | `/api/v1/profiles` | any authenticated | certificate profiles and their limits |
| `GET` | `/api/v1/teams` | admin, operator, approver, auditor | list teams |
| `POST` | `/api/v1/teams` | admin, operator | create a team |
| `GET` | `/api/v1/apps` | admin, operator, approver, auditor | list apps |
| `POST` | `/api/v1/apps` | admin, operator | onboard an app; prod apps return an approval_id |
| `GET` | `/api/v1/apps/{app_id}` | admin, operator, approver, auditor; app (own) | one app |
| `POST` | `/api/v1/apps/{app_id}/credentials` | admin, operator | mint an app API key (REST, EST) |
| `POST` | `/api/v1/apps/{app_id}/acme-eab` | admin, operator | mint a single-use ACME EAB credential |
| `POST` | `/api/v1/apps/{app_id}/scep-challenge` | admin, operator | mint a one-time SCEP challenge (`ttl_minutes`) |
| `PUT` | `/api/v1/apps/{app_id}/options` | admin, operator | per-app protocol settings (`scep_validation`) |
| `POST` | `/api/v1/apps/{app_id}/est-trust-anchors` | admin, operator | register a manufacturer (IDevID) CA; prod apps return an approval_id |
| `GET` | `/api/v1/apps/{app_id}/est-trust-anchors` | admin, operator, approver, auditor | list the app's manufacturer CAs |
| `POST` | `/api/v1/apps/{app_id}/cmp-secret` | admin, operator | mint a one-time CMP reference and secret (`ttl_minutes`) |
| `GET` | `/api/v1/approvals` | admin, operator, approver, auditor; app (own) | list approvals (`status=pending`) |
| `POST` | `/api/v1/approvals/{approval_id}/approve` | approver | approve; runs the action |
| `POST` | `/api/v1/approvals/{approval_id}/reject` | approver | reject |
| `POST` | `/api/v1/integrations/servicenow/onboarding` | admin, operator | onboard an app from an approved ServiceNow catalog request (RITM) |
| `GET` | `/api/v1/integrations/servicenow/requests` | admin, operator, approver, auditor | requests from ServiceNow, their status and undelivered work notes |
| `POST` | `/api/v1/certificates` | app; admin, operator with app_id | request a certificate from a CSR |
| `GET` | `/api/v1/certificates` | any authenticated (apps see their own) | list: `status`, `source`, `app_id`, `expiring_within_days`, `renewal_due`, `limit` |
| `GET` | `/api/v1/certificates/{cert_id}` | any authenticated (apps see their own) | one certificate with PEM and `chain_pem` (the CAs above it) |
| `POST` | `/api/v1/policy/check` | admin, operator, approver, auditor; app (own) | dry run: the policy decision for a CSR from an app, without issuing or recording anything |
| `POST` | `/api/v1/certificates/{cert_id}/renew` | app (own); admin, operator | renew with a new CSR |
| `POST` | `/api/v1/certificates/{cert_id}/revoke` | app (own); admin, operator | revoke (`reason`, `change_ref`) |
| `POST` | `/api/v1/certificates/{cert_id}/assign` | admin, operator | give a found certificate an owning app |
| `GET` | `/api/v1/certificates/{cert_id}/renewal-info` | any authenticated (apps see their own) | ARI window and CertID; `renew_now` |
| `GET` | `/api/v1/renewal-campaigns` | admin, operator, approver, auditor | list campaigns with counts |
| `POST` | `/api/v1/renewal-campaigns` | admin, operator | start a renewal campaign (`criteria`, `renew_within_hours`, `immediate`) |
| `GET` | `/api/v1/renewal-campaigns/{campaign_id}` | admin, operator, approver, auditor | campaign status by certificate and team |
| `POST` | `/api/v1/renewal-campaigns/{campaign_id}/revoke-replaced` | admin, operator | revoke certificates that have a successor |
| `POST` | `/api/v1/renewal-campaigns/{campaign_id}/revoke-remaining` | admin, operator | request the cutoff for the rest (dual control) |
| `GET` | `/api/v1/agility-drills` | admin, operator, approver, auditor | list drills with progress and time to 50/90/99/100% |
| `POST` | `/api/v1/agility-drills` | admin, operator | start a crypto-agility drill (`target_ca`, `source_cas`, `renew_within_hours`) |
| `GET` | `/api/v1/agility-drills/{drill_id}` | admin, operator, approver, auditor | drill status by certificate, with blocked apps |
| `POST` | `/api/v1/agility-drills/{drill_id}/close` | admin, operator | close a drill, keep its numbers, close its campaign |
| `POST` | `/api/v1/renewal-campaigns/{campaign_id}/close` | admin, operator | close a campaign; its windows stop applying |
| `POST` | `/api/v1/adcs/audit/import` | admin, operator | audit an Export-CertadilloAdcsTemplates document |
| `POST` | `/api/v1/adcs/audit/ldap` | admin, operator | audit the live directory over LDAP (CERTADILLO_ADCS_LDAP_*) |
| `GET` | `/api/v1/adcs/findings` | admin, operator, approver, auditor | findings of the most recent AD CS audit run |
| `POST` | `/api/v1/adcs/gateway/jobs/claim` | admin, gateway | a gateway worker claims pending jobs |
| `POST` | `/api/v1/adcs/gateway/jobs/{job_id}/complete` | admin, gateway | report a job's result (certificate, revoke, inventory, or error) |
| `GET` | `/api/v1/adcs/gateway/jobs/{job_id}` | admin, operator, approver, auditor; app (own) | poll one gateway job |
| `GET` | `/api/v1/adcs/gateway/jobs` | admin, operator, gateway, auditor | list gateway jobs (`status`) |
| `POST` | `/api/v1/adcs/inventory` | admin, operator | queue an AD CS CA database inventory job |
| `GET` | `/api/v1/ssh/ca` | public | SSH CA public key for TrustedUserCAKeys |
| `POST` | `/api/v1/ssh/certificates` | app, admin, operator | issue an SSH user or host certificate |
| `POST` | `/api/v1/discovery/scan` | admin, operator | scan TLS endpoints into the inventory |
| `POST` | `/api/v1/inventory/import` | admin, operator | import PEM certificates |
| `GET` | `/api/v1/cas` | admin, operator, approver, auditor | list CAs |
| `POST` | `/api/v1/cas` | admin | request a subordinate CA (dual control; `alg` may be ml-dsa-65 or ml-dsa-87) |
| `POST` | `/api/v1/cas/{name}/crl` | admin | publish a CRL signed in the offline ceremony for an offline root |
| `GET` | `/api/v1/issuers` | admin, operator, approver, auditor | every CA that can sign: local CAs, AD CS, Vault PKI, upstream issuers; routing and counts, no credentials |
| `GET` | `/api/v1/cas/rollover` | admin, operator, approver, auditor | each issuing CA's rollover dates, state and who acts |
| `PUT` | `/api/v1/cas/{name}/owner` | admin | name who acts when the CA needs a person (`{"owner": "..."}`) |
| `POST` | `/api/v1/cas/{name}/switch` | admin | switch to the standby successor of the CA now; for a root, activate its successor root |
| `GET` | `/pki/ca/{name}/cross.crt`, `.pem` | public | a successor root signed by the root it replaces |
| `GET` | `/pki/ca/{name}/link.crt`, `.pem` | public | a replaced root signed by its successor |
| `GET` | `/api/v1/certificates/{id}/owner-candidates` | admin, operator, approver, auditor | who an unmanaged certificate probably belongs to, with evidence (`dns=true`, `cmdb=true`) |
| `GET` | `/api/v1/alerts/{fingerprint}/triage` | admin, operator, approver, auditor | what depends on the alert, who acts, by when, drafts of the change |
| `POST` | `/api/v1/alerts/{fingerprint}/triage/post` | admin, operator | post the write-up to a configured `slack`, `jira` or `servicenow` channel |
| `GET` | `/api/v1/evidence/schema` | admin, operator, approver, auditor, assistant | the sources and filters an evidence query accepts |
| `POST` | `/api/v1/evidence/query` | admin, operator, approver, auditor, assistant | certificates or audit events by filters; every row cites its record |
| `POST` | `/api/v1/evidence/ask` | admin, operator, approver, auditor | a plain-words question, when a model is configured; 503 otherwise |
| `GET` | `/api/v1/reports/pci-evidence` | admin, operator, approver, auditor, assistant | a draft PCI DSS 4.2.1.1 evidence pack (`days`, `format=json` or `markdown`) |
| `POST` | `/api/v1/proposals` | assistant | up to five proposals; each becomes an approval request a person decides |
| `GET` | `/api/v1/break-glass` | admin, approver, auditor | break-glass secrets: holders, quorum, last drill (never the secrets) |
| `POST` | `/api/v1/break-glass` | admin | register a break-glass secret |
| `POST` | `/api/v1/break-glass/{name}/custodians` | admin | add a holder |
| `DELETE` | `/api/v1/break-glass/{name}/custodians/{id}` | admin | remove a holder after a re-split |
| `POST` | `/api/v1/custodians/leavers` | admin | for the IdP or HR leaver workflow: mark people who left |
| `POST` | `/api/v1/break-glass/{name}/drills` | admin, approver | record an emergency-unlock drill |
| `GET` | `/api/v1/cas/keys` | admin, operator, auditor | where each CA key lives and whether it is reachable and intact (live check for Vault keys) |
| `GET` | `/api/v1/alerts` | admin, operator, approver, auditor | open alerts (`include_resolved`) |
| `GET` | `/api/v1/leaders` | admin, operator, auditor | which replica holds each background task's lease |
| `POST` | `/api/v1/alerts/evaluate` | admin, operator | publish due CRLs and evaluate alerts now |
| `GET` | `/api/v1/audit` | admin, operator, approver, auditor | audit events, newest first (`limit`, `action` prefix, `actor`, `target`, `since`) |
| `GET` | `/api/v1/audit/verify` | admin, operator, approver, auditor | verify the audit hash chain |
| `GET` | `/api/v1/audit/head` | admin, auditor | the current chain head as a signed anchor, for an external monitor |
| `POST` | `/api/v1/audit/anchor` | admin | send the chain head to the configured anchor file or URL now |
| `GET` | `/api/v1/integrity` | admin, operator, auditor | rows whose integrity seal fails, and certificates whose revocation was rolled back |
| `GET` | `/api/v1/reports/summary` | admin, operator, approver, auditor | dashboard summary |
| `GET` | `/api/v1/reports/crypto` | admin, operator, approver, auditor | crypto agility and PQC readiness |
| `GET` | `/api/v1/reports/cbom` | admin, operator, approver, auditor | CycloneDX 1.6 cryptography BOM |
| `GET` | `/api/v1/reports/pci-inventory` | admin, operator, approver, auditor | PCI DSS v4.0 4.2.1.1 inventory (`format=csv`) |
| `GET` | `/pki/ca/{name}.crt` | public | CA certificate, DER |
| `GET` | `/pki/ca/{name}.pem` | public | CA certificate, PEM |
| `GET` | `/pki/crl/{name}.crl` | public | current CRL, DER |
| `POST` | `/pki/ocsp` | public | OCSP (RFC 6960), body is the DER request |
| `GET` | `/pki/ocsp/{encoded}` | public | OCSP GET form |
| `GET` | `/pki/spiffe/bundle` | public | SPIFFE trust bundle (JWKS) |
| `GET` | `/.well-known/est/cacerts` | public | EST CA certificates |
| `POST` | `/.well-known/est/simpleenroll` | Basic (app key), IDevID or client certificate | EST enrollment |
| `POST` | `/.well-known/est/simplereenroll` | client certificate or Basic | EST re-enrollment |
| `GET` | `/.well-known/est/csrattrs` | public; per profile with credentials | EST CSR attributes |
| `POST` | `/.well-known/est/serverkeygen` | Basic or client certificate | EST enrollment with a server-generated key |
| `GET` | `/acme/directory` | public | ACME directory |
| `GET` | `/acme/new-nonce` | public | ACME nonce |
| `HEAD` | `/acme/new-nonce` | public | ACME nonce |
| `POST` | `/acme/new-account` | JWS + EAB | register an ACME account |
| `POST` | `/acme/acct/{acct_id}` | JWS (kid) | account: update contact, deactivate |
| `POST` | `/acme/new-order` | JWS (kid) | new order |
| `POST` | `/acme/order/{order_id}` | JWS (kid) | order status |
| `POST` | `/acme/authz/{authz_id}` | JWS (kid) | authorization |
| `POST` | `/acme/chall/{authz_id}` | JWS (kid) | trigger http-01 validation (older URL form) |
| `POST` | `/acme/chall/{authz_id}/{ctype}` | JWS (kid) | trigger http-01 or dns-01 validation |
| `POST` | `/acme/order/{order_id}/finalize` | JWS (kid) | submit the CSR |
| `POST` | `/acme/cert/{cert_id}` | JWS (kid) | download the chain |
| `POST` | `/acme/revoke-cert` | JWS (kid, or jwk of the certificate key) | revoke |
| `POST` | `/acme/key-change` | JWS (kid) wrapping a JWS by the new key | account key rollover |
| `GET` | `/acme/renewal-info/{cert_id}` | public | ARI suggested renewal window (RFC 9773) |
| `GET` | `/scep` | challenge in the CSR | SCEP GetCACaps, GetCACert, PKIOperation (GET form) |
| `POST` | `/scep` | challenge in the CSR, or the current certificate | SCEP PKIOperation |
| `POST` | `/scep/{app_name}` | as /scep, or a webhook-validated challenge | per-app SCEP PKIOperation |
| `GET` | `/scep/{app_name}` | as /scep, or a webhook-validated challenge | per-app SCEP URL |
| `POST` | `/.well-known/cmp/p/{label}` | as /.well-known/cmp, for one app | CMP for a named app |
| `POST` | `/.well-known/cmp` | CMP MAC (one-time secret) or signature | CMP (RFC 9483 lightweight profile) |
| `POST` | `/api/v1/discovery/agent-report` | agent, admin, operator | a host agent's certificates and key file permissions |
| `GET` | `/api/v1/signing/keys` | admin, operator, approver, auditor; app (own) | code-signing keys with their certificates |
| `POST` | `/api/v1/signing/keys` | admin, operator | ask for a code-signing key (always an approval request) |
| `GET` | `/api/v1/signing/keys/{name}/chain` | admin, operator, approver, auditor; app (own) | the key's certificate chain, PEM |
| `POST` | `/api/v1/signing/sign` | app (own key); admin, operator | sign an artifact digest; 202 with an approval id for a release key |
| `GET` | `/api/v1/signing/requests/{request_id}` | admin, operator, approver, auditor; app (own) | a signing request and, once signed, the CMS signature |
| `GET` | `/api/v1/signing/requests` | admin, operator, approver, auditor | recent signing requests (`status`) |
| `POST` | `/tsa` | none (like OCSP) | RFC 3161 time-stamping: timestamp-query in, timestamp-reply out |
| `POST` | `/api/v1/inventory/keycensus` | admin, operator | import a keycensus inventory.json (keys, certificates, linked applications) |
| `GET` | `/api/v1/inventory/external` | admin, operator, auditor | assets imported from keycensus (`kind`, `application`, `certificate_id`, `status`) |
| `GET` | `/api/v1/ssh-keys` | admin, operator, auditor | static SSH keys from host agents (`host`, `account`, `owner`, `owner=none`, `status`) |
| `PUT` | `/api/v1/ssh-keys/{key_id}/owner` | admin, operator | record the owner of a key everywhere it appears |
| `GET` | `/api/v1/audit/shipping` | admin, auditor | per audit sink: events behind, oldest unsent, failures, last error |
| `GET` | `/api/v1/audit/signing-key` | admin, auditor | the Ed25519 public key that verifies shipped audit records |
| `GET` | `/api/v1/discovery/sources` | admin, operator, auditor | configured discovery sources and their last run |
| `POST` | `/api/v1/discovery/sources/{name}/run` | admin, operator | run one discovery source now (502 if it failed) |
| `GET` | `/api/v1/discovery/findings` | admin, operator, auditor | open findings (`status`, `kind`): readable keys, unknown public certificates, untracked certificates from keycensus, SSH key findings |
| `POST` | `/api/v1/discovery/findings/{finding_id}/acknowledge` | admin, operator | acknowledge a finding with a reason |
| `GET` | `/api/v1/folders` | admin, operator, approver, auditor | the policy tree with own and effective settings |
| `POST` | `/api/v1/folders` | admin | create a policy folder (an approval request by default) |
| `GET` | `/api/v1/folders/settings` | any | the folder settings and what each does |
| `PUT` | `/api/v1/folders/{folder_id}/settings` | admin | replace a folder's settings (an approval request by default) |
| `POST` | `/api/v1/apps/{app_id}/move` | admin | move an app to another folder (an approval request by default) |
| `GET` | `/api/v1/apps/{app_id}/policy` | admin, operator, approver, auditor; app (own) | the profile rules and folder rules that apply to an app |
| `GET` | `/api/v1/provisioning/kinds` | any | target kinds this server can push to |
| `GET` | `/api/v1/targets` | admin, operator, auditor | list push targets |
| `POST` | `/api/v1/targets` | admin | add a push target (ssh, kubernetes, f5, aws-acm); credentials by reference only |
| `GET` | `/api/v1/installations` | admin, operator, auditor; app (own) | list installations |
| `POST` | `/api/v1/installations` | admin, operator; app (own) | bind a certificate to a place on a target |
| `GET` | `/api/v1/installations/{inst_id}` | admin, operator, auditor; app (own) | one installation with its recent runs |
| `POST` | `/api/v1/installations/{inst_id}/provision` | admin, operator; app (own) | issue, install and validate now (502 if the run failed) |
