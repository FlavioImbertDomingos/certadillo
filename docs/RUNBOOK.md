# Runbook

Each alert links here by anchor. Every section says what the alert means, how to check it, and what to do. For certificate and CA alerts, `certadillo triage <fingerprint>` also writes up what depends on the certificate, who acts, by when, and drafts of the change (see [triage write-ups](guide/13-alerting-observability.md#triage-write-ups)).

## CertificateExpired

A certificate in inventory is past notAfter and has not been revoked or replaced. If it was discovered on the network (`source=discovered`, `location` set), clients connecting to that endpoint are failing now.

1. Open the certificate: `GET /api/v1/certificates?status=active&expiring_within_days=0`.
2. If `location` is set, confirm it is still served: `openssl s_client -connect <location> -servername <name> </dev/null | openssl x509 -noout -enddate`.
3. Owned certificate: renew through the app's automation (`certadillo cert renew-if-due --force`, the Ansible role, or ACME). Unowned certificate: find the owner (see UnmanagedCertificate) and issue a replacement.
4. Once replaced, the alert resolves: renewal marks the old certificate superseded, and a rescan that finds a new certificate at the same endpoint retires the old discovered one.
5. Open a problem ticket: an expired certificate in production means renewal automation failed or never existed.

## CertificateExpiringSoon

The certificate is inside its renewal window (warning) or close to expiry (critical). Thresholds scale with lifetime; see the architecture doc.

- Warning: automation should have renewed by now. Check the client's renewal job (systemd timer, cron, cert-manager `Certificate` status, certbot logs).
- Critical: renew by hand now, then fix automation. The alert resolves when the replacement is issued.

## WeakCryptography

A discovered or imported certificate uses RSA below 2048 bits or a SHA-1/MD5 signature. Replace it with a P-256/P-384 or RSA-3072 certificate from the platform and onboard its owner.

## UnmanagedCertificate

Discovery found a certificate with no owning app. Assign it: `POST /api/v1/certificates/{id}/assign {"app_id": N}`, or onboard the team first. Owned certificates route alerts to the team's webhook.

## CAExpiring

A CA certificate expires within a year (critical within 180 days). Leaf certificates cannot outlive their issuer, so issuance lengths start shrinking.

The alert says who acts, in its text and in two labels: `action` is `automatic` or `person`, and `owner` names the person or team (`unassigned` when nobody is named; set one with `certadillo ca set-owner CA OWNER` or `PUT /api/v1/cas/{name}/owner`).

- `automatic`, severity info: an issuing CA whose approve-ahead rollover is on track (see [CA rollover](guide/15-administration.md#ca-rollover)). The text says when the successor is asked for, or that it is ready and the date it takes over. Nothing to do.
- `person`: a root, an issuing CA with rollover off, or a rollover waiting for approvers or for a ceremony. Follow CARolloverAwaitingApproval or CARolloverDue below; for the root, the root key ceremony.

`certadillo ca rollover` shows every issuing CA's dates, state and owner.

For a root (`kind: root`) the alert starts three years ahead, because the new root has to reach trust stores, apps and devices before the old one expires. Start a [root rollover](guide/15-administration.md#root-rollover) (`certadillo ca root-rollover`, or the offline ceremony and `ca import-root`), send the new root to every team that manages a trust store, and, if the new root is on standby, activate it once they have it (`certadillo ca root-activate OLD`). The alert's text says which step is next.

## CARolloverAwaitingApproval

Housekeeping asked for the successor of an issuing CA (at half its life) and the request still lacks approvers. It needs two different approvers; the alert gives the approval ID and how many are missing. Warning at first, critical once the switch date is within the margin (`CERTADILLO_CA_ROLLOVER_MARGIN_DAYS`, default 14).

1. Two approvers review `GET /api/v1/approvals/{id}`: the name, parent, key algorithm and lifetime copy the current CA.
2. Each approves it (`POST /api/v1/approvals/{id}/approve`). The first approval is recorded as `approval.partial`; the second creates the successor as a standby CA. It signs nothing until its switch date.
3. If the request is wrong, reject it; housekeeping asks again with the next name.

## CARolloverDue

The successor of an issuing CA is due and Certadillo cannot create it by itself: the parent is an offline root, or `CERTADILLO_CA_ROLLOVER=ceremony` (the application's credentials cannot sign with the parent, as with a Vault-held root). The alert names the owner and the command.

1. Book the ceremony with the operator and a witness.
2. Online parent: `certadillo ca create-issuing --name NEW --parent PARENT --standby --successor-of OLD --operator NAME --witness NAME`, with the short-lived ceremony token.
3. Offline root: `certadillo ca offline-csr --name NEW`, sign it at the offline root, then `certadillo ca import-issuing --name NEW ... --standby --successor-of OLD`.
4. The alert clears once the standby successor exists; it takes over on the date `certadillo ca rollover` shows.

## CRLStale

The CRL for an issuing CA has not been re-signed for too long (built-in evaluator: twice `CERTADILLO_CRL_INTERVAL_HOURS`; Prometheus rule: 24 hours). Relying parties that hard-fail on CRL expiry will start rejecting certificates when the published CRL's nextUpdate passes (24 hours by default).

1. Check the housekeeping loop in the logs (`housekeeping failed`).
2. Publish by hand: `certadillo alerts run`. (`GET /pki/crl/<ca>.crl` serves the cached CRL and only re-signs once it is past nextUpdate.)
3. If signing fails, check the HSM session and PIN (see SigningLatencyHigh).

For an offline root the message says so: its CRL can only be signed at the offline ceremony. Sign a new one (`certadillo offline-root crl`) and publish it with `certadillo ca import-crl` or `POST /api/v1/cas/root-ca/crl`. The alert starts 30 days before nextUpdate so there is time to book the ceremony. See [offline root ceremony](guide/26-offline-root.md).

## IssuanceTruncated

Every valid issuing CA expires sooner than the longest-lived profile allows, so new certificates come out shorter than requested: a certificate cannot outlive the CA that signs it. With a 90-day profile this starts 90 days before the CA expires, and on the CA's last day nothing can be issued. Prometheus raises the same alert from `certadillo_issuance_truncated_total`. The audit event of each shortened certificate carries `truncated_from_days`.

With approve-ahead rollover on (the default) this should not happen: the successor takes over before the window opens. If it fires, the rollover is stuck; the alert's `owner` label says who to call, and `certadillo ca rollover` says where it stopped.

1. Create a successor issuing CA through dual control: `POST /api/v1/cas {"name": "issuing-ca-2"}`, approved by a second person (or `certadillo ca create-issuing`, or `ca offline-csr` and `ca import-issuing` under an offline root). If a standby successor already exists, switch to it now: `POST /api/v1/cas/{old}/switch`.
2. New certificates use the newest valid issuing CA that outlives the requested validity, so the alert clears once the successor exists. Nothing else to switch.
3. If a policy folder pins `issuing_ca` to the old CA, point it at the successor; the alert names the folder.
4. Move existing certificates early with a renewal campaign on the old CA if you want them off it before it expires.

## NoValidIssuingCA

No issuing CA is valid now: every one has expired, or the only one is not valid yet. The local CA cannot issue or renew anything; requests get HTTP 503 with `"error": "ca_unavailable"`. `PinnedIssuingCAUnusable` is the same situation for the apps of one policy folder pinned to an expired CA.

1. Create a successor issuing CA as for IssuanceTruncated. If the root itself has expired, run the root key ceremony first.
2. For `PinnedIssuingCAUnusable`, change the folder's `issuing_ca` to a valid CA, or remove the pin so its apps use the default.
3. Certificates already issued under the expired CA stopped validating when it expired. Start a renewal campaign for them, payments and other critical paths first, so they renew under the successor.

Certadillo never signs with an expired CA, so this is an outage of new issuance, not a stream of broken certificates.

## UpstreamCAExpiring

A CA certificate that Certadillo does not hold expires within a year (critical within 180 days): one in the chain an upstream issuer returned (Vault or OpenBao PKI, an ACME CA, DigiCert, AWS Private CA, EJBCA), or a CA certificate found by discovery or import. Certificates that chain to it stop validating when it expires, however long they have left themselves. The alert gives the number of active certificates and the teams that depend on it.

Certadillo cannot renew these, so the alert always needs a person. Its `owner` label comes from `owner:` on the issuer in policies.yaml (`unassigned`, and a line in the text, when the issuer has none, or when the CA was found by discovery).

1. Renew or replace the CA where it lives. For Vault or OpenBao, generate a new intermediate for the PKI mount, have it signed by its parent, and set it as the mount's default issuer; certificates issued after that carry the new chain.
2. Re-issue the certificates that chain to the old one before it expires: a renewal campaign selects them, and ACME clients follow ARI.
3. The alert clears when no active certificate chains to the expiring CA any more, or the CA has a later expiry.

## SelfDependency

Certadillo's own access chains to one of its own CAs: a CA bundle it trusts for Vault, the audit sink or the database holds a Certadillo CA, a credential file in `CERTADILLO_SELF_DEPENDENCY_FILES` was issued by one, or a peer it relies on (Vault, the IdP, an audit sink, its own `BASE_URL`) presents a certificate from one. If that CA expires, Certadillo may be unable to log in or connect, and so unable to renew what broke. Warning; critical when the CA expires within 90 days. See [renewal paths that depend on themselves](guide/30-self-dependency.md).

1. Read the `source` label: the setting, file or URL where the dependency is.
2. Replace that credential or certificate with one from a CA outside Certadillo (or from a separate root Certadillo does not issue under). For Vault Agent, prefer AppRole or a cloud identity to the `cert` auth method.
3. If it cannot be replaced, set up a break-glass path that does not use it, name the CA's owner (`certadillo ca set-owner`), and check its rollover is on track (`certadillo ca rollover`).

## CustodianLeft

Someone who holds a break-glass secret (an HSM PIN or partition, the offline-root passphrase, Vault or OpenBao unseal or recovery shares) has left: the IdP or HR leaver workflow reported them through `POST /api/v1/custodians/leavers`, or their Certadillo login was deactivated. They may still know or hold their share. See [break-glass custodians](guide/31-break-glass.md).

1. Re-split the secret this week without them: a new PIN or PED key set, a new passphrase, a rekey of the Vault or OpenBao shares (`bao operator rekey`, or `-target=recovery`).
2. Register the new holders (`certadillo break-glass add-custodian`).
3. Take the leaver off the register (`certadillo break-glass remove-custodian NAME ID`); the alert clears.

## BreakGlassQuorumAtRisk

The holders who can still be called are too few: critical when fewer than the threshold (the secret cannot be unlocked by them), warning when exactly the threshold (no spare). Add holders and re-split now; for a critical one, also check whether a recovery path that does not need this secret exists, and whether it still works.

## EmergencyUnlockDrillDue

No passed emergency-unlock drill for a year (or none in the month after the secret was registered). Book a drill with at least the threshold of current holders, unlock for real against a test target, and record it with `certadillo break-glass drill NAME --participant ... --outcome passed`. Record a failed drill too, with what went wrong, and fix it before trying again.

## AuditChainBroken

`/api/v1/audit/verify` reports a hash mismatch: a row in `audit_events` was modified or deleted outside the application. Treat it as a security incident.

1. Do not fix the table. Snapshot the database and preserve logs.
2. Compare with the copy shipped to the SIEM to find the altered event (`broken_at` gives the first bad ID).
3. Rotate all API keys and database credentials; review database access logs.

## ApprovalPending

A maker-checker request has waited more than 24 hours. Ping the approver group; stale approvals block production onboarding and code signing.

## IssuanceErrorsHigh

More than a quarter of requests are rejected by policy over 15 minutes. Usually one client is misconfigured (wrong SAN, reused key, wrong profile). Break down `certadillo_policy_violations_total` by rule and check the `certificate.rejected` audit events for the app name.

## SigningLatencyHigh

p95 signing time is above 500 ms. For `signer="pkcs11"`, look at HSM partition load, network latency to the HSM, and session limits. Certadillo keeps one logged-in session open per replica and serializes calls to the PKCS#11 library; a burst of signatures queues behind it. Add replicas for more signing throughput.

## CertadilloDown

Prometheus cannot scrape the service. OCSP, CRL downloads and enrollment are down. Relying parties with soft-fail OCSP keep working; hard-fail clients do not. Restart the container, check database connectivity and `readyz`.

## NoHousekeepingLeader

No replica has held the housekeeping lease for 20 minutes, so CRLs are not being re-signed, alerts are not evaluated and push renewals do not run. `GET /api/v1/leaders` shows the last holder and when its lease expired. Usually every replica is failing to reach the database (check `readyz`); a lease left by a crashed replica expires on its own after `CERTADILLO_LEADER_LEASE_CYCLES` cycles. To force a cycle now, `POST /api/v1/alerts/evaluate` runs housekeeping on the replica that receives it.

## RateLimited

A principal reached its request limit, or an app its issuance limit. Check the audit log for that app or principal: a burst of `certificate.issue` events from one app that nobody planned is how a stolen app credential looks, so rotate the credential (`POST /api/v1/apps/{id}/credentials`) and revoke what it issued. A planned mass renewal (a campaign, an agility drill) can hit the issuance limit legitimately; raise `CERTADILLO_ISSUANCE_LIMIT` for its duration.

## EgressDenied

Something tried to call a host outside `CERTADILLO_EGRESS_ALLOW`. The `purpose` label says what: `notifications` usually means a team webhook URL was set to an unexpected host (check `GET /api/v1/teams`), `discovery` or `provisioning` a source or target. Add the host if it is legitimate; otherwise find who configured it in the audit log.

## NotificationFailures

An alert channel is rejecting deliveries. Check the webhook URL, Jira token or ServiceNow credentials. Alerts are still visible in the console and in Alertmanager.

## Root key ceremony

Run with at least two custodians and an auditor, on an offline machine with the root HSM attached. Record the whole ceremony.

1. Initialise the HSM partition; custodians set their PED keys or smart cards (M of N).
2. Generate the root key on the HSM, non-extractable.
3. Create the self-signed root (P-384, 20 years, pathlen 1). Record its SHA-256 fingerprint in the ceremony log.
4. Import the issuing CA CSR produced on the online HSM, sign it (5 years, pathlen 0), export the certificate.
5. Sign an initial root CRL (30 days) and schedule the next CRL ceremony before it expires.
6. Store the root HSM and backups in separate safes.

To replace a root, run the same ceremony for the new root with a different name and path length 2, cross-sign it with the old root and the old root with it, and publish both with `certadillo ca import-root`. See [root rollover](guide/15-administration.md#root-rollover).

## RenewalCampaignOverdue

A renewal campaign passed its deadline with certificates that were not replaced. The alert names the teams.

1. `GET /api/v1/renewal-campaigns/{id}` lists the remaining certificates with app, team, protocol and expiry.
2. Ask each team why their client did not renew. Usual causes: the client does not check ARI (renew by hand or with `certadillo cert renew-if-due`), it has not checked yet (`Retry-After` up to 6 hours plus its own schedule), or its renewals fail policy (look for `certificate.rejected` in the audit trail).
3. Decide with the incident owner: extend by starting a new campaign for the remainder with a later deadline, or accept the outage risk and request the cutoff with `revoke-remaining` (a second person approves it).

## AdcsTemplateVulnerable

The last AD CS template audit found a critical or high misconfiguration (an ESC finding). This is a weakness in the Microsoft CA, not in Certadillo.

1. `GET /api/v1/adcs/findings` lists the current run: the object (template or CA), the ESC id, who can reach it and a remark. See [Windows and AD CS](guide/20-windows-adcs.md) for what each ESC means.
2. Take it to the AD CS owners. Typical fixes: remove enrollee-supplied-subject or restrict enrollment rights (ESC1/ESC15), remove the Any Purpose or enrollment-agent EKU or gate it behind approval (ESC2/ESC3), tighten the template ACL (ESC4), clear EDITF_ATTRIBUTESUBJECTALTNAME2 (ESC6), disable HTTP web enrollment or require channel binding (ESC8), stop the CA omitting the SID extension (ESC16).
3. Re-run the audit (`certadillo adcs audit` or the import endpoint). The alert clears when the finding is gone from the latest run.
4. If a finding is accepted as a known risk, record the decision; the alert re-fires each run until the template is changed.

## AdcsGatewayJobStuck

An AD CS gateway job has been pending or claimed for more than an hour, so a request, revocation or inventory is not reaching the Microsoft CA.

1. `GET /api/v1/adcs/gateway/jobs?status=pending` (and `?status=claimed`) shows the backlog and job types.
2. Check the gateway worker: the scheduled task on the domain-joined host, its network path to the CA, and that its account may still enroll the template (issue), has Certificate Manager rights (revoke) or database read (inventory).
3. A job stuck in `claimed` means a worker took it and did not report back; look for the error in the worker's log. Once fixed, the next run picks up pending work; a permanently failed job can be completed with an `error` so it stops alerting.

## ProvisioningFailed

A push to a target failed. The alert names the installation and target, and the
last error says which step broke.

1. `GET /api/v1/installations/<id>` shows the recent runs with their steps.
2. Host key mismatch: the server was rebuilt or something is in the middle. Check the host key out of band before changing the pinned value on the target.
3. Credential errors (`environment variable ... is not set`, Vault read failed): fix the reference on the Certadillo side; nothing reached the target.
4. "does not serve the new certificate": the files or objects are on the target but the service did not pick them up. Check the reload command or the profile, then `POST /api/v1/installations/<id>/provision`.
5. An undelivered certificate is revoked automatically and shows up in the run's steps; the certificate already on the target stays active until a later run replaces it.

Retries back off from 5 minutes to 24 hours. The alert turns critical after three failures in a row.

## PrivateKeyExposed

A host agent found a private key file every user on the host can read.

1. Fix the permissions on the host (`chmod 600`, owned by the service account) and check who else has logged in to that host.
2. If anyone outside the service team could have read it, treat the key as compromised: revoke with reason `key_compromise` and reissue with a new key.
3. The next agent report closes the finding.

## UnknownPublicCertificate

Certificate Transparency shows a publicly trusted certificate for one of your zones that Certadillo did not issue and does not know.

1. Look at the issuer and names in the alert. A team buying certificates outside the platform is the usual cause: onboard the app and move the name to Certadillo.
2. If nobody in the bank requested it, treat it as a security incident: contact the issuing CA to have it revoked, and check the DNS and domain validation records for the name.
3. Expected ones (an agency-run site) are acknowledged with a reason, which keeps the record and stops the alert.

## DiscoverySourceFailing

The last run of a configured discovery source failed. The error names the source and what broke: an expired token behind `token_ref`, missing permissions, or the service unreachable. `GET /api/v1/discovery/sources` shows the last run; `POST /api/v1/discovery/sources/{name}/run` retries.

## AuditShippingFailing

Audit events are not reaching a configured sink. The message names the sink and the last error. See [audit shipping](guide/25-audit-shipping.md).

Warning: the sink is unreachable or refusing (TLS trust, expired HEC token, S3 permissions, collector returning 5xx), or the oldest unsent event is more than 15 minutes old. Events are not lost: the cursor stays where it was and the next pass resends from there.

1. `GET /api/v1/audit/shipping` shows how far behind each sink is and its last error.
2. Fix the cause (renew the token behind `CERTADILLO_AUDIT_SHIP_TOKEN_REF`, the CA in `CERTADILLO_AUDIT_SHIP_CACERT`, the bucket policy), then run `certadillo audit ship` and check `behind` drops to 0.

Critical with "chain break" in the message: the database no longer continues the chain that was already shipped, so shipped history was rewritten in the database. Shipping to that sink has stopped on purpose. Treat it as an incident:

1. Snapshot the database before anything else.
2. The shipped copy is the reference. Export it (SIEM search, S3 objects) and run `certadillo audit verify-export <file> --public-key <key>` to confirm it is intact.
3. Compare it with `GET /api/v1/audit` from the event after the one named in the message to see what was changed.
4. Find how it happened as for `AuditAnchorMismatch` below, and run `certadillo db harden`.
5. Shipping resumes only after the database history matches what was shipped again (restore from backup) or the sink's cursor is reset deliberately by an admin in SQL, which itself shows up in the next shipped record.

## SshKeyWeak

A DSA key, or an RSA key below `CERTADILLO_SSH_RSA_MIN_BITS`, can log in to the host named in the alert. Find its owner (`GET /api/v1/ssh-keys?host=...`, the comment often names the person or system), have them switch to an Ed25519 key or, better, an SSH certificate, then remove the line. The next agent report closes the finding.

## SshKeyShared

The same key opens more than one account or host, so nobody can tell from the logs who used it and removing it breaks several things at once. Find the owner, give each use its own key or a certificate with the right principals, and remove the shared lines one at a time.

## SshRootKeyUnrestricted

A key logs in as root from any address. Add a `from="..."` restriction for the jump hosts or automation that need it, or move the access to a named account with sudo. If nobody claims the key, remove it after checking the sshd logs for recent use.

## SshKeyOrphaned

A key in `/etc/ssh/authorized_keys/` belongs to an account that no longer exists on the host, typically left behind when someone left. Remove the file. If the account was recreated with the same name, the key would grant access again, which is why this is a warning.

## SshKeyRotationDue

An authorized_keys file has not changed in over `CERTADILLO_SSH_KEY_MAX_AGE_DAYS`. Confirm the key is still needed and owned (`PUT /api/v1/ssh-keys/{id}/owner`), rotate it, or acknowledge the finding with the reason it stays.

## IntegritySealBroken

A principal, approval or certificate row was changed outside Certadillo (in SQL, not through the application), or a certificate the audit trail records as revoked is back to "active". Treat it as a security incident: someone had write access to the database.

1. `certadillo integrity check` (or `GET /api/v1/integrity`) lists every affected row and what is wrong with it.
2. The system has already failed closed: a tampered principal cannot log in, a tampered approval cannot be decided, and a tampered certificate is reported as revoked by OCSP and the CRL.
3. Find how the write happened: database logs, who holds DB credentials, recent restores. Rotate the database credentials.
4. Compare the row with the audit trail (`GET /api/v1/audit?limit=...`) and with the last good backup to see what was changed.
5. Fix through the application, never in SQL: deactivate a planted principal, reject a planted approval, revoke and reissue an affected certificate. A row edited in SQL stays broken on purpose, and a later application write does not reseal it.
6. If the seal key itself changed (a new `CERTADILLO_SEAL_KEY` or `CERTADILLO_KEY_PASSPHRASE` without rotation), every row fails at once; set the old value as `CERTADILLO_SEAL_KEY_PREVIOUS` and run `certadillo integrity reseal`.

## AuditAnchorMismatch

The audit history no longer contains the chain heads saved off the host. The chain may still verify on its own: someone who can rewrite the table can recompute every hash, and the anchors are what catch that.

1. `certadillo audit verify --anchors <anchor file>` names the first anchored event that no longer matches.
2. Treat it as an incident: someone with database owner rights rewrote history. Preserve the database as it is (snapshot) before anything else.
3. Your SIEM or WORM copy of the audit events is the reference. Compare from the first mismatching event on.
4. Afterwards, run `certadillo db harden` so the application's own credential cannot drop the audit triggers, and keep the owner credential out of the application host.

## PrivilegedPrincipalCreated

A new admin, approver or gateway credential was created in the last 24 hours. Planting a privileged credential is often the first thing an intruder does after getting in.

1. The alert names who created it. Confirm with that person and the change record that it was expected.
2. If it was not: `POST /api/v1/principals/{name}/deactivate`, then treat the creator's credential as compromised and rotate it.
3. The alert clears by itself 24 hours after creation.

## CAKeyUnhealthy

A CA key held outside the process (Vault Transit or an HSM) cannot sign, or its protection was weakened. Issuance and CRL signing for that CA fail closed until it is fixed.

1. `certadillo ca keys` (or `GET /api/v1/cas/keys`) shows each CA's key, its backend and the problem.
2. "returned 403": the application's Vault token expired or was revoked. Check Vault Agent on the host (`/run/certadillo/vault-token` should be fresh) and the AppRole's secret ID.
3. "unreachable": network or Vault outage. Certificates already issued keep working; OCSP answers keep flowing (the OCSP responder key is local). CRLs stop being re-signed, so `CRLStale` follows if it lasts.
4. "made exportable" or "deletion is allowed": someone with Vault admin rights changed the key's configuration. Treat it as a security incident. Find who in Vault's audit log. Treat the key as possibly copied: create a new issuing CA in a ceremony, move certificates with a renewal campaign, and revoke the old CA.
5. "does not match CA ... certificate" or "version ... is no longer in Vault": the key was replaced or trimmed. Nothing can be signed for that CA until the original key version is back. Same incident path as above.

## Mass revocation after a key compromise

Revoking first takes every affected service down until someone installs a new certificate. When time allows, replace first and revoke second:

1. **Scope it.** All certificates of an app, a profile, a CA, a key type, or a list of serials. Try the criteria with a short campaign on a test app first if unsure.
2. **Start a renewal campaign** with those criteria (`POST /api/v1/renewal-campaigns`), a deadline, an `explanation_url` for the teams, and `revocation_reason: key_compromise`. For a confirmed compromise use `"immediate": true` so ACME clients renew on their next check. See [Renewal campaigns](guide/19-renewal-campaigns.md).
3. **Tell the owners.** The campaign status lists teams per certificate; non-ACME clients need their owners to renew (EST re-enroll, SCEP RenewalReq, CMP kur, REST renew, or the CLI/Ansible, which follow the ARI window).
4. **Revoke as replacements land.** `revoke-replaced` revokes every certificate that already has a successor; run it as often as you like. OCSP answers at once and the CRL is re-signed on every call.
5. **Cut off at the deadline.** `revoke-remaining` needs a second person. `RenewalCampaignOverdue` fires until the campaign is done or closed.
6. **If an issuing CA key is compromised:** stop issuance from it, stand up a new issuing CA (dual control), run the campaign with `"ca": "<old CA>"` so everything is reissued from the new one, then revoke the old CA at the root (ceremony). Budget for this in advance; it is why leaf lifetimes are short.

When there is no time at all (a key is being used by an attacker right now), revoke immediately with `reason=key_compromise` (no change ticket needed) and accept the outage; start the campaign in parallel so the owners have a clear list.
