#!/usr/bin/env bash
# Approve changes and handle alerts (approvers and security leads, about 30 minutes).
# Generated from src/certadillo/lab.py; the page is docs/learn/approver.md.
# Run it against a LAB server, never production:
#   export S=http://localhost:8080 ADMIN_KEY=... APPROVER_KEY=...
#   bash docs/learn/scripts/approver.sh     (LAB_AUTO=1 runs it without pauses)
set -euo pipefail
source "$(dirname "$0")/../lab.sh"
cd "${LAB_WORK:-$(mktemp -d)}"
echo "files go to $PWD"

echo "== Before you start (done for you)"
# Create the vault-gw team
api -e 201 POST /api/v1/teams name=vault-gw-team contact_email=vault-gw-sre@lab.example >/dev/null
keep TEAM_ID '.id'
# Onboard the vault-gw app
api -e 201 POST /api/v1/apps team_id:=$TEAM_ID name=vault-gw environment=prod profile=tls-server allowed_domains:='["*.vault.lab.internal"]' data_classification=internal >/dev/null
keep APP_ID '.id'
# Find the vault-gw onboarding request
api GET "/api/v1/approvals?status=pending" >/dev/null
keep APPROVAL_ID '.[0].id'
# Approve vault-gw, as the approver
api -k "$APPROVER_KEY" POST /api/v1/approvals/$APPROVAL_ID/approve comment=lab >/dev/null
# Register a break-glass secret
api -e 201 POST /api/v1/break-glass name=root-hsm-pin kind=hsm_pin threshold:='2' protects=root-ca owner=pki-team >/dev/null
# Add custodian alice
api -e 201 POST /api/v1/break-glass/root-hsm-pin/custodians holder=alice email=alice@lab.example share_label=1/3 >/dev/null
# Add custodian bob
api -e 201 POST /api/v1/break-glass/root-hsm-pin/custodians holder=bob email=bob@lab.example share_label=2/3 >/dev/null
# Add custodian carol
api -e 201 POST /api/v1/break-glass/root-hsm-pin/custodians holder=carol email=carol@lab.example share_label=3/3 >/dev/null
# Bring in a certificate that is about to expire
# stands in for a certificate found on a server, issued 30 days ago
certadillo lab cert --cn old.vault.lab.internal --days-left 3 --out expiring.pem
# Import it
api POST /api/v1/inventory/import pem=@expiring.pem location=10.20.0.30:443 app_id:=$APP_ID >/dev/null
# Create the wildcard-gw team
api -e 201 POST /api/v1/teams name=wildcard-gw-team contact_email=wildcard-gw-sre@lab.example >/dev/null
keep TEAM_ID '.id'
# Onboard the wildcard-gw app
api -e 201 POST /api/v1/apps team_id:=$TEAM_ID name=wildcard-gw environment=prod profile=tls-server allowed_domains:='["*.lab.internal"]' data_classification=internal >/dev/null
keep APP_ID '.id'

step '1. See what waits for you' 'Each request says what it would do and who asked.'
api -k "$APPROVER_KEY" GET "/api/v1/approvals?status=pending"
keep APPROVAL_ID '.[0].id'

step '2. Reject it with a reason' 'The requester sees the comment; the audit trail keeps it.'
api -k "$APPROVER_KEY" POST /api/v1/approvals/$APPROVAL_ID/reject comment="Scope too wide: use the exact host names"

step '3. Evaluate alerts' 'Normally housekeeping does this.'
api POST /api/v1/alerts/evaluate

step '4. Find the expiring certificate'\''s alert' ''
api -k "$APPROVER_KEY" GET /api/v1/alerts
keep FINGERPRINT '.[] | select(.rule=="CertificateExpiringSoon").fingerprint'

step '5. Read its write-up' 'What depends on it, who acts, by when, and the change to make.'
api -k "$APPROVER_KEY" GET /api/v1/alerts/$FINGERPRINT/triage

step '6. Record the yearly unlock drill' 'A passed drill needs two current holders.'
api -k "$APPROVER_KEY" -e 201 POST /api/v1/break-glass/root-hsm-pin/drills participants:='["alice", "bob"]' outcome=passed

step '7. Check the quorum' ''
api -k "$APPROVER_KEY" GET /api/v1/break-glass

echo; echo "approver: every step passed"
