#!/usr/bin/env bash
# Connect an AI assistant safely (PKI administrators, about 20 minutes).
# Generated from src/certadillo/lab.py; the page is docs/learn/ai-assistant.md.
# Run it against a LAB server, never production:
#   export S=http://localhost:8080 ADMIN_KEY=... APPROVER_KEY=...
#   bash docs/learn/scripts/ai-assistant.sh     (LAB_AUTO=1 runs it without pauses)
set -euo pipefail
source "$(dirname "$0")/../lab.sh"
cd "${LAB_WORK:-$(mktemp -d)}"
echo "files go to $PWD"

echo "== Before you start (done for you)"
# Create the orders team
api -e 201 POST /api/v1/teams name=orders-team contact_email=orders-sre@lab.example >/dev/null
keep TEAM_ID '.id'
# Onboard the orders app
api -e 201 POST /api/v1/apps team_id:=$TEAM_ID name=orders environment=dev profile=tls-server allowed_domains:='["*.orders.lab.internal"]' data_classification=internal >/dev/null
keep APP_ID '.id'
# Find the orders onboarding request
api GET "/api/v1/approvals?status=pending" >/dev/null
keep APPROVAL_ID '.[0].id'
# Approve orders, as the approver
api -k "$APPROVER_KEY" POST /api/v1/approvals/$APPROVAL_ID/approve comment=lab >/dev/null
# A certificate nobody owns
# stands in for a certificate found on a server, issued 30 days ago
certadillo lab cert --cn api.orders.lab.internal --days-left 60 --out stray.pem
# Import it
api POST /api/v1/inventory/import pem=@stray.pem location=10.20.0.50:443 >/dev/null
keep STRAY_ID '.[0].certificate_id'

step '1. Create the agent'\''s key' 'Role `assistant`: reads like an auditor, writes only proposals.'
api -e 201 POST /api/v1/principals name=lab-agent role=assistant
keep ASSISTANT_KEY '.api_key'

step '2. The agent cannot change things' 'Anything but reading and proposing is refused, and audited.'
api -k "$ASSISTANT_KEY" -e 403 POST /api/v1/teams name=x contact_email=x@lab.example

step '3. It looks for the owner' 'The same evidence a person sees.'
api -k "$ASSISTANT_KEY" GET /api/v1/certificates/$STRAY_ID/owner-candidates

step '4. It proposes the owner' 'With its evidence and reasoning; nothing changes yet.'
api -k "$ASSISTANT_KEY" -e 201 POST /api/v1/proposals proposals:="[{\"kind\": \"assign_owner\", \"params\": {\"certificate_id\": $STRAY_ID, \"app_id\": $APP_ID}, \"reasoning\": \"The name is in the approved domains of the orders app.\", \"evidence\": [{\"type\": \"approved_domain\", \"ref\": \"api.orders.lab.internal\"}]}]"
keep APPROVAL_ID '.proposals[0].approval_id'

step '5. A person decides' 'The console shows the agent'\''s reasoning, marked as the agent'\''s.'
api -k "$APPROVER_KEY" POST /api/v1/approvals/$APPROVAL_ID/approve comment="evidence checks out"

echo; echo "ai-assistant: every step passed"
