#!/usr/bin/env bash
# Answer audit questions with evidence (auditors and compliance, about 30 minutes).
# Generated from src/certadillo/lab.py; the page is docs/learn/auditor.md.
# Run it against a LAB server, never production:
#   export S=http://localhost:8080 ADMIN_KEY=... APPROVER_KEY=...
#   bash docs/learn/scripts/auditor.sh     (LAB_AUTO=1 runs it without pauses)
set -euo pipefail
source "$(dirname "$0")/../lab.sh"
cd "${LAB_WORK:-$(mktemp -d)}"
echo "files go to $PWD"

echo "== Before you start (done for you)"
# Create the cards-core team
api -e 201 POST /api/v1/teams name=cards-core-team contact_email=cards-core-sre@lab.example >/dev/null
keep TEAM_ID '.id'
# Onboard the cards-core app
api -e 201 POST /api/v1/apps team_id:=$TEAM_ID name=cards-core environment=prod profile=tls-server allowed_domains:='["*.core.lab.internal"]' data_classification=pci >/dev/null
keep APP_ID '.id'
# Find the cards-core onboarding request
api GET "/api/v1/approvals?status=pending" >/dev/null
keep APPROVAL_ID '.[0].id'
# Approve cards-core, as the approver
api -k "$APPROVER_KEY" POST /api/v1/approvals/$APPROVAL_ID/approve comment=lab >/dev/null
# Bring in a legacy RSA-2048 certificate
# stands in for a certificate found on a server, issued 30 days ago
certadillo lab cert --cn legacy.core.lab.internal --days-left 200 --rsa 2048 --out legacy.pem
# Import it into cards-core
api POST /api/v1/inventory/import pem=@legacy.pem location=10.20.0.40:443 app_id:=$APP_ID >/dev/null
# Create your auditor key
api -e 201 POST /api/v1/principals name=lab-auditor role=auditor >/dev/null
keep AUDITOR_KEY '.api_key'

step '1. Check the audit trail is intact' 'Every event is hash-chained to the one before.'
api -k "$AUDITOR_KEY" GET /api/v1/audit/verify

step '2. Ask: RSA-2048 in production, issued outside Certadillo' 'A fixed set of filters, refused if unknown.'
api -k "$AUDITOR_KEY" POST /api/v1/evidence/query source=certificates filters:='{"key_type": "rsa", "key_size": 2048, "environment": "prod", "issued_by_certadillo": false}'

step '3. Ask: who approved what for cards-core' 'Approvals, rejections and who decided.'
api -k "$AUDITOR_KEY" POST /api/v1/evidence/query source=audit filters:='{"action": "approval.", "app": "cards-core"}'

step '4. Build the PCI DSS 4.2.1.1 evidence pack' 'A draft to review, with the gaps first.'
api -k "$AUDITOR_KEY" GET "/api/v1/reports/pci-evidence?format=markdown"

step '5. Download the 4.2.1.1 inventory as CSV' ''
api -k "$AUDITOR_KEY" GET "/api/v1/reports/pci-inventory?format=csv"

echo; echo "auditor: every step passed"
