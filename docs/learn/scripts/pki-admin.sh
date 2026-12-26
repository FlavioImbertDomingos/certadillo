#!/usr/bin/env bash
# Run the platform (PKI administrators, about 90 minutes).
# Generated from src/certadillo/lab.py; the page is docs/learn/pki-admin.md.
# Run it against a LAB server, never production:
#   export S=http://localhost:8080 ADMIN_KEY=... APPROVER_KEY=...
#   bash docs/learn/scripts/pki-admin.sh     (LAB_AUTO=1 runs it without pauses)
set -euo pipefail
source "$(dirname "$0")/../lab.sh"
cd "${LAB_WORK:-$(mktemp -d)}"
echo "files go to $PWD"

step '1. Look at the CA hierarchy' 'Every CA, its key'\''s home, and when it expires.'
api GET /api/v1/cas

step '2. Name who acts for the issuing CA' 'Expiry alerts name this person or team.'
api PUT /api/v1/cas/issuing-ca-1/owner owner=pki-team@lab.example

step '3. See the rollover plan' 'When the successor will be asked for, and when it takes over.'
api GET /api/v1/cas/rollover

step '4. Create the payments team' 'Alerts for the app'\''s certificates go to its team.'
api -e 201 POST /api/v1/teams name=payments-team contact_email=payments-sre@lab.example
keep TEAM_ID '.id'

step '5. Onboard the payments app' 'The app'\''s scope is the names it may put in certificates.'
api -e 201 POST /api/v1/apps team_id:=$TEAM_ID name=payments environment=prod profile=tls-server allowed_domains:='["*.payments.lab.internal"]' data_classification=pci
keep APP_ID '.id'

step '6. Find the approval it waits for' 'A production app needs a second person.'
api GET "/api/v1/approvals?status=pending"
keep APPROVAL_ID '.[0].id'

step '7. Approve it, as the approver' 'The requester cannot approve their own request.'
api -k "$APPROVER_KEY" POST /api/v1/approvals/$APPROVAL_ID/approve comment="CHG0001 approved at CAB"

step '8. Bring in a certificate found on a server' 'Discovery and imports put certificates Certadillo did not issue into the inventory.'
# stands in for a certificate found on a server, issued 30 days ago
certadillo lab cert --cn billing.payments.lab.internal --days-left 60 --out found.pem

step '9. Import it' 'It arrives unmanaged: no app owns it.'
api POST /api/v1/inventory/import pem=@found.pem location=10.20.0.15:443
keep FOUND_ID '.[0].certificate_id'

step '10. Find its owner' 'Evidence from approved domains, related certificates and the host.'
api GET /api/v1/certificates/$FOUND_ID/owner-candidates

step '11. Assign it' 'From now on its alerts reach the payments team.'
api POST /api/v1/certificates/$FOUND_ID/assign app_id:=$APP_ID

step '12. Evaluate alerts now' 'Housekeeping does this on a schedule.'
api POST /api/v1/alerts/evaluate

step '13. See what needs attention' 'Each alert says who acts.'
api GET /api/v1/alerts

echo; echo "pki-admin: every step passed"
