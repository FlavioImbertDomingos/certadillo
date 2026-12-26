#!/usr/bin/env bash
# Get and renew certificates for your app (app teams, about 30 minutes).
# Generated from src/certadillo/lab.py; the page is docs/learn/app-team.md.
# Run it against a LAB server, never production:
#   export S=http://localhost:8080 ADMIN_KEY=... APPROVER_KEY=...
#   bash docs/learn/scripts/app-team.sh     (LAB_AUTO=1 runs it without pauses)
set -euo pipefail
source "$(dirname "$0")/../lab.sh"
cd "${LAB_WORK:-$(mktemp -d)}"
echo "files go to $PWD"

echo "== Before you start (done for you)"
# Create the card-auth team
api -e 201 POST /api/v1/teams name=card-auth-team contact_email=card-auth-sre@lab.example >/dev/null
keep TEAM_ID '.id'
# Onboard the card-auth app
api -e 201 POST /api/v1/apps team_id:=$TEAM_ID name=card-auth environment=dev profile=tls-server allowed_domains:='["*.cards.lab.internal"]' data_classification=internal >/dev/null
keep APP_ID '.id'
# Find the card-auth onboarding request
api GET "/api/v1/approvals?status=pending" >/dev/null
keep APPROVAL_ID '.[0].id'
# Approve card-auth, as the approver
api -k "$APPROVER_KEY" POST /api/v1/approvals/$APPROVAL_ID/approve comment=lab >/dev/null
# Give the app a credential
api -e 201 POST /api/v1/apps/$APP_ID/credentials >/dev/null
keep APP_KEY '.api_key'

step '1. Make a key and a CSR, with one name too many' 'The key never leaves your machine; only the CSR is sent.'
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout bad.key -out bad.csr -subj "/CN=auth.cards.lab.internal" -addext "subjectAltName=DNS:auth.cards.lab.internal,DNS:auth.marketing.example"

step '2. Ask for the certificate' 'Certadillo checks every name against your app'\''s scope.'
api -k "$APP_KEY" -e 422 POST /api/v1/certificates csr_pem=@bad.csr

step '3. Make the CSR the refusal suggests' 'Only the names in your scope, with a key the profile accepts.'
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout ok.key -out ok.csr -subj "/CN=auth.cards.lab.internal" -addext "subjectAltName=DNS:auth.cards.lab.internal"

step '4. Ask again' 'This time every rule passes.'
api -k "$APP_KEY" -e 201 POST /api/v1/certificates csr_pem=@ok.csr
keep CERT_ID '.id'

step '5. See your certificates' 'An app key sees only its own app'\''s certificates.'
api -k "$APP_KEY" GET /api/v1/certificates

step '6. Make a new key for the renewal' 'A renewal always gets a new key pair.'
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout renew.key -out renew.csr -subj "/CN=auth.cards.lab.internal" -addext "subjectAltName=DNS:auth.cards.lab.internal"

step '7. Renew' 'The old certificate is marked superseded once the new one is issued.'
api -k "$APP_KEY" -e 201 POST /api/v1/certificates/$CERT_ID/renew csr_pem=@renew.csr

echo; echo "app-team: every step passed"
