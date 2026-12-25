# REST API and CLI

The REST API is the most direct way in. Every other protocol ends up in the same code path.

Authenticate with the app's API key in either header:

```
X-API-Key: cdl_...
Authorization: Bearer cdl_...
```

## Request a certificate

Generate the key where it will be used, then send only the CSR.

```bash
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
  -keyout auth.key -subj "/CN=auth.cards.bank.internal" \
  -addext "subjectAltName=DNS:auth.cards.bank.internal" -out auth.csr

curl -s -H "X-API-Key: $KEY" -H "Content-Type: application/json" -X POST $S/api/v1/certificates \
  -d "$(python3 -c 'import json;print(json.dumps({"csr_pem": open("auth.csr").read(), "validity_days": 30}))')"
```

The response (201) holds the certificate and its chain:

```json
{
  "id": 7,
  "serial": "7b4c294dac830d452407acffe8492c99a84d2bd6",
  "common_name": "auth.cards.bank.internal",
  "sans": ["auth.cards.bank.internal"],
  "not_after": "2026-10-23T22:28:17+00:00",
  "profile": "tls-server",
  "protocol": "rest",
  "pem": "-----BEGIN CERTIFICATE-----...",
  "chain_pem": "-----BEGIN CERTIFICATE-----..."
}
```

Body fields:

| Field | Required | Notes |
| --- | --- | --- |
| `csr_pem` | yes | PKCS#10 in PEM |
| `app_id` | admins and operators only | app keys always act for their own app |
| `validity_days` / `validity_hours` | no | capped by the profile; hours apply to `spiffe-svid` |
| `profile` | no | must equal the app's onboarded profile |

If the profile needs dual control (code signing) the answer is `202 {"status": "pending_approval", "approval_id": N}`. Once approved, the certificate shows up in `GET /api/v1/certificates`, and `GET /api/v1/approvals` (an app key sees only its own requests) carries its `certificate_id`.

A policy rejection is `422` with every rule that failed, and an explanation
built from them: one step per problem (what is wrong, why, what to do, and
whether you can fix it or need the PKI team), and a request that would pass,
made of the names that are in your app's scope and a key type the profile
accepts:

```json
{"error": "policy_violation",
 "violations": [{"rule": "san_scope", "message": "api.marketing.example is outside the app's approved domains"}],
 "explanation": {
   "summary": "1 thing(s) to change for card-api under profile tls-server; some need the PKI team",
   "steps": [{"rule": "san_scope", "problem": "api.marketing.example is outside the app's approved domains",
              "why": "Certificates are only issued for the names your app was approved for at onboarding.",
              "fix": "Remove the name, or ask the PKI team to add it ... Approved for card-api: *.pay.bank.internal.",
              "who": "the PKI team"}],
   "passing_names": ["api.pay.bank.internal"], "key": "EC P-256",
   "csr_command": "openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout tls.key -out tls.csr -subj \"/CN=api.pay.bank.internal\" -addext \"subjectAltName=DNS:api.pay.bank.internal\"",
   "certadillo_command": "certadillo cert request --cn api.pay.bank.internal --san api.pay.bank.internal --key-type ec",
   "csr_note": "leaves out api.marketing.example, which cannot be issued to this app as it stands"}}
```

`certadillo cert request` and the console print the explanation as numbered
steps. `POST /api/v1/policy/check` returns the same explanation for a CSR you
have not sent yet. [Troubleshooting](17-troubleshooting.md) lists every rule.

## Renew

Always with a new key:

```bash
curl -s -H "X-API-Key: $KEY" -H "Content-Type: application/json" \
  -X POST $S/api/v1/certificates/7/renew -d '{"csr_pem": "..."}'
```

The old certificate becomes `superseded` and points at its replacement (`replaced_by`). It is not revoked; it simply ages out.

## Revoke

```bash
curl -s -H "X-API-Key: $KEY" -H "Content-Type: application/json" \
  -X POST $S/api/v1/certificates/7/revoke -d '{"reason": "key_compromise"}'
```

Reasons: `unspecified`, `key_compromise`, `affiliation_changed`, `superseded`, `cessation_of_operation`, `certificate_hold`, `privilege_withdrawn`, `ca_compromise`.

When an operator or admin revokes a production certificate for any reason except `key_compromise`, they must pass `"change_ref": "CHG0012345"`. OCSP answers "revoked" immediately and a new CRL is published in the same request.

## List and inspect

```bash
curl -s -H "X-API-Key: $KEY" "$S/api/v1/certificates?status=active&expiring_within_days=14"
curl -s -H "X-API-Key: $KEY" "$S/api/v1/certificates?renewal_due=true"
curl -s -H "X-API-Key: $KEY" $S/api/v1/certificates/7
```

App keys see only their own certificates.

## The CLI does all of this for you

```bash
export CERTADILLO_SERVER=https://pki.bank.internal CERTADILLO_API_KEY=cdl_...

certadillo cert request --cn auth.cards.bank.internal --san auth.cards.bank.internal --out /etc/pki/auth
certadillo cert renew-if-due --dir /etc/pki/auth           # no-op until a third of the lifetime is left
certadillo cert renew-if-due --dir /etc/pki/auth --force
```

The CLI sends the API key only over `https://`, or plain `http://` to this
machine. `CERTADILLO_CACERT` points it at a private CA bundle for the server's
certificate. Give the key through `CERTADILLO_API_KEY` or `--api-key-file`
(`CERTADILLO_API_KEY_FILE`); `--api-key` on the command line works but prints a
warning, because it shows up in the process list and shell history. `tls.key` is
created with mode 0600 from the first byte.

Run `renew-if-due` from a systemd timer or cron every few hours:

```ini
# /etc/systemd/system/certadillo-renew.service
[Service]
Type=oneshot
EnvironmentFile=/etc/certadillo/env
ExecStart=/usr/local/bin/certadillo cert renew-if-due --dir /etc/pki/auth
ExecStartPost=/bin/systemctl reload nginx

# /etc/systemd/system/certadillo-renew.timer
[Timer]
OnCalendar=*-*-* 00/6:00:00
RandomizedDelaySec=30m
[Install]
WantedBy=timers.target
```
