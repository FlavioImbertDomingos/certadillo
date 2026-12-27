# Run the platform

For PKI administrators. About 90 minutes.

Watch it first: [the video](https://github.com/FlavioImbertDomingos/certadillo/releases/download/v0.4.0/certadillo-pki-admin.mp4) (also in [training-videos](../../training-videos/certadillo-pki-admin.mp4)).

You run Certadillo for the organization. You will check the CA hierarchy, onboard a production app with a second person's approval, bring a certificate found on the network under management, and look at what needs attention.

Every command below is run by `tests/test_learning_path.py` against a real Certadillo, so it works as written. Start the lab ([setup](00-lab.md)), load the helper with `source docs/learn/lab.sh`, and run each step; or run the whole track with `bash docs/learn/scripts/pki-admin.sh`.

## Steps

### 1. Look at the CA hierarchy

Every CA, its key's home, and when it expires.

```bash
api GET /api/v1/cas
```

<details><summary>Without the helper</summary>

```bash
curl -s -H "X-API-Key: $ADMIN_KEY" $S/api/v1/cas
```

</details>

Expect `200`. Look at `root-ca` and `issuing-ca-1`, with `not_after` and `owner`.

### 2. Name who acts for the issuing CA

Expiry alerts name this person or team.

```bash
api PUT /api/v1/cas/issuing-ca-1/owner owner=pki-team@lab.example
```

<details><summary>Without the helper</summary>

```bash
curl -s -H "X-API-Key: $ADMIN_KEY" -X PUT -H 'Content-Type: application/json' -d '{"owner": "pki-team@lab.example"}' $S/api/v1/cas/issuing-ca-1/owner
```

</details>

With the CLI:

```bash
certadillo ca set-owner issuing-ca-1 pki-team@lab.example
```

Expect `200`.

### 3. See the rollover plan

When the successor will be asked for, and when it takes over.

```bash
api GET /api/v1/cas/rollover
```

<details><summary>Without the helper</summary>

```bash
curl -s -H "X-API-Key: $ADMIN_KEY" $S/api/v1/cas/rollover
```

</details>

With the CLI:

```bash
certadillo ca rollover
```

Expect `200`.

### 4. Create the payments team

Alerts for the app's certificates go to its team.

```bash
api -e 201 POST /api/v1/teams name=payments-team contact_email=payments-sre@lab.example
keep TEAM_ID '.id'
```

<details><summary>Without the helper</summary>

```bash
curl -s -H "X-API-Key: $ADMIN_KEY" -X POST -H 'Content-Type: application/json' -d '{"name": "payments-team", "contact_email": "payments-sre@lab.example"}' $S/api/v1/teams
```

</details>

Expect `201`.

### 5. Onboard the payments app

The app's scope is the names it may put in certificates.

```bash
api -e 201 POST /api/v1/apps team_id:=$TEAM_ID name=payments environment=prod profile=tls-server allowed_domains:='["*.payments.lab.internal"]' data_classification=pci
keep APP_ID '.id'
```

<details><summary>Without the helper</summary>

```bash
curl -s -H "X-API-Key: $ADMIN_KEY" -X POST -H 'Content-Type: application/json' -d '{"team_id": "$TEAM_ID", "name": "payments", "environment": "prod", "profile": "tls-server", "allowed_domains": ["*.payments.lab.internal"], "data_classification": "pci"}' $S/api/v1/apps
```

</details>

Expect `201`.

### 6. Find the approval it waits for

A production app needs a second person.

```bash
api GET "/api/v1/approvals?status=pending"
keep APPROVAL_ID '.[0].id'
```

<details><summary>Without the helper</summary>

```bash
curl -s -H "X-API-Key: $ADMIN_KEY" $S/api/v1/approvals?status=pending
```

</details>

Expect `200`.

### 7. Approve it, as the approver

The requester cannot approve their own request.

```bash
api -k "$APPROVER_KEY" POST /api/v1/approvals/$APPROVAL_ID/approve comment="CHG0001 approved at CAB"
```

<details><summary>Without the helper</summary>

```bash
curl -s -H "X-API-Key: $APPROVER_KEY" -X POST -H 'Content-Type: application/json' -d '{"comment": "CHG0001 approved at CAB"}' $S/api/v1/approvals/$APPROVAL_ID/approve
```

</details>

Expect `200`.

### 8. Bring in a certificate found on a server

Discovery and imports put certificates Certadillo did not issue into the inventory.

```bash
# stands in for a certificate found on a server, issued 30 days ago
certadillo lab cert --cn billing.payments.lab.internal --days-left 60 --out found.pem
```

### 9. Import it

It arrives unmanaged: no app owns it.

```bash
api POST /api/v1/inventory/import pem=@found.pem location=10.20.0.15:443
keep FOUND_ID '.[0].certificate_id'
```

<details><summary>Without the helper</summary>

```bash
curl -s -H "X-API-Key: $ADMIN_KEY" -X POST -H 'Content-Type: application/json' -d "$(jq -n --rawfile found_pem found.pem '{"pem": $found_pem, "location": "10.20.0.15:443"}')" $S/api/v1/inventory/import
```

</details>

Expect `200`.

### 10. Find its owner

Evidence from approved domains, related certificates and the host.

```bash
api GET /api/v1/certificates/$FOUND_ID/owner-candidates
```

<details><summary>Without the helper</summary>

```bash
curl -s -H "X-API-Key: $ADMIN_KEY" $S/api/v1/certificates/$FOUND_ID/owner-candidates
```

</details>

With the CLI:

```bash
certadillo find-owners
```

Expect `200`. Look at `candidates[0].app` is `payments`, with its evidence.

### 11. Assign it

From now on its alerts reach the payments team.

```bash
api POST /api/v1/certificates/$FOUND_ID/assign app_id:=$APP_ID
```

<details><summary>Without the helper</summary>

```bash
curl -s -H "X-API-Key: $ADMIN_KEY" -X POST -H 'Content-Type: application/json' -d '{"app_id": "$APP_ID"}' $S/api/v1/certificates/$FOUND_ID/assign
```

</details>

Expect `200`.

### 12. Evaluate alerts now

Housekeeping does this on a schedule.

```bash
api POST /api/v1/alerts/evaluate
```

<details><summary>Without the helper</summary>

```bash
curl -s -H "X-API-Key: $ADMIN_KEY" -X POST $S/api/v1/alerts/evaluate
```

</details>

Expect `200`.

### 13. See what needs attention

Each alert says who acts.

```bash
api GET /api/v1/alerts
```

<details><summary>Without the helper</summary>

```bash
curl -s -H "X-API-Key: $ADMIN_KEY" $S/api/v1/alerts
```

</details>

Expect `200`.

## Check yourself

- [ ] Each CA has an owner and a rollover plan
- [ ] Production onboarding needs two people
- [ ] Found certificates get an owner
- [ ] I know where alerts go and what they ask
