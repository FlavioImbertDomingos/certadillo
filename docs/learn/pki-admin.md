# Run the platform

For PKI administrators. About 90 minutes.

You run Certadillo for the organization. You will check the CA hierarchy, onboard a production app with a second person's approval, bring a certificate found on the network under management, and look at what needs attention.

Every command below is run by `tests/test_learning_path.py` against a real Certadillo, so it works as written. To follow along, start the lab ([setup](00-lab.md)) and run each step, or run the whole track with `certadillo lab run pki-admin --server $S`.

## Steps

### 1. Look at the CA hierarchy

Every CA, its key's home, and when it expires.

```bash
curl -s -H "X-API-Key: $ADMIN_KEY" $S/api/v1/cas
```

Expect `200`. Look at `root-ca` and `issuing-ca-1`, with `not_after` and `owner`.

### 2. Name who acts for the issuing CA

Expiry alerts name this person or team.

```bash
curl -s -H "X-API-Key: $ADMIN_KEY" -X PUT -H 'Content-Type: application/json' -d '{"owner": "pki-team@lab.example"}' $S/api/v1/cas/issuing-ca-1/owner
```

With the CLI:

```bash
certadillo ca set-owner issuing-ca-1 pki-team@lab.example
```

Expect `200`.

### 3. See the rollover plan

When the successor will be asked for, and when it takes over.

```bash
curl -s -H "X-API-Key: $ADMIN_KEY" $S/api/v1/cas/rollover
```

With the CLI:

```bash
certadillo ca rollover
```

Expect `200`.

### 4. Create the payments team

Alerts for the app's certificates go to its team.

```bash
curl -s -H "X-API-Key: $ADMIN_KEY" -X POST -H 'Content-Type: application/json' -d '{"name": "payments-team", "contact_email": "payments-sre@lab.example"}' $S/api/v1/teams
```

Expect `201`.
Keep `id` as `$TEAM_ID`.

### 5. Onboard the payments app

The app's scope is the names it may put in certificates.

```bash
curl -s -H "X-API-Key: $ADMIN_KEY" -X POST -H 'Content-Type: application/json' -d '{"team_id": "$TEAM_ID", "name": "payments", "environment": "prod", "profile": "tls-server", "allowed_domains": ["*.payments.lab.internal"], "data_classification": "pci"}' $S/api/v1/apps
```

Expect `201`.
Keep `id` as `$APP_ID`.

### 6. Find the approval it waits for

A production app needs a second person.

```bash
curl -s -H "X-API-Key: $ADMIN_KEY" $S/api/v1/approvals?status=pending
```

Expect `200`.
Keep `0.id` as `$APPROVAL_ID`.

### 7. Approve it, as the approver

The requester cannot approve their own request.

```bash
curl -s -H "X-API-Key: $APPROVER_KEY" -X POST -H 'Content-Type: application/json' -d '{"comment": "CHG0001 approved at CAB"}' $S/api/v1/approvals/$APPROVAL_ID/approve
```

Expect `200`.

### 8. Bring in a certificate found on a server

Discovery and imports put certificates Certadillo did not issue into the inventory.

```bash
# found.pem: a certificate for billing.payments.lab.internal found on a server (the lab script makes one)
```

### 9. Import it

It arrives unmanaged: no app owns it.

```bash
curl -s -H "X-API-Key: $ADMIN_KEY" -X POST -H 'Content-Type: application/json' -d "$(jq -n --rawfile found_pem found.pem '{"pem": $found_pem, "location": "10.20.0.15:443"}')" $S/api/v1/inventory/import
```

Expect `200`.
Keep `0.certificate_id` as `$FOUND_ID`.

### 10. Find its owner

Evidence from approved domains, related certificates and the host.

```bash
curl -s -H "X-API-Key: $ADMIN_KEY" $S/api/v1/certificates/$FOUND_ID/owner-candidates
```

With the CLI:

```bash
certadillo find-owners
```

Expect `200`. Look at `candidates[0].app` is `payments`, with its evidence.

### 11. Assign it

From now on its alerts reach the payments team.

```bash
curl -s -H "X-API-Key: $ADMIN_KEY" -X POST -H 'Content-Type: application/json' -d '{"app_id": "$APP_ID"}' $S/api/v1/certificates/$FOUND_ID/assign
```

Expect `200`.

### 12. Evaluate alerts now

Housekeeping does this on a schedule.

```bash
curl -s -H "X-API-Key: $ADMIN_KEY" -X POST $S/api/v1/alerts/evaluate
```

Expect `200`.

### 13. See what needs attention

Each alert says who acts.

```bash
curl -s -H "X-API-Key: $ADMIN_KEY" $S/api/v1/alerts
```

Expect `200`.

## Check yourself

- [ ] Each CA has an owner and a rollover plan
- [ ] Production onboarding needs two people
- [ ] Found certificates get an owner
- [ ] I know where alerts go and what they ask
