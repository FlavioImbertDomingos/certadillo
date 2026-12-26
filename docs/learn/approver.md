# Approve changes and handle alerts

For approvers and security leads. About 30 minutes.

You are the second person. You will decide requests, read an alert's write-up, and run a break-glass drill.

Every command below is run by `tests/test_learning_path.py` against a real Certadillo, so it works as written. To follow along, start the lab ([setup](00-lab.md)) and run each step, or run the whole track with `certadillo lab run approver --server $S`.

## Before you start

Someone else has already done this (the lab script does it for you):

- Create the vault-gw team
- Onboard the vault-gw app
- Find the vault-gw onboarding request
- Approve vault-gw, as the approver
- Register a break-glass secret
- Add custodian alice
- Add custodian bob
- Add custodian carol
- Bring in a certificate that is about to expire
- Import it
- Create the wildcard-gw team
- Onboard the wildcard-gw app

## Steps

### 1. See what waits for you

Each request says what it would do and who asked.

```bash
curl -s -H "X-API-Key: $APPROVER_KEY" $S/api/v1/approvals?status=pending
```

Expect `200`.
Keep `0.id` as `$APPROVAL_ID`.

### 2. Reject it with a reason

The requester sees the comment; the audit trail keeps it.

```bash
curl -s -H "X-API-Key: $APPROVER_KEY" -X POST -H 'Content-Type: application/json' -d '{"comment": "Scope too wide: use the exact host names"}' $S/api/v1/approvals/$APPROVAL_ID/reject
```

Expect `200`.

### 3. Evaluate alerts

Normally housekeeping does this.

```bash
curl -s -H "X-API-Key: $ADMIN_KEY" -X POST $S/api/v1/alerts/evaluate
```

Expect `200`.

### 4. Find the expiring certificate's alert

```bash
curl -s -H "X-API-Key: $APPROVER_KEY" $S/api/v1/alerts
```

Expect `200`.
Keep `rule=CertificateExpiringSoon.fingerprint` as `$FINGERPRINT`.

### 5. Read its write-up

What depends on it, who acts, by when, and the change to make.

```bash
curl -s -H "X-API-Key: $APPROVER_KEY" $S/api/v1/alerts/$FINGERPRINT/triage
```

With the CLI:

```bash
certadillo triage <fingerprint>
```

Expect `200`. Look at `who`, `by_when`, `depends_on` and `actions`; `text` is the same as a message.

### 6. Record the yearly unlock drill

A passed drill needs two current holders.

```bash
curl -s -H "X-API-Key: $APPROVER_KEY" -X POST -H 'Content-Type: application/json' -d '{"participants": ["alice", "bob"], "outcome": "passed"}' $S/api/v1/break-glass/root-hsm-pin/drills
```

Expect `201`.

### 7. Check the quorum

```bash
curl -s -H "X-API-Key: $APPROVER_KEY" $S/api/v1/break-glass
```

Expect `200`. Look at `quorum` is `ok` and `last_passed_drill` is today.

## Check yourself

- [ ] I never approve my own requests
- [ ] A rejection says why
- [ ] I can read a triage write-up
- [ ] Each break-glass secret was drilled this year
