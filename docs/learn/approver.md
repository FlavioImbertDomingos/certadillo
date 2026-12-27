# Approve changes and handle alerts

For approvers and security leads. About 30 minutes.

Watch it first: [the video](https://github.com/FlavioImbertDomingos/certadillo/releases/download/v0.4.0/certadillo-approver.mp4) (also in [training-videos](../../training-videos/certadillo-approver.mp4)).

You are the second person. You will decide requests, read an alert's write-up, and run a break-glass drill.

Every command below is run by `tests/test_learning_path.py` against a real Certadillo, so it works as written. Start the lab ([setup](00-lab.md)), load the helper with `source docs/learn/lab.sh`, and run each step; or run the whole track with `bash docs/learn/scripts/approver.sh`.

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
api -k "$APPROVER_KEY" GET "/api/v1/approvals?status=pending"
keep APPROVAL_ID '.[0].id'
```

<details><summary>Without the helper</summary>

```bash
curl -s -H "X-API-Key: $APPROVER_KEY" $S/api/v1/approvals?status=pending
```

</details>

Expect `200`.

### 2. Reject it with a reason

The requester sees the comment; the audit trail keeps it.

```bash
api -k "$APPROVER_KEY" POST /api/v1/approvals/$APPROVAL_ID/reject comment="Scope too wide: use the exact host names"
```

<details><summary>Without the helper</summary>

```bash
curl -s -H "X-API-Key: $APPROVER_KEY" -X POST -H 'Content-Type: application/json' -d '{"comment": "Scope too wide: use the exact host names"}' $S/api/v1/approvals/$APPROVAL_ID/reject
```

</details>

Expect `200`.

### 3. Evaluate alerts

Normally housekeeping does this.

```bash
api POST /api/v1/alerts/evaluate
```

<details><summary>Without the helper</summary>

```bash
curl -s -H "X-API-Key: $ADMIN_KEY" -X POST $S/api/v1/alerts/evaluate
```

</details>

Expect `200`.

### 4. Find the expiring certificate's alert

```bash
api -k "$APPROVER_KEY" GET /api/v1/alerts
keep FINGERPRINT '.[] | select(.rule=="CertificateExpiringSoon").fingerprint'
```

<details><summary>Without the helper</summary>

```bash
curl -s -H "X-API-Key: $APPROVER_KEY" $S/api/v1/alerts
```

</details>

Expect `200`.

### 5. Read its write-up

What depends on it, who acts, by when, and the change to make.

```bash
api -k "$APPROVER_KEY" GET /api/v1/alerts/$FINGERPRINT/triage
```

<details><summary>Without the helper</summary>

```bash
curl -s -H "X-API-Key: $APPROVER_KEY" $S/api/v1/alerts/$FINGERPRINT/triage
```

</details>

With the CLI:

```bash
certadillo triage <fingerprint>
```

Expect `200`. Look at `who`, `by_when`, `depends_on` and `actions`; `text` is the same as a message.

### 6. Record the yearly unlock drill

A passed drill needs two current holders.

```bash
api -k "$APPROVER_KEY" -e 201 POST /api/v1/break-glass/root-hsm-pin/drills participants:='["alice", "bob"]' outcome=passed
```

<details><summary>Without the helper</summary>

```bash
curl -s -H "X-API-Key: $APPROVER_KEY" -X POST -H 'Content-Type: application/json' -d '{"participants": ["alice", "bob"], "outcome": "passed"}' $S/api/v1/break-glass/root-hsm-pin/drills
```

</details>

Expect `201`.

### 7. Check the quorum

```bash
api -k "$APPROVER_KEY" GET /api/v1/break-glass
```

<details><summary>Without the helper</summary>

```bash
curl -s -H "X-API-Key: $APPROVER_KEY" $S/api/v1/break-glass
```

</details>

Expect `200`. Look at `quorum` is `ok` and `last_passed_drill` is today.

## Check yourself

- [ ] I never approve my own requests
- [ ] A rejection says why
- [ ] I can read a triage write-up
- [ ] Each break-glass secret was drilled this year
