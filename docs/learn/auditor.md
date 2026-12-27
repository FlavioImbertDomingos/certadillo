# Answer audit questions with evidence

For auditors and compliance. About 30 minutes.

Watch it first: [the video](https://github.com/FlavioImbertDomingos/certadillo/releases/download/v0.4.0/certadillo-auditor.mp4) (also in [training-videos](../../training-videos/certadillo-auditor.mp4)).

You need evidence, not screenshots. Every answer here cites the record it came from.

Every command below is run by `tests/test_learning_path.py` against a real Certadillo, so it works as written. Start the lab ([setup](00-lab.md)), load the helper with `source docs/learn/lab.sh`, and run each step; or run the whole track with `bash docs/learn/scripts/auditor.sh`.

## Before you start

Someone else has already done this (the lab script does it for you):

- Create the cards-core team
- Onboard the cards-core app
- Find the cards-core onboarding request
- Approve cards-core, as the approver
- Bring in a legacy RSA-2048 certificate
- Import it into cards-core
- Create your auditor key

## Steps

### 1. Check the audit trail is intact

Every event is hash-chained to the one before.

```bash
api -k "$AUDITOR_KEY" GET /api/v1/audit/verify
```

<details><summary>Without the helper</summary>

```bash
curl -s -H "X-API-Key: $AUDITOR_KEY" $S/api/v1/audit/verify
```

</details>

Expect `200`. Look at `valid: true` and the number of events.

### 2. Ask: RSA-2048 in production, issued outside Certadillo

A fixed set of filters, refused if unknown.

```bash
api -k "$AUDITOR_KEY" POST /api/v1/evidence/query source=certificates filters:='{"key_type": "rsa", "key_size": 2048, "environment": "prod", "issued_by_certadillo": false}'
```

<details><summary>Without the helper</summary>

```bash
curl -s -H "X-API-Key: $AUDITOR_KEY" -X POST -H 'Content-Type: application/json' -d '{"source": "certificates", "filters": {"key_type": "rsa", "key_size": 2048, "environment": "prod", "issued_by_certadillo": false}}' $S/api/v1/evidence/query
```

</details>

With the CLI:

```bash
certadillo evidence query --source certificates --filter key_size=2048 ...
```

Expect `200`. Look at each row's `cite` (certificate:N).

### 3. Ask: who approved what for cards-core

Approvals, rejections and who decided.

```bash
api -k "$AUDITOR_KEY" POST /api/v1/evidence/query source=audit filters:='{"action": "approval.", "app": "cards-core"}'
```

<details><summary>Without the helper</summary>

```bash
curl -s -H "X-API-Key: $AUDITOR_KEY" -X POST -H 'Content-Type: application/json' -d '{"source": "audit", "filters": {"action": "approval.", "app": "cards-core"}}' $S/api/v1/evidence/query
```

</details>

Expect `200`.

### 4. Build the PCI DSS 4.2.1.1 evidence pack

A draft to review, with the gaps first.

```bash
api -k "$AUDITOR_KEY" GET "/api/v1/reports/pci-evidence?format=markdown"
```

<details><summary>Without the helper</summary>

```bash
curl -s -H "X-API-Key: $AUDITOR_KEY" $S/api/v1/reports/pci-evidence?format=markdown
```

</details>

With the CLI:

```bash
certadillo evidence pci --markdown
```

Expect `200`.

### 5. Download the 4.2.1.1 inventory as CSV

```bash
api -k "$AUDITOR_KEY" GET "/api/v1/reports/pci-inventory?format=csv"
```

<details><summary>Without the helper</summary>

```bash
curl -s -H "X-API-Key: $AUDITOR_KEY" $S/api/v1/reports/pci-inventory?format=csv
```

</details>

Expect `200`.

## Check yourself

- [ ] The audit chain verifies
- [ ] Every answer cites its records
- [ ] The PCI pack's gaps are resolved before an assessor sees it
