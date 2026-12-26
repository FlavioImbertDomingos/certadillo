# Answer audit questions with evidence

For auditors and compliance. About 30 minutes.

You need evidence, not screenshots. Every answer here cites the record it came from.

Every command below is run by `tests/test_learning_path.py` against a real Certadillo, so it works as written. To follow along, start the lab ([setup](00-lab.md)) and run each step, or run the whole track with `certadillo lab run auditor --server $S`.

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
curl -s -H "X-API-Key: $AUDITOR_KEY" $S/api/v1/audit/verify
```

Expect `200`. Look at `valid: true` and the number of events.

### 2. Ask: RSA-2048 in production, issued outside Certadillo

A fixed set of filters, refused if unknown.

```bash
curl -s -H "X-API-Key: $AUDITOR_KEY" -X POST -H 'Content-Type: application/json' -d '{"source": "certificates", "filters": {"key_type": "rsa", "key_size": 2048, "environment": "prod", "issued_by_certadillo": false}}' $S/api/v1/evidence/query
```

With the CLI:

```bash
certadillo evidence query --source certificates --filter key_size=2048 ...
```

Expect `200`. Look at each row's `cite` (certificate:N).

### 3. Ask: who approved what for cards-core

Approvals, rejections and who decided.

```bash
curl -s -H "X-API-Key: $AUDITOR_KEY" -X POST -H 'Content-Type: application/json' -d '{"source": "audit", "filters": {"action": "approval.", "app": "cards-core"}}' $S/api/v1/evidence/query
```

Expect `200`.

### 4. Build the PCI DSS 4.2.1.1 evidence pack

A draft to review, with the gaps first.

```bash
curl -s -H "X-API-Key: $AUDITOR_KEY" $S/api/v1/reports/pci-evidence?format=markdown
```

With the CLI:

```bash
certadillo evidence pci --markdown
```

Expect `200`.

### 5. Download the 4.2.1.1 inventory as CSV

```bash
curl -s -H "X-API-Key: $AUDITOR_KEY" $S/api/v1/reports/pci-inventory?format=csv
```

Expect `200`.

## Check yourself

- [ ] The audit chain verifies
- [ ] Every answer cites its records
- [ ] The PCI pack's gaps are resolved before an assessor sees it
