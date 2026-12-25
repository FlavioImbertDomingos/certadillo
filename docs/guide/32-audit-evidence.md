# Audit questions and PCI DSS evidence

Auditors and security leads ask questions of the certificate estate, and an
assessor wants evidence. Certadillo answers both from its own records, and
every answer cites the record it came from.

## Questions, as queries

A query names a source and filters:

```bash
# every RSA-2048 certificate in production issued outside Certadillo
certadillo evidence query --source certificates \
  --filter key_type=rsa --filter key_size=2048 --filter environment=prod --filter issued_by_certadillo=false

# who approved what for payments-core last quarter
certadillo evidence query --source audit --filter action=approval. --filter app=payments-core \
  --filter after=2026-10-01 --filter before=2027-01-01

curl -s "${A[@]}" -X POST $S/api/v1/evidence/query \
  -d '{"source": "certificates", "filters": {"owned": false, "expires_before": "2027-03-31"}}'
```

| Source | Filters |
| --- | --- |
| `certificates` | `environment`, `key_type`, `key_size`, `key_size_below` (RSA), `issued_by_certadillo`, `source`, `app`, `team`, `classification`, `owned`, `status` (default `active`), `expires_before`, `expires_after`, `issued_after`, `issued_before`, `name_contains`, `issuer_contains`, `signature` |
| `audit` | `action` (exact, or a prefix ending in `.`), `actor`, `target_contains`, `app`, `after`, `before` |

`certadillo evidence schema` (or `GET /api/v1/evidence/schema`) prints the
same list. An unknown source or filter is refused, not ignored. Each row
carries a `cite`: `certificate:N` or `audit:N` (audit rows also carry the
event's hash, which ties them to the tamper-evident chain). Results stop at
1000 rows, with `truncated` set when there were more.

AI agents use the same queries through the MCP tool `evidence_query`, and an
assistant key may call it.

## The PCI DSS 4.2.1.1 evidence pack

```bash
certadillo evidence pci --markdown > pci-4.2.1.1.md     # a document to review and edit
curl -s "${A[@]}" "$S/api/v1/reports/pci-evidence?days=90&format=markdown"
```

The pack is a draft for a person to review before an assessor sees it. It
contains:

| Section | From |
| --- | --- |
| Inventory of trusted keys and certificates for apps classified `pci` | the inventory (the same rows as the 4.2.1.1 inventory report) |
| Algorithms and key strengths in use, and the CAs | the CBOM and crypto report |
| Weak or unrecognized cryptography | each active certificate graded |
| PCI certificates expiring within 30 days | the inventory |
| AD CS template and CA findings | the latest AD CS audits |
| Approvals for PCI apps in the period (`days`, default 90) | approval requests: who asked, who decided |
| Integrity of the audit trail | the hash chain, verified as the pack is built |

It starts with the gaps to resolve: certificates with no owning app (so
whether they protect PAN is unknown), no app classified `pci`, weak
cryptography, PCI certificates about to expire, an audit chain that does not
verify. Classify apps that handle cardholder data with `data_classification:
pci` at onboarding.

## Asking in plain words (optional)

With a model configured, a question can be asked in plain words:

```bash
certadillo evidence ask "every RSA-2048 certificate in production issued outside Certadillo"
curl -s "${A[@]}" -X POST $S/api/v1/evidence/ask -d '{"question": "which pci certificates expire this quarter?"}'
```

The model is sent the question and the query schema, nothing from the
inventory or the audit trail. It answers with a query; Certadillo checks it
(unknown filters are refused) and runs it, so the answer is always
Certadillo's records with their citations. Each call is audited (`ai.ask`)
with the provider, the model and what was sent. When no model is configured
the endpoint answers 503 and points to the structured query.

| Setting | Default | Meaning |
| --- | --- | --- |
| `CERTADILLO_AI_PROVIDER` | `off` | `anthropic`, or `openai-compatible` for any `/v1/chat/completions` endpoint: a self-hosted model inside the network (vLLM, Ollama, llama.cpp, TGI) or a cloud gateway |
| `CERTADILLO_AI_MODEL` | | the model name the provider expects |
| `CERTADILLO_AI_BASE_URL` | Anthropic's API for `anthropic` | the endpoint; required for `openai-compatible` |
| `CERTADILLO_AI_API_KEY`, `CERTADILLO_AI_API_KEY_FILE` | | the key, if the endpoint needs one (a local model often does not) |
| `CERTADILLO_AI_TIMEOUT_SECONDS` | `30` | per call |

Model calls go through the egress allow-list (`CERTADILLO_EGRESS_ALLOW`), so
a bank that keeps data inside its network lists only its own model's host. An
AI assistant connected over MCP brings its own model and sends structured
queries; it cannot use `/api/v1/evidence/ask`.
