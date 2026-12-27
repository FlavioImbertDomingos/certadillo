# Connect an AI assistant safely

For PKI administrators. About 20 minutes.

Watch it first: [the video](https://github.com/FlavioImbertDomingos/certadillo/releases/download/v0.4.0/certadillo-ai-assistant.mp4) (also in [training-videos](../../training-videos/certadillo-ai-assistant.mp4)).

An AI agent gets its own key. It can read and propose; a person decides every change.

Every command below is run by `tests/test_learning_path.py` against a real Certadillo, so it works as written. Start the lab ([setup](00-lab.md)), load the helper with `source docs/learn/lab.sh`, and run each step; or run the whole track with `bash docs/learn/scripts/ai-assistant.sh`.

## Before you start

Someone else has already done this (the lab script does it for you):

- Create the orders team
- Onboard the orders app
- Find the orders onboarding request
- Approve orders, as the approver
- A certificate nobody owns
- Import it

## Steps

### 1. Create the agent's key

Role `assistant`: reads like an auditor, writes only proposals.

```bash
api -e 201 POST /api/v1/principals name=lab-agent role=assistant
keep ASSISTANT_KEY '.api_key'
```

<details><summary>Without the helper</summary>

```bash
curl -s -H "X-API-Key: $ADMIN_KEY" -X POST -H 'Content-Type: application/json' -d '{"name": "lab-agent", "role": "assistant"}' $S/api/v1/principals
```

</details>

With the CLI:

```bash
certadillo principal lab-agent --role assistant
```

Expect `201`.

### 2. The agent cannot change things

Anything but reading and proposing is refused, and audited.

```bash
api -k "$ASSISTANT_KEY" -e 403 POST /api/v1/teams name=x contact_email=x@lab.example
```

<details><summary>Without the helper</summary>

```bash
curl -s -H "X-API-Key: $ASSISTANT_KEY" -X POST -H 'Content-Type: application/json' -d '{"name": "x", "contact_email": "x@lab.example"}' $S/api/v1/teams
```

</details>

Expect `403`.

### 3. It looks for the owner

The same evidence a person sees.

```bash
api -k "$ASSISTANT_KEY" GET /api/v1/certificates/$STRAY_ID/owner-candidates
```

<details><summary>Without the helper</summary>

```bash
curl -s -H "X-API-Key: $ASSISTANT_KEY" $S/api/v1/certificates/$STRAY_ID/owner-candidates
```

</details>

Expect `200`.

### 4. It proposes the owner

With its evidence and reasoning; nothing changes yet.

```bash
api -k "$ASSISTANT_KEY" -e 201 POST /api/v1/proposals proposals:="[{\"kind\": \"assign_owner\", \"params\": {\"certificate_id\": $STRAY_ID, \"app_id\": $APP_ID}, \"reasoning\": \"The name is in the approved domains of the orders app.\", \"evidence\": [{\"type\": \"approved_domain\", \"ref\": \"api.orders.lab.internal\"}]}]"
keep APPROVAL_ID '.proposals[0].approval_id'
```

<details><summary>Without the helper</summary>

```bash
curl -s -H "X-API-Key: $ASSISTANT_KEY" -X POST -H 'Content-Type: application/json' -d '{"proposals": [{"kind": "assign_owner", "params": {"certificate_id": "$STRAY_ID", "app_id": "$APP_ID"}, "reasoning": "The name is in the approved domains of the orders app.", "evidence": [{"type": "approved_domain", "ref": "api.orders.lab.internal"}]}]}' $S/api/v1/proposals
```

</details>

Expect `201`.

### 5. A person decides

The console shows the agent's reasoning, marked as the agent's.

```bash
api -k "$APPROVER_KEY" POST /api/v1/approvals/$APPROVAL_ID/approve comment="evidence checks out"
```

<details><summary>Without the helper</summary>

```bash
curl -s -H "X-API-Key: $APPROVER_KEY" -X POST -H 'Content-Type: application/json' -d '{"comment": "evidence checks out"}' $S/api/v1/approvals/$APPROVAL_ID/approve
```

</details>

Expect `200`.

## Check yourself

- [ ] The agent has its own key, never a person's
- [ ] Its proposals wait for a person
- [ ] I know how to stop it: deactivate its key, or CERTADILLO_ASSISTANT_DISABLED=true
