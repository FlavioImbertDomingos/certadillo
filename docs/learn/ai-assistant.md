# Connect an AI assistant safely

For PKI administrators. About 20 minutes.

An AI agent gets its own key. It can read and propose; a person decides every change.

Every command below is run by `tests/test_learning_path.py` against a real Certadillo, so it works as written. To follow along, start the lab ([setup](00-lab.md)) and run each step, or run the whole track with `certadillo lab run ai-assistant --server $S`.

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
curl -s -H "X-API-Key: $ADMIN_KEY" -X POST -H 'Content-Type: application/json' -d '{"name": "lab-agent", "role": "assistant"}' $S/api/v1/principals
```

With the CLI:

```bash
certadillo principal lab-agent --role assistant
```

Expect `201`.
Keep `api_key` as `$ASSISTANT_KEY`.

### 2. The agent cannot change things

Anything but reading and proposing is refused, and audited.

```bash
curl -s -H "X-API-Key: $ASSISTANT_KEY" -X POST -H 'Content-Type: application/json' -d '{"name": "x", "contact_email": "x@lab.example"}' $S/api/v1/teams
```

Expect `403`.

### 3. It looks for the owner

The same evidence a person sees.

```bash
curl -s -H "X-API-Key: $ASSISTANT_KEY" $S/api/v1/certificates/$STRAY_ID/owner-candidates
```

Expect `200`.

### 4. It proposes the owner

With its evidence and reasoning; nothing changes yet.

```bash
curl -s -H "X-API-Key: $ASSISTANT_KEY" -X POST -H 'Content-Type: application/json' -d '{"proposals": [{"kind": "assign_owner", "params": {"certificate_id": "$STRAY_ID", "app_id": "$APP_ID"}, "reasoning": "The name is in the approved domains of the orders app.", "evidence": [{"type": "approved_domain", "ref": "api.orders.lab.internal"}]}]}' $S/api/v1/proposals
```

Expect `201`.
Keep `proposals.0.approval_id` as `$APPROVAL_ID`.

### 5. A person decides

The console shows the agent's reasoning, marked as the agent's.

```bash
curl -s -H "X-API-Key: $APPROVER_KEY" -X POST -H 'Content-Type: application/json' -d '{"comment": "evidence checks out"}' $S/api/v1/approvals/$APPROVAL_ID/approve
```

Expect `200`.

## Check yourself

- [ ] The agent has its own key, never a person's
- [ ] Its proposals wait for a person
- [ ] I know how to stop it: deactivate its key, or CERTADILLO_ASSISTANT_DISABLED=true
