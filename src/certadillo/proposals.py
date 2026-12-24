"""Proposals from an AI assistant, decided by people.

An assistant (a principal with role "assistant") cannot change anything. It
can propose, and each proposal becomes an ordinary approval request that a
person decides in the console or the API, like any other dual-control
change. The request carries what the assistant used: its evidence, its
reasoning (shown to the approver as the agent's own text, not checked by
Certadillo) and what it reported about itself (client, model, prompt version).

Kinds:

- assign_owner: an unmanaged certificate belongs to an onboarded app;
- renewal_campaign: open a renewal campaign (never an immediate revocation);
- ca_successor: ask for an issuing CA's standby successor, as the approve-ahead
  rollover would, with two approvers;
- folder_setting: change one setting of a policy folder.

Approvers should not be trained to click yes, so proposals come in batches of
at most five, an assistant may have only so many waiting
(CERTADILLO_ASSISTANT_OPEN_PROPOSALS) and make only so many a day
(CERTADILLO_ASSISTANT_DAILY_PROPOSALS).
"""
from __future__ import annotations

import secrets
from datetime import datetime, timedelta, timezone

from certadillo.audit.log import record
from certadillo.db import ApprovalRequest, App, Certificate, PolicyFolder, as_utc

KINDS = ("assign_owner", "renewal_campaign", "ca_successor", "folder_setting")
BATCH_MAX = 5
REASONING_MAX = 4000
EVIDENCE_MAX = 20


class ProposalError(ValueError):
    pass


def _mine(session, name: str):
    return [r for r in session.query(ApprovalRequest).filter_by(requested_by=name) if (r.payload or {}).get("proposal")]


def _check_caps(platform, actor_name: str, n: int) -> None:
    s, st = platform.s, platform.settings
    mine = _mine(s, actor_name)
    now = datetime.now(timezone.utc)
    today = [r for r in mine if now - as_utc(r.created_at) < timedelta(days=1)]
    if len(today) + n > st.assistant_daily_proposals:
        raise ProposalError(f"daily proposal budget reached: {len(today)} of {st.assistant_daily_proposals} in the "
                            "last 24 hours (CERTADILLO_ASSISTANT_DAILY_PROPOSALS)")
    waiting = [r for r in mine if r.status == "pending"]
    if len(waiting) + n > st.assistant_open_proposals:
        raise ProposalError(f"{len(waiting)} proposals are already waiting for a person "
                            f"(at most {st.assistant_open_proposals}, CERTADILLO_ASSISTANT_OPEN_PROPOSALS); "
                            "wait until they are decided")


def _evidence(items) -> list[dict]:
    if not isinstance(items, list) or not items:
        raise ProposalError("each proposal needs evidence: what the agent looked at (type, ref, and a short excerpt)")
    out = []
    for e in items[:EVIDENCE_MAX]:
        if not isinstance(e, dict) or not e.get("ref"):
            raise ProposalError("each evidence item needs at least a ref (a certificate id, a URL, a DNS name...)")
        out.append({"type": str(e.get("type", ""))[:40], "ref": str(e["ref"])[:300],
                    "excerpt": str(e.get("excerpt", ""))[:500]})
    return out


def _assign_owner(platform, params: dict) -> tuple[str, dict, str]:
    c = platform.s.get(Certificate, int(params.get("certificate_id") or 0))
    app = platform.s.get(App, int(params.get("app_id") or 0))
    if c is None or app is None:
        raise ProposalError("assign_owner needs an existing certificate_id and app_id")
    if c.app_id is not None:
        raise ProposalError(f"certificate {c.id} already belongs to an app")
    # Supported by what Certadillo can check, whatever the reasoning says: one of
    # the certificate's names must be one the app was approved for at onboarding.
    from certadillo.policy.engine import domain_allowed

    names = sorted({n for n in [c.common_name, *(c.sans or [])] if n})
    if not any(domain_allowed(n, app.allowed_domains or []) for n in names):
        raise ProposalError(f"not supported by the evidence Certadillo can check: none of the certificate's names "
                            f"({', '.join(names[:5]) or 'none'}) is in app {app.name}'s allowed domains")
    return "assign_certificate", {"certificate_id": c.id, "serial": c.serial_hex, "common_name": c.common_name,
                                  "app_id": app.id, "app": app.name}, f"{c.common_name} -> {app.name}"


def _renewal_campaign(platform, params: dict) -> tuple[str, dict, str]:
    name, reason, criteria = params.get("name"), params.get("reason"), params.get("criteria")
    if not name or not reason or not isinstance(criteria, dict) or not criteria:
        raise ProposalError("renewal_campaign needs name, reason and criteria")
    if params.get("immediate"):
        raise ProposalError("an assistant cannot propose immediate revocation; propose a campaign window instead")
    from certadillo.enrollment.ari import _matching

    matched = _matching(platform.s, criteria)
    if not matched:
        raise ProposalError("not supported: the criteria match no active certificate")
    hours = int(params.get("renew_within_hours", 72))
    if not 24 <= hours <= 720:
        raise ProposalError("renew_within_hours is between 24 and 720 for a proposed campaign")
    return "create_campaign", {"name": str(name)[:120], "reason": str(reason)[:500], "criteria": criteria,
                               "renew_within_hours": hours}, f"campaign {name}"


def _ca_successor(platform, params: dict) -> tuple[str, dict, str]:
    from certadillo.ca import rollover

    name = params.get("ca")
    plans = {p.ca: p for p in rollover.plans(platform.s, platform.settings, platform.policies)}
    pl = plans.get(name)
    if pl is None:
        raise ProposalError(f"{name} is not a valid issuing CA that can be rolled over")
    if pl.state not in ("ok", "due"):
        raise ProposalError(f"{name}'s rollover is already {pl.state.replace('_', ' ')}")
    if pl.mode != "approval":
        raise ProposalError(f"{name}'s successor is made in a ceremony ({pl.command()}); a proposal cannot do it")
    ca = platform.ca.get(name)
    from cryptography import x509

    cert = x509.load_pem_x509_certificate(ca.cert_pem.encode())
    taken = {c.name for c in platform.s.query(type(ca)).all()}
    succ = rollover.next_name(name, taken)
    return "create_ca", {"name": succ, "parent": pl.parent, "years": round((pl.not_after - pl.not_before).days / 365, 2),
                         "alg": rollover.key_alg(cert), "standby": True, "successor_of": name,
                         "required_approvals": rollover.APPROVERS_NEEDED, "approved_by": [],
                         "owner": ca.owner}, f"successor {succ} for {name}"


def _folder_setting(platform, params: dict) -> tuple[str, dict, str]:
    f = platform.s.get(PolicyFolder, int(params.get("folder_id") or 0))
    key = params.get("key")
    if f is None or not key or "value" not in params:
        raise ProposalError("folder_setting needs folder_id, key and value")
    settings = dict(f.settings or {})
    settings[key] = {**(settings.get(key) or {}), "value": params["value"]}
    payload = {"op": "update_folder", "folder_id": f.id, "settings": settings}
    platform._apply_policy_change("dry-run", payload, dry_run=True)  # refuses what the folder rules refuse
    return "policy_change", payload, f"folder {f.name}: {key} = {params['value']!r}"


def _warnings(platform, kind: str, payload: dict, reasoning: str, evidence: list[dict]) -> list[str]:
    """Things the approver should know: the agent's text, or the record it is
    about, contains text that reads like instructions."""
    from certadillo.untrusted import suspicious_in

    out = []
    if suspicious_in(reasoning, *(e.get("excerpt", "") for e in evidence), *(e.get("ref", "") for e in evidence)):
        out.append("the agent's reasoning or evidence contains text that reads like instructions; check that it "
                   "is not repeating something written into a certificate or record")
    if kind == "assign_owner":
        c = platform.s.get(Certificate, payload["certificate_id"])
        if suspicious_in(c.common_name, *(c.sans or []), c.location or "", c.issuer or ""):
            out.append("the certificate's subject, names or location contain text that reads like instructions")
    return out


BUILD = {"assign_owner": _assign_owner, "renewal_campaign": _renewal_campaign, "ca_successor": _ca_successor,
         "folder_setting": _folder_setting}


def propose(platform, actor, items: list[dict], meta: dict) -> list[dict]:
    """Turn a batch of proposals into approval requests. All or nothing."""
    if actor.role != "assistant":
        raise ProposalError("proposals come from an assistant key; people use the normal endpoints")
    if not items or len(items) > BATCH_MAX:
        raise ProposalError(f"send between 1 and {BATCH_MAX} proposals at a time")
    _check_caps(platform, actor.name, len(items))
    batch = secrets.token_hex(4)
    built = []
    for i, item in enumerate(items):
        kind = item.get("kind")
        if kind not in KINDS:
            raise ProposalError(f"proposal {i + 1}: kind must be one of {', '.join(KINDS)}")
        reasoning = str(item.get("reasoning") or "").strip()
        if not reasoning:
            raise ProposalError(f"proposal {i + 1}: say why (reasoning)")
        try:
            action, payload, title = BUILD[kind](platform, item.get("params") or {})
        except (TypeError, ValueError, LookupError) as exc:
            raise ProposalError(f"proposal {i + 1} ({kind}): {exc}") from None
        evidence = _evidence(item.get("evidence"))
        built.append((kind, action, payload, title, reasoning[:REASONING_MAX], evidence,
                      _warnings(platform, kind, payload, reasoning, evidence)))
    out = []
    for kind, action, payload, title, reasoning, evidence, warnings in built:
        payload["proposal"] = {"kind": kind, "by": actor.name, "batch": batch, "title": title,
                               "reasoning": reasoning, "evidence": evidence, "warnings": warnings, **meta}
        req = ApprovalRequest(action=action, payload=payload, requested_by=actor.name)
        platform.s.add(req)
        platform.s.flush()
        record(platform.s, actor.name, "assistant.propose", f"approval:{req.id}",
               {"kind": kind, "action": action, "title": title, "batch": batch, **meta})
        out.append({"approval_id": req.id, "kind": kind, "title": title, "batch": batch})
    return out
