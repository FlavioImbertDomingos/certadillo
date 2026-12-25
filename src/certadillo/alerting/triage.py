"""Alert triage: what depends on it, who acts, by when, and the change to make.

For certificate and CA alerts, this turns an alert into a write-up an on-call
engineer can act on without digging: the certificates, apps and teams that
depend on the thing that is expiring, the person or team who has to act (the
owner Certadillo knows, or the owner finder's best guess), the deadline, and
drafts of the change: a renewal campaign, a CA successor request, a ticket.

It is built from the inventory, not written by a model, so it works with no
agent in the loop; an agent can read it through the MCP `triage_alert` tool.
Drafts are only drafts: posting a write-up to Slack, Jira or ServiceNow sends
text, and every change still goes through its normal approval.
"""
from __future__ import annotations

from collections import Counter
from datetime import datetime, timedelta, timezone

from cryptography import x509

from certadillo.db import (
    AlertState,
    App,
    Certificate,
    CertificateAuthority,
    Installation,
    PolicyFolder,
    ProvisioningTarget,
    Team,
    as_utc,
)

CA_RULES = {"CAExpiring", "IssuanceTruncated", "NoValidIssuingCA", "PinnedIssuingCAUnusable",
            "CARolloverDue", "CARolloverAwaitingApproval"}
CERT_RULES = {"CertificateExpiringSoon", "CertificateExpired"}


def _who_for_app(session, app: App | None) -> dict:
    team = session.get(Team, app.team_id) if app else None
    return {"app": app.name if app else None, "team": team.name if team else None,
            "contact": team.contact_email if team else None, "chat": team.chat_channel if team else None}


def _by_team(session, certs: list[Certificate]) -> list[dict]:
    apps = {a.id: a for a in session.query(App)}
    teams = {t.id: t for t in session.query(Team)}
    count: Counter = Counter()
    for c in certs:
        a = apps.get(c.app_id)
        t = teams.get(a.team_id) if a else None
        count[(a.name if a else "(no app)", t.name if t else "(no team)", a.environment if a else "")] += 1
    return [{"app": k[0], "team": k[1], "environment": k[2], "certificates": n}
            for k, n in sorted(count.items(), key=lambda kv: (-kv[1], kv[0]))]


def _ticket(title: str, body: list[str]) -> dict:
    return {"kind": "ticket", "title": title[:200], "body": "\n".join(body)}


# ------------------------------------------------------------------ certificates
def _certificate(session, settings, policies, a: AlertState) -> dict:
    lab = a.labels or {}
    c = (session.query(Certificate).filter_by(serial_hex=lab.get("serial"), status="active").first()
         if lab.get("serial") else None)
    if c is None:
        return _generic(a)
    app = session.get(App, c.app_id) if c.app_id else None
    who = _who_for_app(session, app)
    na = as_utc(c.not_after)
    installs = session.query(Installation).filter_by(certificate_id=c.id).all()
    targets = {t.id: t for t in session.query(ProvisioningTarget)}
    depends = [{"what": "certificate", "ref": f"certificate:{c.id}", "detail": f"{c.common_name} ({c.source})"}]
    if app:
        depends.append({"what": "app", "ref": app.name, "detail": f"{app.environment} app of team {who['team']}"})
    for i in installs:
        t = targets.get(i.target_id)
        depends.append({"what": "installation", "ref": f"installation:{i.id}",
                        "detail": f"pushed to {t.name if t else i.target_id} ({i.status}"
                                  + (f", last error: {i.last_error[:120]}" if i.last_error else "") + ")"})
    if c.location:
        depends.append({"what": "location", "ref": c.location, "detail": "where it was found"})
    if not app:
        from certadillo import ownerfinder

        guess = ownerfinder.candidates(session, settings, c)
        top = guess["candidates"][0] if guess["candidates"] else None
        who = {**_who_for_app(session, session.get(App, top["app_id"]) if top else None),
               "unowned": True, "owner_evidence": [e["excerpt"] for e in (top or {}).get("evidence", [])]}
    deadline = na - timedelta(days=2) if na > datetime.now(timezone.utc) else na
    actions = []
    if any(i.auto_renew for i in installs):
        stuck = [i for i in installs if i.status == "failed" or i.last_error]
        actions.append({"kind": "check_provisioning",
                        "description": "Push provisioning renews this certificate; find out why it has not"
                                       + (f": installation {stuck[0].id} failed" if stuck else ""),
                        "draft": {"POST": f"/api/v1/installations/{installs[0].id}/provision"}})
    elif c.source in ("issued", "upstream") and app:
        actions.append({"kind": "renew", "description": f"The app renews it with its own key ({app.name})",
                        "draft": {"POST": f"/api/v1/certificates/{c.id}/renew",
                                  "cli": "certadillo cert renew-if-due --force --dir <the directory with tls.crt>"}})
    else:
        actions.append({"kind": "replace", "description": "It was not issued here: replace it with a certificate "
                                                          "from Certadillo for the same names, then install it",
                        "draft": {"cli": "certadillo cert request --cn " + c.common_name
                                  + "".join(f" --san {s}" for s in (c.sans or [])[:5])}})
    if not app:
        actions.append({"kind": "assign_owner", "description": "Nobody owns it: assign it, so the next alert "
                                                               "reaches a team", "draft": {"POST": f"/api/v1/certificates/{c.id}/assign"}})
    actions.append(_ticket(f"Renew {c.common_name} before {na:%Y-%m-%d}",
                           [f"Certificate {c.common_name} (serial {c.serial_hex}) expires {na:%Y-%m-%d %H:%M} UTC.",
                            f"App: {who.get('app') or 'none'}; team: {who.get('team') or 'none'}.",
                            *(f"Depends: {d['what']} {d['ref']}: {d['detail']}" for d in depends[1:]),
                            f"Alert: {a.rule} ({a.fingerprint})"]))
    return {"subject": f"{c.common_name} expires {na:%Y-%m-%d}", "depends_on": depends,
            "who": who, "by_when": deadline.isoformat(), "expires": na.isoformat(), "actions": actions}


# ------------------------------------------------------------------ Certadillo's own CAs
def _ca(session, settings, policies, a: AlertState) -> dict:
    from certadillo.ca import rollover

    lab = a.labels or {}
    ca = session.query(CertificateAuthority).filter_by(name=lab.get("ca")).one_or_none() if lab.get("ca") else None
    if ca is None:
        issuing = [x for x in session.query(CertificateAuthority).filter_by(is_root=False)]
        ca = issuing[-1] if issuing and a.rule == "NoValidIssuingCA" else None
    if ca is None:
        return _generic(a)
    cert = x509.load_pem_x509_certificate(ca.cert_pem.encode())
    certs = session.query(Certificate).filter_by(ca_id=ca.id, status="active").all()
    pinned = [f.name for f in session.query(PolicyFolder)
              if ((f.settings or {}).get("issuing_ca") or {}).get("value") == ca.name]
    plan = {p.ca: p for p in rollover.plans(session, settings, policies)}.get(ca.name)
    who = rollover.responsibility(session, settings, policies, ca, {ca.name: plan} if plan else {})
    depends = [{"what": "certificates", "ref": f"ca:{ca.name}",
                "detail": f"{len(certs)} active certificate(s) issued by {ca.name}"}]
    depends += [{"what": "app", "ref": r["app"], "detail": f"{r['certificates']} certificate(s), team {r['team']}"
                 + (f", {r['environment']}" if r["environment"] else "")} for r in _by_team(session, certs)[:15]]
    depends += [{"what": "policy folder", "ref": f, "detail": "pinned to this CA; does not follow a rollover"}
                for f in pinned]
    by_when = plan.switch_at if plan else cert.not_valid_after_utc
    actions = []
    if plan and plan.state == "awaiting_approval":
        actions.append({"kind": "approve", "description": f"Two approvers decide approval #{plan.approval_id} "
                                                          f"(successor {plan.successor})",
                        "draft": {"POST": f"/api/v1/approvals/{plan.approval_id}/approve"}})
    elif plan and plan.command():
        actions.append({"kind": "ceremony", "description": "Run the successor ceremony", "draft": {"cli": plan.command()}})
    elif plan and plan.state in ("ok", "due") and plan.mode == "approval":
        actions.append({"kind": "ca_request", "description": "Ask for the successor now instead of waiting for "
                                                             "housekeeping", "draft": {"MCP": f"propose_ca_successor ca={ca.name}"}})
    elif plan and plan.state == "standby":
        actions.append({"kind": "switch", "description": f"Switch to {plan.successor} now if it cannot wait for "
                                                         f"{plan.switch_at:%Y-%m-%d}",
                        "draft": {"POST": f"/api/v1/cas/{ca.name}/switch"}})
    elif not plan and not ca.is_root:
        actions.append({"kind": "ca_request", "description": "Create a successor issuing CA (dual control)",
                        "draft": {"POST": "/api/v1/cas", "body": {"name": rollover.next_name(ca.name),
                                                                   "parent": "root-ca"}}})
    for f in pinned:
        actions.append({"kind": "folder", "description": f"Point folder {f} at the successor", "draft": {
            "MCP": f"propose_folder_setting key=issuing_ca value={plan.successor if plan and plan.successor else '<successor>'}"}})
    if certs:
        actions.append({"kind": "renewal_campaign", "description": "Once the successor issues, move these "
                                                                   "certificates to it", "draft": {
            "name": f"move-off-{ca.name}", "reason": f"{ca.name} expires {cert.not_valid_after_utc:%Y-%m-%d}",
            "criteria": {"ca": ca.name}, "renew_within_hours": 168}})
    actions.append(_ticket(f"{ca.name}: {a.rule}", [a.summary, f"Who: {who['detail']}",
                                                     *(f"Depends: {d['detail']}" for d in depends)]))
    return {"subject": f"CA {ca.name} ({'root' if ca.is_root else 'issuing'}) expires "
                       f"{cert.not_valid_after_utc:%Y-%m-%d}", "depends_on": depends,
            "who": {"owner": who["owner"], "action": who["action"], "detail": who["detail"]},
            "by_when": by_when.isoformat(), "expires": cert.not_valid_after_utc.isoformat(), "actions": actions}


# ------------------------------------------------------------------ CAs Certadillo does not hold
def _upstream(session, settings, policies, a: AlertState) -> dict:
    from certadillo.ca.authority import fingerprint

    lab = a.labels or {}
    fp = lab.get("ca_fingerprint")
    dependents = []
    for c in session.query(Certificate).filter(Certificate.status == "active", Certificate.chain_pem.isnot(None)):
        try:
            if any(fingerprint(x) == fp for x in x509.load_pem_x509_certificates(c.chain_pem.encode())):
                dependents.append(c)
        except ValueError:
            continue
    na = lab.get("not_after", "")
    depends = [{"what": "app", "ref": r["app"], "detail": f"{r['certificates']} certificate(s) chain to it, team "
                                                          f"{r['team']}"} for r in _by_team(session, dependents)[:15]]
    actions = [_ticket(f"Renew upstream CA {lab.get('subject', '')[:80]} before {na[:10]}",
                       [a.summary, f"Issuer path: {lab.get('via', '')}",
                        *(f"Depends: {d['ref']}: {d['detail']}" for d in depends)])]
    if dependents:
        actions.append({"kind": "renewal_campaign", "description": "After the upstream CA is renewed, reissue the "
                                                                   "certificates that chain to the old one",
                        "draft": {"name": "reissue-after-upstream-renewal", "reason": a.summary[:200],
                                  "criteria": {"cert_ids": [c.id for c in dependents][:500]},
                                  "renew_within_hours": 168}})
    return {"subject": f"upstream CA expires {na[:10]}", "depends_on": depends,
            "who": {"owner": lab.get("owner", "unassigned"), "action": "person",
                    "detail": "renew it at the upstream CA; Certadillo cannot"},
            "by_when": na, "expires": na, "actions": actions}


def _generic(a: AlertState) -> dict:
    lab = a.labels or {}
    return {"subject": a.summary[:200], "depends_on": [],
            "who": {"owner": lab.get("owner") or lab.get("team") or "unassigned", "action": lab.get("action", "person")},
            "by_when": None, "expires": lab.get("not_after"),
            "actions": [_ticket(f"{a.rule}: {a.summary}"[:200], [a.summary, f"Alert: {a.fingerprint}"])]}


def triage(session, settings, policies, a: AlertState) -> dict:
    if a.rule in CERT_RULES:
        body = _certificate(session, settings, policies, a)
    elif a.rule in CA_RULES:
        body = _ca(session, settings, policies, a)
    elif a.rule == "UpstreamCAExpiring":
        body = _upstream(session, settings, policies, a)
    else:
        body = _generic(a)
    out = {"alert": {"fingerprint": a.fingerprint, "rule": a.rule, "severity": a.severity, "summary": a.summary,
                     "first_seen": as_utc(a.first_seen).isoformat() if a.first_seen else None, "resolved": a.resolved_at is not None},
           **body}
    out["text"] = render(out)
    return out


def render(t: dict) -> str:
    """The write-up as plain text, for a chat message or a ticket."""
    a = t["alert"]
    who = t.get("who") or {}
    lines = [f"[{a['severity'].upper()}] {a['rule']}: {t['subject']}", "", a["summary"], ""]
    owner = who.get("team") or who.get("owner") or "unassigned"
    lines.append(f"Who acts: {owner}" + (f" ({who['contact']})" if who.get("contact") else "")
                 + (" (best guess: nobody owns it yet)" if who.get("unowned") else ""))
    if who.get("detail"):
        lines.append(f"  {who['detail']}")
    if t.get("by_when"):
        lines.append(f"By when: {str(t['by_when'])[:16].replace('T', ' ')} UTC")
    if t.get("depends_on"):
        lines += ["", "What depends on it:"] + [f"- {d['what']} {d['ref']}: {d['detail']}" for d in t["depends_on"]]
    if t.get("actions"):
        lines += ["", "What to do (drafts; each change still goes through its approval):"]
        for x in t["actions"]:
            if x["kind"] == "ticket":
                continue
            lines.append(f"- {x['description']}")
    return "\n".join(lines)


def post(t: dict, notifier) -> None:
    """Send a write-up through a configured Slack, Jira or ServiceNow notifier."""
    ticket = next((x for x in t["actions"] if x["kind"] == "ticket"), {"title": t["subject"], "body": t["text"]})
    name = getattr(notifier, "name", "")
    if name == "slack":
        notifier.http.post(notifier.url, json={"text": t["text"]}).raise_for_status()
    elif name == "jira":
        notifier.http.post(f"{notifier.base}/rest/api/2/issue", auth=notifier.auth, json={"fields": {
            "project": {"key": notifier.project}, "issuetype": {"name": "Task"},
            "summary": f"[certadillo] {ticket['title']}"[:250], "description": t["text"],
            "labels": ["certadillo", t["alert"]["rule"], "triage"]}}).raise_for_status()
    elif name == "servicenow":
        notifier.http.post(f"{notifier.base}/api/now/table/incident", auth=notifier.auth,
                           headers={"Accept": "application/json"}, json={
                               "short_description": f"[certadillo] {ticket['title']}"[:160],
                               "description": t["text"], "assignment_group": notifier.group,
                               "correlation_id": t["alert"]["fingerprint"], "category": "Security",
                               "urgency": "1" if t["alert"]["severity"] == "critical" else "2",
                               "impact": "2"}).raise_for_status()
    else:
        raise ValueError(f"cannot post a write-up to {name or 'this notifier'}; use slack, jira or servicenow")
