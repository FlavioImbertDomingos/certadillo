"""Audit questions over the inventory and the audit trail, and PCI DSS evidence.

Two things an auditor or a security lead asks for, answered from records that
can be cited:

- `query()` runs a structured question ("every RSA-2048 certificate in
  production issued outside Certadillo", "who approved certificates for
  payments-core last quarter") and returns the matching rows, each with the
  record ID it came from. It is a fixed set of filters, not SQL: a question
  phrased by a person or by a model (see certadillo/ai.py) becomes the same
  checked structure.
- `pci_evidence()` assembles a PCI DSS v4.0 requirement 4.2.1.1 pack from the
  inventory, the CBOM, weak-cryptography findings, AD CS findings, the audit
  chain's integrity and the approvals for PCI apps, marked as a draft for a
  person to review before it goes to an assessor.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

from certadillo.db import AdcsFinding, App, ApprovalRequest, AuditEvent, Certificate, Team, as_utc

SOURCES = ("certificates", "audit")
CERT_FILTERS = {
    "environment": "dev | test | prod (the owning app's)",
    "key_type": "rsa | ec | ml-dsa",
    "key_size": "an integer, e.g. 2048",
    "key_size_below": "an integer: keys shorter than this",
    "issued_by_certadillo": "true: issued here; false: found or imported (issued elsewhere)",
    "source": "issued | upstream | discovered | imported",
    "app": "app name",
    "team": "team name",
    "classification": "internal | confidential | pci (the owning app's)",
    "owned": "true: has an app; false: unmanaged",
    "status": "active (default) | revoked | superseded | expired",
    "expires_before": "ISO date",
    "expires_after": "ISO date",
    "issued_after": "ISO date (notBefore)",
    "issued_before": "ISO date (notBefore)",
    "name_contains": "text in the common name or a SAN",
    "issuer_contains": "text in the issuer name",
    "signature": "signature algorithm name, e.g. sha256WithRSAEncryption",
}
AUDIT_FILTERS = {
    "action": "an action, or a prefix ending in '.', e.g. approval. or certificate.issue",
    "actor": "who did it",
    "target_contains": "text in the target",
    "app": "app name: events whose target or details name it",
    "after": "ISO date",
    "before": "ISO date",
}
MAX_ROWS = 1000


class QueryError(ValueError):
    pass


def schema() -> dict:
    """What query() accepts: the only thing a model is shown."""
    return {"sources": {"certificates": CERT_FILTERS, "audit": AUDIT_FILTERS},
            "shape": {"source": "certificates | audit", "filters": {"<name>": "<value>"},
                      "limit": f"1..{MAX_ROWS}"}}


def _date(v: Any, field: str) -> datetime:
    try:
        d = datetime.fromisoformat(str(v).replace("Z", "+00:00"))
    except ValueError:
        raise QueryError(f"{field}: not an ISO date: {v!r}") from None
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)


def _bool(v: Any) -> bool:
    if isinstance(v, bool):
        return v
    return str(v).strip().lower() in ("1", "true", "yes")


def query(session, spec: dict) -> dict:
    """Run a structured question. Unknown sources or filters are refused, not ignored."""
    if not isinstance(spec, dict):
        raise QueryError("a query is an object: {source, filters, limit}")
    source, filters = spec.get("source"), spec.get("filters") or {}
    if source not in SOURCES:
        raise QueryError(f"source must be one of {', '.join(SOURCES)}")
    allowed = CERT_FILTERS if source == "certificates" else AUDIT_FILTERS
    unknown = sorted(set(filters) - set(allowed))
    if unknown:
        raise QueryError(f"unknown filter(s) for {source}: {', '.join(unknown)}")
    limit = max(1, min(int(spec.get("limit") or 200), MAX_ROWS))
    rows = _certificates(session, filters) if source == "certificates" else _audit(session, filters)
    return {"source": source, "filters": filters, "count": len(rows), "rows": rows[:limit],
            "truncated": len(rows) > limit,
            "generated_at": datetime.now(timezone.utc).isoformat()}


def _certificates(session, f: dict) -> list[dict]:
    apps = {a.id: a for a in session.query(App)}
    teams = {t.id: t for t in session.query(Team)}
    status = f.get("status", "active")
    now = datetime.now(timezone.utc)
    out = []
    for c in session.query(Certificate).order_by(Certificate.not_after):
        app = apps.get(c.app_id) if c.app_id else None
        team = teams.get(app.team_id) if app else None
        na = as_utc(c.not_after)
        st = "expired" if c.status == "active" and na <= now else c.status
        checks = [
            st == status,
            "environment" not in f or (app is not None and app.environment == f["environment"]),
            "key_type" not in f or c.key_type == str(f["key_type"]).lower(),
            "key_size" not in f or c.key_size == int(f["key_size"]),
            "key_size_below" not in f or (c.key_type == "rsa" and c.key_size < int(f["key_size_below"])),
            "issued_by_certadillo" not in f or ((c.source in ("issued", "upstream")) == _bool(f["issued_by_certadillo"])),
            "source" not in f or c.source == f["source"],
            "app" not in f or (app is not None and app.name == f["app"]),
            "team" not in f or (team is not None and team.name == f["team"]),
            "classification" not in f or (app is not None and app.data_classification == f["classification"]),
            "owned" not in f or ((app is not None) == _bool(f["owned"])),
            "expires_before" not in f or na < _date(f["expires_before"], "expires_before"),
            "expires_after" not in f or na > _date(f["expires_after"], "expires_after"),
            "issued_after" not in f or as_utc(c.not_before) > _date(f["issued_after"], "issued_after"),
            "issued_before" not in f or as_utc(c.not_before) < _date(f["issued_before"], "issued_before"),
            "name_contains" not in f or any(str(f["name_contains"]).lower() in (n or "").lower()
                                            for n in [c.common_name, *(c.sans or [])]),
            "issuer_contains" not in f or str(f["issuer_contains"]).lower() in (c.issuer or "").lower(),
            "signature" not in f or c.sig_alg == f["signature"],
        ]
        if all(checks):
            out.append({"cite": f"certificate:{c.id}", "common_name": c.common_name, "serial": c.serial_hex,
                        "key": f"{c.key_type.upper()}-{c.key_size}", "signature": c.sig_alg, "issuer": c.issuer,
                        "not_before": as_utc(c.not_before).isoformat(), "not_after": na.isoformat(),
                        "source": c.source, "status": st, "location": c.location or "",
                        "app": app.name if app else "", "team": team.name if team else "",
                        "environment": app.environment if app else "",
                        "classification": app.data_classification if app else ""})
    return out


def _audit(session, f: dict) -> list[dict]:
    q = session.query(AuditEvent).order_by(AuditEvent.id)
    if "after" in f:
        q = q.filter(AuditEvent.ts > _date(f["after"], "after"))
    if "before" in f:
        q = q.filter(AuditEvent.ts < _date(f["before"], "before"))
    if "actor" in f:
        q = q.filter(AuditEvent.actor == str(f["actor"]))
    out = []
    action = str(f.get("action", ""))
    app = str(f.get("app", ""))
    app_row = session.query(App).filter_by(name=app).one_or_none() if app else None
    # approval events point at approval:N; the app is in the request they decided
    approvals_for_app = ({f"approval:{r.id}" for r in session.query(ApprovalRequest)
                          if (r.payload or {}).get("app_id") == app_row.id} if app_row else set())
    for e in q:
        if action and not (e.action.startswith(action) if action.endswith(".") else e.action == action):
            continue
        if "target_contains" in f and str(f["target_contains"]).lower() not in (e.target or "").lower():
            continue
        details = e.details or {}
        if app and not (app == e.target or e.target in approvals_for_app or details.get("app") == app
                        or (app_row is not None and details.get("app_id") == app_row.id)):
            continue
        out.append({"cite": f"audit:{e.id}", "ts": as_utc(e.ts).isoformat(), "actor": e.actor, "action": e.action,
                    "target": e.target, "details": e.details or {}, "hash": e.hash})
    return out


# ------------------------------------------------------------------ PCI DSS 4.2.1.1 evidence pack
def pci_evidence(session, settings, days: int = 90) -> dict:
    """A draft evidence pack for PCI DSS v4.0 requirement 4.2.1.1 (an inventory
    of the entity's trusted keys and certificates used to protect PAN during
    transmission is maintained), for a person to review."""
    from certadillo.audit.log import verify_chain
    from certadillo.policy.engine import grade_certificate
    from certadillo.reporting.reports import cbom, crypto_report, pci_inventory

    now = datetime.now(timezone.utc)
    since = now - timedelta(days=days)
    inv = pci_inventory(session)["rows"]
    pci_rows = [r for r in inv if r["classification"] == "pci"]
    unknown_rows = [r for r in inv if r["classification"] == "unknown"]
    apps = {a.name: a for a in session.query(App)}
    pci_apps = sorted(n for n, a in apps.items() if a.data_classification == "pci")
    expiring = [r for r in pci_rows if _date(r["not_after"], "not_after") < now + timedelta(days=30)]

    from cryptography import x509

    weak = []
    for c in session.query(Certificate).filter(Certificate.status == "active"):
        try:
            findings = grade_certificate(x509.load_pem_x509_certificate(c.pem.encode()), {})
        except ValueError:
            continue
        bad = [f"{k}: {m}" for k, m in findings if k in ("weak_key", "weak_signature", "unknown_signature")]
        if bad:
            weak.append({"cite": f"certificate:{c.id}", "common_name": c.common_name, "findings": bad})
    adcs = [{"cite": f"adcs_finding:{a.id}", "esc": a.esc, "severity": a.severity, "object": a.object_name,
             "title": a.title} for a in session.query(AdcsFinding).order_by(AdcsFinding.id.desc()).limit(200)]
    chain = verify_chain(session)
    pci_ids = {a.id for a in apps.values() if a.data_classification == "pci"}
    approvals = [{"cite": f"approval:{r.id}", "action": r.action, "status": r.status,
                  "requested_by": r.requested_by, "decided_by": r.decided_by,
                  "decided_at": as_utc(r.decided_at).isoformat() if r.decided_at else None}
                 for r in session.query(ApprovalRequest).filter(ApprovalRequest.created_at > since)
                 if (r.payload or {}).get("app_id") in pci_ids]
    crypto = crypto_report(session)
    bom = cbom(session)

    gaps = []
    if unknown_rows:
        gaps.append(f"{len(unknown_rows)} active certificate(s) have no owning app, so whether they protect PAN is "
                    "unknown; assign them (certadillo find-owners) or record why they are out of scope")
    if not pci_apps:
        gaps.append("no app is classified pci: mark the apps that handle cardholder data (data_classification)")
    if weak:
        gaps.append(f"{len(weak)} active certificate(s) use weak or unrecognized cryptography")
    if expiring:
        gaps.append(f"{len(expiring)} PCI certificate(s) expire within 30 days")
    if not chain.get("valid", False):
        gaps.append("the audit chain does not verify: the change history cannot be relied on as it stands")

    sections = [
        {"id": "inventory", "title": "Inventory of trusted keys and certificates (4.2.1.1)",
         "text": f"{len(inv)} active certificates in inventory; {len(pci_rows)} belong to the {len(pci_apps)} app(s) "
                 f"classified pci ({', '.join(pci_apps) or 'none'}); {len(unknown_rows)} have no owning app.",
         "rows": pci_rows},
        {"id": "cryptography", "title": "Algorithms and key strengths in use",
         "text": f"By public key: {crypto['by_public_key']}. By signature: {crypto['by_signature_algorithm']}. "
                 f"CBOM components: {len(bom.get('components', []))}.",
         "data": {"by_public_key": crypto["by_public_key"], "by_signature_algorithm": crypto["by_signature_algorithm"],
                  "certificate_authorities": crypto["certificate_authorities"]}},
        {"id": "weak", "title": "Weak or unrecognized cryptography (supports 4.2.1)",
         "text": f"{len(weak)} active certificate(s) with findings.", "rows": weak},
        {"id": "validity", "title": "Certificates expiring within 30 days (4.2.1 bullet: certificates are valid "
                                    "and not expired)",
         "text": f"{len(expiring)} PCI certificate(s).", "rows": expiring},
        {"id": "adcs", "title": "AD CS template and CA findings",
         "text": f"{len(adcs)} finding(s) from the last AD CS audits." if adcs else "No AD CS audit has been run.",
         "rows": adcs},
        {"id": "changes", "title": f"Approvals for PCI apps in the last {days} days",
         "text": f"{len(approvals)} approval request(s); each names who asked and who decided.", "rows": approvals},
        {"id": "integrity", "title": "Integrity of the audit trail",
         "text": (f"The hash chain verifies over {chain.get('events')} events." if chain.get("valid")
                  else f"The hash chain is broken at event {chain.get('broken_at')}."), "data": chain},
    ]
    return {"requirement": "PCI DSS v4.0 4.2.1.1", "status": "draft: for a person to review before an assessor sees it",
            "generated_at": now.isoformat(), "period_days": days, "organization": settings.org_name,
            "gaps": gaps, "sections": sections,
            "method": "Built by Certadillo from its inventory, CBOM, audit trail and AD CS findings; every row cites "
                      "the record it came from (certificate:N, approval:N, audit:N, adcs_finding:N)."}


def pci_markdown(pack: dict) -> str:
    """The pack as a document a reviewer can edit."""
    lines = [f"# {pack['requirement']} evidence: {pack['organization']}", "",
             f"Status: {pack['status']}. Generated {pack['generated_at'][:16].replace('T', ' ')} UTC; "
             f"period: the last {pack['period_days']} days.", "", pack["method"], ""]
    if pack["gaps"]:
        lines += ["## Gaps to resolve before submission", ""] + [f"- {g}" for g in pack["gaps"]] + [""]
    for s in pack["sections"]:
        lines += [f"## {s['title']}", "", s["text"], ""]
        rows = s.get("rows") or []
        if rows:
            cols = [k for k in rows[0] if k not in ("sans", "details")][:8]
            lines += ["| " + " | ".join(cols) + " |", "|" + " --- |" * len(cols)]
            for r in rows[:200]:
                lines.append("| " + " | ".join(str(r.get(k, "")).replace("|", "/")[:80] for k in cols) + " |")
            if len(rows) > 200:
                lines.append(f"\n{len(rows) - 200} more row(s) in the JSON version.")
            lines.append("")
    return "\n".join(lines)
