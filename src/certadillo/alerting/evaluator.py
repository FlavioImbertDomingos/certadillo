"""Built-in alert evaluation.

Prometheus + Alertmanager (deploy/prometheus/rules) is the primary alerting
path in production. This evaluator runs inside the service as well, so a
small install with no Prometheus still gets expiry alerts, and so alerts can
be routed per team using onboarding data Prometheus does not have."""
from __future__ import annotations

import hashlib
import os
from datetime import datetime, timedelta, timezone

from cryptography import x509

from certadillo.alerting.notifiers import Alert, SlackNotifier, WebhookNotifier, deliver
from certadillo.audit.log import verify_chain
from certadillo.db import (
    AdcsFinding,
    AdcsJob,
    AlertState,
    App,
    ApprovalRequest,
    Certificate,
    CertificateAuthority,
    PolicyFolder,
    RenewalCampaign,
    Team,
    as_utc,
)
from certadillo.policy.engine import grade_certificate

RUNBOOK = os.environ.get("CERTADILLO_RUNBOOK_URL", "https://github.com/FlavioImbertDomingos/certadillo/blob/main/docs/RUNBOOK.md#")
REPEAT = {"critical": timedelta(hours=4), "warning": timedelta(hours=24), "info": timedelta(days=7)}


def _fp(*parts) -> str:
    return hashlib.sha256("|".join(map(str, parts)).encode()).hexdigest()[:32]


def expiry_state(not_before, not_after, settings, now=None) -> str | None:
    """expired | critical | warning | None. Thresholds scale with lifetime so a
    24h SVID or a 47-day certificate does not warn from the moment it is issued."""
    now = now or datetime.now(timezone.utc)
    left = as_utc(not_after) - now
    lifetime = as_utc(not_after) - as_utc(not_before)
    if left <= timedelta(0):
        return "expired"
    if left <= min(timedelta(days=settings.expiry_critical_days), lifetime / 10):
        return "critical"
    if left <= min(timedelta(days=settings.expiry_warning_days), lifetime / 3):
        return "warning"
    return None


def evaluate(session, settings, policies: dict) -> list[Alert]:
    now = datetime.now(timezone.utc)
    apps = {a.id: a for a in session.query(App).all()}
    teams = {t.id: t for t in session.query(Team).all()}
    out: list[Alert] = []

    def labels_for(c: Certificate) -> dict:
        app = apps.get(c.app_id) if c.app_id else None
        team = teams.get(app.team_id) if app else None
        return {
            "serial": c.serial_hex,
            "common_name": c.common_name,
            "not_after": as_utc(c.not_after).isoformat(),
            "app": app.name if app else "",
            "team": team.name if team else "",
            "environment": app.environment if app else "",
            "location": c.location or "",
            "source": c.source,
        }

    for c in session.query(Certificate).filter(Certificate.status == "active").all():
        left = as_utc(c.not_after) - now
        lab = labels_for(c)
        where = f" at {c.location}" if c.location else ""
        state = expiry_state(c.not_before, c.not_after, settings, now)
        if c.source in ("discovered", "imported") and _is_ca(c.pem):
            state = None  # a CA certificate gets UpstreamCAExpiring, with a CA's lead time
        if state == "expired":
            out.append(Alert(_fp("expired", c.fingerprint_sha256), "CertificateExpired", "critical",
                             f"{c.common_name}{where} expired {as_utc(c.not_after):%Y-%m-%d %H:%M} UTC", lab,
                             runbook=RUNBOOK + "certificateexpired"))
        elif state == "critical":
            out.append(Alert(_fp("expiring", c.fingerprint_sha256), "CertificateExpiringSoon", "critical",
                             f"{c.common_name}{where} expires in {left.days}d {left.seconds // 3600}h", lab,
                             runbook=RUNBOOK + "certificateexpiringsoon"))
        elif state == "warning":
            out.append(Alert(_fp("expiring", c.fingerprint_sha256), "CertificateExpiringSoon", "warning",
                             f"{c.common_name}{where} expires in {left.days} days", lab,
                             runbook=RUNBOOK + "certificateexpiringsoon"))
        if c.source in ("discovered", "imported"):
            cert = x509.load_pem_x509_certificate(c.pem.encode())
            weak = [f for f in grade_certificate(cert, policies) if f[0] in ("weak_key", "weak_signature")]
            if weak:
                out.append(Alert(_fp("weak", c.fingerprint_sha256), "WeakCryptography", "warning",
                                 f"{c.common_name}{where}: " + ", ".join(m for _, m in weak), lab,
                                 runbook=RUNBOOK + "weakcryptography"))
            if not c.app_id:
                out.append(Alert(_fp("unmanaged", c.fingerprint_sha256), "UnmanagedCertificate", "info",
                                 f"{c.common_name}{where} has no owner; assign it to an onboarded app", lab,
                                 runbook=RUNBOOK + "unmanagedcertificate"))

    from certadillo.ca import rollover

    plan_by_ca = {pl.ca: pl for pl in rollover.plans(session, settings, policies, now)}
    for ca in session.query(CertificateAuthority).all():
        cert = x509.load_pem_x509_certificate(ca.cert_pem.encode())
        left = cert.not_valid_after_utc - now
        who = rollover.responsibility(session, settings, policies, ca, plan_by_ca)
        pl = plan_by_ca.get(ca.name)
        if ca.standby or (pl is not None and pl.state == "switched"):
            pass  # a standby successor, or a replaced CA: nothing new will depend on it
        elif ca.is_root and (pl is None) and left < timedelta(days=settings.root_expiry_warn_days):
            # a root lives in trust stores and devices: years of warning, and
            # a person always acts (see the root rollover in ca/rootroll.py)
            sev = "critical" if left < timedelta(days=settings.root_expiry_critical_days) else "warning"
            msg = (f"root CA {ca.name} expired on {cert.not_valid_after_utc:%Y-%m-%d %H:%M} UTC"
                   if left <= timedelta(0) else f"root CA {ca.name} expires in {left.days} days")
            out.append(Alert(_fp("ca", ca.name), "CAExpiring", sev, f"{msg}; {who['detail']}",
                             {"ca": ca.name, "action": who["action"], "owner": who["owner"], "kind": "root"},
                             runbook=RUNBOOK + "caexpiring"))
        elif not ca.is_root and left < timedelta(days=365):
            sev = "critical" if left < timedelta(days=180) else "warning"
            if who["action"] == "automatic" and left > timedelta(0):
                sev = "info"  # on track: the successor is approved or will be asked for in time
            msg = (f"CA {ca.name} expired on {cert.not_valid_after_utc:%Y-%m-%d %H:%M} UTC"
                   if left <= timedelta(0) else f"CA {ca.name} expires in {left.days} days")
            out.append(Alert(_fp("ca", ca.name), "CAExpiring", sev, f"{msg}; {who['detail']}",
                             {"ca": ca.name, "action": who["action"], "owner": who["owner"]},
                             runbook=RUNBOOK + "caexpiring"))
        if pl is not None and pl.state in ("due", "awaiting_approval"):
            late = now >= pl.switch_at - timedelta(days=settings.ca_rollover_margin_days)
            rule = "CARolloverAwaitingApproval" if pl.state == "awaiting_approval" else "CARolloverDue"
            out.append(Alert(_fp("rollover", ca.name), rule, "critical" if late else "warning",
                             f"issuing CA {ca.name}: {who['detail']}",
                             {"ca": ca.name, "action": "person", "owner": who["owner"],
                              **({"approval_id": str(pl.approval_id)} if pl.approval_id else {})},
                             runbook=RUNBOOK + "carollover"))
        if ca.signer_type == "offline":
            # the root CRL is signed in the offline ceremony and imported; warn a
            # month ahead so there is time to book the ceremony
            crl = x509.load_der_x509_crl(ca.crl_der) if ca.crl_der else None
            left = (crl.next_update_utc - now) if crl is not None and crl.next_update_utc else None
            if left is None or left < timedelta(days=30):
                sev = "critical" if left is None or left < timedelta(days=7) else "warning"
                msg = (f"offline CA {ca.name} has no imported CRL" if crl is None else
                       f"offline CA {ca.name}'s CRL " + ("expired" if left.total_seconds() <= 0 else
                                                         f"expires in {left.days} days")
                       + "; sign a new one in the offline ceremony and import it")
                out.append(Alert(_fp("crl", ca.name), "CRLStale", sev, msg, {"ca": ca.name},
                                 runbook=RUNBOOK + "crlstale"))
        elif not ca.is_root:
            last = as_utc(ca.crl_last_generated)
            if last is None or now - last > timedelta(hours=settings.crl_interval_hours * 2):
                out.append(Alert(_fp("crl", ca.name), "CRLStale", "critical",
                                 f"CRL for {ca.name} has not been published since {last or 'never'}",
                                 {"ca": ca.name}, runbook=RUNBOOK + "crlstale"))

    chain = verify_chain(session)
    if not chain["valid"]:
        out.append(Alert(_fp("audit"), "AuditChainBroken", "critical",
                         f"audit hash chain broken at event {chain['broken_at']}", {},
                         runbook=RUNBOOK + "auditchainbroken"))

    out.extend(_issuing_ca_alerts(session, policies, now))
    out.extend(_chain_ca_alerts(session, now, apps, teams, policies))
    out.extend(_integrity_alerts(session, settings, now))
    out.extend(_self_dependency_alerts(session, settings, now))
    out.extend(_break_glass_alerts(session, now))
    out.extend(_ca_key_alerts(session, settings, policies))

    for camp in session.query(RenewalCampaign).filter_by(status="active").all():
        if now > as_utc(camp.window_end):
            from certadillo.enrollment.ari import campaign_status

            st = campaign_status(session, camp)
            left = st["counts"]["remaining"]
            if left:
                owners = sorted({c["team"] for c in st["certificates"] if c["state"] == "remaining" and c["team"]})
                out.append(Alert(_fp("campaign", camp.id), "RenewalCampaignOverdue", "critical",
                                 f"renewal campaign '{camp.name}' passed its deadline with {left} certificate(s) "
                                 f"not replaced" + (f" (teams: {', '.join(owners)})" if owners else ""),
                                 {"campaign": camp.id}, runbook=RUNBOOK + "renewalcampaignoverdue"))

    run_id, adcs_findings = _latest_adcs(session)
    for f in adcs_findings:
        if f.severity not in ("critical", "high"):
            continue
        sev = "critical" if f.severity == "critical" else "warning"
        out.append(Alert(_fp("adcs", f.object_type, f.object_name, f.esc), "AdcsTemplateVulnerable", sev,
                         f"{f.esc} on {f.object_type} '{f.object_name}': {f.title}",
                         {"esc": f.esc, "object": f.object_name, "object_type": f.object_type, "run": run_id},
                         runbook=RUNBOOK + "adcstemplatevulnerable"))

    for job in session.query(AdcsJob).filter(AdcsJob.status.in_(["pending", "claimed"])).all():
        if now - as_utc(job.created_at) > timedelta(hours=1):
            out.append(Alert(_fp("adcsjob", job.id), "AdcsGatewayJobStuck", "warning",
                             f"AD CS gateway {job.job_type} job #{job.id} still {job.status} after "
                             f"{(now - as_utc(job.created_at)).seconds // 3600 + 1}h; check the gateway worker",
                             {"job": job.id, "type": job.job_type}, runbook=RUNBOOK + "adcsgatewayjobstuck"))

    from certadillo.db import DiscoveryFinding, DiscoveryRun, Installation, ProvisioningTarget

    if settings.audit_ship:
        from certadillo.audit.shipping import lag

        for row in lag(session, settings):
            stale = row["oldest_unsent"] and now - datetime.fromisoformat(row["oldest_unsent"]) > timedelta(minutes=15)
            if row["failures"] or stale:
                chain_break = "chain break" in (row["last_error"] or "")
                out.append(Alert(_fp("auditship", row["sink"]), "AuditShippingFailing",
                                 "critical" if chain_break or row["failures"] >= 5 else "warning",
                                 f"audit events are not reaching {row['sink']}: {row['behind']} behind"
                                 + (f"; {row['last_error'][:160]}" if row["last_error"] else ""),
                                 {"sink": row["sink"]}, runbook=RUNBOOK + "auditshippingfailing"))

    for f in session.query(DiscoveryFinding).filter_by(status="open").all():
        if f.kind == "key_readable":
            out.append(Alert(_fp("finding", f.key), "PrivateKeyExposed", "critical",
                             f"private key {f.location} is readable by every user on the host "
                             f"(mode {f.detail.get('mode')})", {"location": f.location},
                             runbook=RUNBOOK + "privatekeyexposed"))
        elif f.kind == "unknown_public_cert":
            names = ", ".join(f.detail.get("dns_names", [])[:3])
            out.append(Alert(_fp("finding", f.key), "UnknownPublicCertificate", "warning",
                             f"public certificate for {names} from {f.detail.get('issuer')} was not issued "
                             f"through Certadillo (serial {f.detail.get('serial')})",
                             {"serial": f.detail.get("serial"), "issuer": f.detail.get("issuer") or ""},
                             runbook=RUNBOOK + "unknownpubliccertificate"))
        elif f.kind in SSH_RULES:
            rule, sev, what = SSH_RULES[f.kind]
            d = f.detail or {}
            who = f"{d.get('account') or 'host key'}@{d.get('host')}" if d.get("host") else f.location
            out.append(Alert(_fp("finding", f.key), rule, sev,
                             f"SSH key {d.get('fingerprint')} ({d.get('key_type')} {d.get('bits') or ''}) {what}: "
                             f"{who if f.kind != 'ssh_shared_key' else f.location}",
                             {"fingerprint": d.get("fingerprint") or "", "location": f.location or ""},
                             runbook=RUNBOOK + rule.lower()))
    latest: dict[str, DiscoveryRun] = {}
    for r in session.query(DiscoveryRun).order_by(DiscoveryRun.id).all():
        latest[r.source] = r
    for name, r in latest.items():
        if r.status == "failed":
            out.append(Alert(_fp("discovery", name), "DiscoverySourceFailing", "warning",
                             f"discovery source {name} failed: {(r.error or '')[:160]}", {"source": name},
                             runbook=RUNBOOK + "discoverysourcefailing"))

    for inst in session.query(Installation).filter_by(status="failed").all():
        target = session.get(ProvisioningTarget, inst.target_id)
        owner = session.get(App, inst.app_id)
        team = teams.get(owner.team_id) if owner else None
        sev = "critical" if inst.failures >= 3 else "warning"
        out.append(Alert(_fp("provisioning", inst.id), "ProvisioningFailed", sev,
                         f"pushing {inst.common_name} to {target.name if target else inst.target_id} failed "
                         f"{inst.failures} time(s): {(inst.last_error or '')[:160]}",
                         {"installation": inst.id, "target": target.name if target else None,
                          "team": team.name if team else ""},
                         runbook=RUNBOOK + "provisioningfailed"))

    for req in session.query(ApprovalRequest).filter_by(status="pending").all():
        if now - as_utc(req.created_at) > timedelta(hours=24):
            out.append(Alert(_fp("approval", req.id), "ApprovalPending", "warning",
                             f"approval #{req.id} ({req.action}) waiting since {as_utc(req.created_at):%Y-%m-%d}",
                             {"approval": req.id}, runbook=RUNBOOK + "approvalpending"))
    return out


SSH_RULES = {
    "ssh_weak_key": ("SshKeyWeak", "warning", "is too weak"),
    "ssh_shared_key": ("SshKeyShared", "warning", "is authorized in more than one place"),
    "ssh_root_unrestricted": ("SshRootKeyUnrestricted", "warning", "logs in as root from anywhere"),
    "ssh_orphaned_key": ("SshKeyOrphaned", "warning", "belongs to an account that does not exist"),
    "ssh_rotation_due": ("SshKeyRotationDue", "info", "has not changed in over a year"),
}
PRIVILEGED_ROLES = {"admin", "approver", "gateway"}


def _ca_key_alerts(session, settings, policies) -> list[Alert]:
    """CA keys held outside the process (Vault, HSM) that cannot sign, or whose
    protection was weakened. Software keys are always loadable and skipped."""
    from certadillo.db import CertificateAuthority
    from certadillo.runtime import get_runtime

    if not session.query(CertificateAuthority).filter(~CertificateAuthority.key_ref.like("file:%")).first():
        return []
    from certadillo.ca.authority import CAService

    ca_service = CAService(session, get_runtime().keystore, settings, policies)
    out = []
    for h in ca_service.key_health():
        if h["backend"] != "file" and not h["ok"]:
            out.append(Alert(_fp("cakey", h["ca"]), "CAKeyUnhealthy", "critical",
                             f"CA {h['ca']} ({h['backend']}): " + "; ".join(h["problems"]),
                             {"ca": h["ca"], "backend": h["backend"]}, runbook=RUNBOOK + "cakeyunhealthy"))
    return out


def _integrity_alerts(session, settings, now) -> list[Alert]:
    """Rows changed outside the application, a rewritten audit history, and new
    privileged credentials (the first thing an intruder creates)."""
    from certadillo import integrity
    from certadillo.audit.log import load_anchors, verify_against_anchors
    from certadillo.db import AuditEvent

    out: list[Alert] = []
    for item in integrity.scan(session):
        out.append(Alert(_fp("seal", item["kind"], item["id"]), "IntegritySealBroken", "critical",
                         f"{item['kind']} {item['label']}: {item['problem']}; it was changed outside Certadillo",
                         {"kind": item["kind"], "id": item["id"]}, runbook=RUNBOOK + "integritysealbroken"))

    path = settings.audit_anchor_file
    if path:
        import os

        if os.path.exists(path):
            res = verify_against_anchors(session, load_anchors(path))
            if res["chain_valid"] and res["mismatches"]:
                first = res["mismatches"][0]
                out.append(Alert(_fp("anchor"), "AuditAnchorMismatch", "critical",
                                 f"the audit history no longer matches {len(res['mismatches'])} saved anchor(s); "
                                 f"first at event {first['event_id']}: {first['problem']}",
                                 {"mismatches": len(res["mismatches"])}, runbook=RUNBOOK + "auditanchormismatch"))

    since = now - timedelta(hours=24)
    for ev in session.query(AuditEvent).filter(AuditEvent.action == "principal.create", AuditEvent.ts >= since):
        role = (ev.details or {}).get("role")
        if role in PRIVILEGED_ROLES and ev.actor != "system":
            out.append(Alert(_fp("privileged", ev.id), "PrivilegedPrincipalCreated", "warning",
                             f"{ev.actor} created {role} credential '{ev.target}'; confirm it was expected",
                             {"principal": ev.target, "role": role, "by": ev.actor},
                             runbook=RUNBOOK + "privilegedprincipalcreated"))
    return out


def _latest_adcs(session):
    """Findings from the most recent AD CS audit run only."""
    row = session.query(AdcsFinding).order_by(AdcsFinding.created_at.desc()).first()
    if row is None:
        return None, []
    return row.run_id, session.query(AdcsFinding).filter_by(run_id=row.run_id).all()


def reconcile(session, settings, policies: dict, notifiers: list, team_notifier_factory=None) -> dict:
    """Update alert state, send new/repeat/resolved notifications."""
    now = datetime.now(timezone.utc)
    firing = {a.fingerprint: a for a in evaluate(session, settings, policies)}
    to_send: list[Alert] = []
    known = {s.fingerprint: s for s in session.query(AlertState).all()}

    for fp, a in firing.items():
        st = known.get(fp)
        if st is None or st.resolved_at is not None:
            if st is None:
                st = AlertState(fingerprint=fp, rule=a.rule, severity=a.severity, summary=a.summary, labels=a.labels)
                session.add(st)
            st.resolved_at = None
            st.first_seen = now
            st.last_notified = now
            to_send.append(a)
        else:
            st.summary, st.labels = a.summary, a.labels
            if st.severity != a.severity or now - as_utc(st.last_notified or st.first_seen) >= REPEAT[a.severity]:
                st.severity = a.severity
                st.last_notified = now
                to_send.append(a)

    for fp, st in known.items():
        if fp not in firing and st.resolved_at is None:
            st.resolved_at = now
            to_send.append(Alert(fp, st.rule, st.severity, st.summary, st.labels, status="resolved"))
    session.flush()

    for n in notifiers:
        deliver(n, to_send)
    # Per-team routing from onboarding data.
    by_team: dict[str, list[Alert]] = {}
    for a in to_send:
        if a.labels.get("team"):
            by_team.setdefault(a.labels["team"], []).append(a)
    for team_name, alerts in by_team.items():
        team = session.query(Team).filter_by(name=team_name).one_or_none()
        url = team_webhook_url(team, settings) if team else None
        if url:
            factory = team_notifier_factory or _team_notifier
            deliver(factory(url), alerts)
    return {"firing": len(firing), "notified": len(to_send)}


def team_webhook_url(team, settings) -> str | None:
    """The team's alert webhook, decrypted (legacy rows may be plaintext)."""
    if team.webhook_enc:
        from certadillo.crypto.fieldcipher import get_cipher

        try:
            return get_cipher(settings).decrypt_str(team.webhook_enc)
        except Exception:  # noqa: BLE001 - an undecryptable webhook just means no team notification
            return None
    return team.webhook_url


def _team_notifier(url: str):
    return SlackNotifier(url) if "hooks.slack.com" in url else WebhookNotifier(url)


# ------------------------------------------------------------------ issuing CAs running out
def _is_ca(pem: str) -> bool:
    try:
        cert = x509.load_pem_x509_certificate(pem.encode())
        return cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    except (x509.ExtensionNotFound, ValueError):
        return False


def _break_glass_alerts(session, now) -> list[Alert]:
    """Break-glass secrets whose holders have left, whose quorum can no
    longer be met, or that have not been drilled for a year."""
    from certadillo import breakglass

    out = []
    for st in breakglass.states(session):
        s = st.secret
        lab = {"secret": s.name, "kind": s.kind, "action": "person", "owner": s.owner or "unassigned"}
        quorum = f"{st.usable} usable holder(s) for a quorum of {s.threshold}"
        for c in st.gone:
            why = "has left" if c.status == "left" else f"lost their login ({c.principal} was deactivated)"
            out.append(Alert(_fp("custodianleft", s.name, c.id), "CustodianLeft", "critical",
                             f"{c.holder}, who holds {s.name}" + (f" share {c.share_label}" if c.share_label else "")
                             + f" ({s.protects or s.kind}), {why}: re-split it this week and remove them from the "
                             f"register; {quorum} remain (owner: {lab['owner']})",
                             {**lab, "holder": c.holder}, runbook=RUNBOOK + "custodianleft"))
        if st.usable <= s.threshold:
            sev = "critical" if st.usable < s.threshold else "warning"
            what = ("cannot be unlocked by the remaining holders" if st.usable < s.threshold
                    else "has no spare holder: one more absence and it cannot be unlocked")
            out.append(Alert(_fp("bgquorum", s.name), "BreakGlassQuorumAtRisk", sev,
                             f"break-glass secret {s.name} ({s.protects or s.kind}) {what}; {quorum} "
                             f"(owner: {lab['owner']})", lab, runbook=RUNBOOK + "breakglassquorumatrisk"))
        if breakglass.drill_due(st, now):
            when = (f"the last passed drill was on {st.last_passed:%Y-%m-%d}" if st.last_passed
                    else "it has never been drilled")
            out.append(Alert(_fp("bgdrill", s.name), "EmergencyUnlockDrillDue", "warning",
                             f"break-glass secret {s.name}: {when}; hold an emergency-unlock drill with "
                             f"{s.threshold} current holders and record it (owner: {lab['owner']})",
                             lab, runbook=RUNBOOK + "emergencyunlockdrilldue"))
    return out


def _self_dependency_alerts(session, settings, now) -> list[Alert]:
    """Certadillo's own access chains to one of its own CAs: if that CA
    expires, Certadillo may be unable to log in or connect, and so unable to
    renew the very thing that broke."""
    from certadillo import selfdeps

    out = []
    owners = {ca.name: ca.owner for ca in session.query(CertificateAuthority).all()}
    for d in selfdeps.current(session, settings):
        left = d.ca_not_after - now
        sev = "critical" if left < timedelta(days=90) else "warning"
        owner = owners.get(d.ca) or "unassigned"
        out.append(Alert(_fp("selfdep", d.source, d.ca), "SelfDependency", sev,
                         f"{d.sentence()}. If it expires, Certadillo may be unable to reach what it needs to renew "
                         "it; issue that credential from a CA outside Certadillo, or keep a break-glass path",
                         {"ca": d.ca, "source": d.source, "action": "person", "owner": owner},
                         runbook=RUNBOOK + "selfdependency"))
    return out


def _owner(ca) -> dict:
    return {"action": "person", "owner": ca.owner or "unassigned"}


def _issuing_ca_alerts(session, policies: dict, now) -> list[Alert]:
    """Local issuance that has stopped, or is cutting certificates short.

    A certificate cannot outlive the CA that signs it, so once every valid
    issuing CA expires sooner than a profile's maximum validity, new
    certificates of that profile come out shorter than asked, and on the CA's
    last day they cannot be issued at all. This fires as soon as that window
    opens, which for a 90-day profile is 90 days before the CA expires."""
    from certadillo.ca.authority import max_local_validity, path_length, valid_issuing_cas

    out: list[Alert] = []
    longest = max_local_validity(policies)
    valid = valid_issuing_cas(session, now)
    issuing = [ca for ca in session.query(CertificateAuthority).filter_by(is_root=False) if path_length(ca) == 0]
    if issuing and not valid:
        owners = sorted({ca.owner for ca in issuing if ca.owner}) or ["unassigned"]
        out.append(Alert(_fp("noissuing"), "NoValidIssuingCA", "critical",
                         "no issuing CA is valid: every one has expired or is not valid yet, so the local CA "
                         "cannot issue or renew any certificate; create a successor issuing CA "
                         f"(owner: {', '.join(owners)})", {"action": "person", "owner": ", ".join(owners)},
                         runbook=RUNBOOK + "novalidissuingca"))
    elif valid and longest:
        profile, need = longest
        ca, cert = max(valid, key=lambda t: t[1].not_valid_after_utc)
        left = cert.not_valid_after_utc - now
        if left < need:
            out.append(Alert(_fp("truncate", ca.name), "IssuanceTruncated", "critical",
                             f"issuing CA {ca.name} expires in {left.days} days, sooner than the {need.days}-day "
                             f"maximum of profile {profile}: new certificates are being cut short, and none can be "
                             f"issued after {cert.not_valid_after_utc:%Y-%m-%d %H:%M} UTC; create a successor issuing CA",
                             {"ca": ca.name, "profile": profile, **_owner(ca)}, runbook=RUNBOOK + "issuancetruncated"))
    # a policy folder pinned to one issuing CA does not move to a successor on its own
    by_name = {ca.name: ca for ca in issuing}
    for folder in session.query(PolicyFolder).all():
        pin = ((folder.settings or {}).get("issuing_ca") or {}).get("value")
        ca = by_name.get(pin)
        if ca is None:
            continue
        cert = x509.load_pem_x509_certificate(ca.cert_pem.encode())
        left = cert.not_valid_after_utc - now
        if left <= timedelta(0) or cert.not_valid_before_utc > now:
            out.append(Alert(_fp("pinexpired", folder.id, ca.name), "PinnedIssuingCAUnusable", "critical",
                             f"policy folder {folder.name} is pinned to issuing CA {ca.name}, which "
                             + ("has expired" if left <= timedelta(0) else "is not valid yet")
                             + "; its apps cannot get certificates until the folder points at a valid issuing CA",
                             {"ca": ca.name, "folder": folder.name, **_owner(ca)}, runbook=RUNBOOK + "novalidissuingca"))
        elif longest and left < longest[1]:
            out.append(Alert(_fp("pintruncate", folder.id, ca.name), "IssuanceTruncated", "critical",
                             f"policy folder {folder.name} is pinned to issuing CA {ca.name}, which expires in "
                             f"{left.days} days: its new certificates are being cut short; point the folder at a "
                             f"successor issuing CA", {"ca": ca.name, "folder": folder.name, **_owner(ca)},
                             runbook=RUNBOOK + "issuancetruncated"))
    return out


# ------------------------------------------------------------------ CA certificates Certadillo does not hold
def _chain_ca_alerts(session, now, apps: dict, teams: dict, policies: dict | None = None) -> list[Alert]:
    """CA certificates that certificates in the inventory depend on, other
    than Certadillo's own CAs (those get CAExpiring): the chains returned by
    upstream issuers (Vault and OpenBao PKI, ACME CAs, DigiCert, AWS Private
    CA, EJBCA) and CA certificates found by discovery or import. A leaf that
    is in date still fails to validate once a CA above it expires, so these
    warn a year ahead, like CAExpiring."""
    from certadillo.ca.authority import fingerprint

    own = {fingerprint(x509.load_pem_x509_certificate(ca.cert_pem.encode()))
           for ca in session.query(CertificateAuthority).all()}
    found: dict[str, dict] = {}

    def entry(cert: x509.Certificate, fp: str) -> dict:
        return found.setdefault(fp, {"cert": cert, "via": set(), "leaves": 0, "teams": set(), "locations": set()})

    active = session.query(Certificate).filter(Certificate.status == "active").all()
    for c in active:
        if c.chain_pem:
            try:
                chain = x509.load_pem_x509_certificates(c.chain_pem.encode())
            except ValueError:
                continue
            for ca_cert in chain:
                fp = fingerprint(ca_cert)
                if fp in own:
                    continue
                e = entry(ca_cert, fp)
                e["via"].add(c.backend or c.source)
                e["leaves"] += 1
                app = apps.get(c.app_id) if c.app_id else None
                if app and teams.get(app.team_id):
                    e["teams"].add(teams[app.team_id].name)
        elif c.source in ("discovered", "imported") and c.fingerprint_sha256 not in own and _is_ca(c.pem):
            e = entry(x509.load_pem_x509_certificate(c.pem.encode()), c.fingerprint_sha256)
            e["via"].add(c.source)
            if c.location:
                e["locations"].add(c.location)

    out: list[Alert] = []
    for fp, e in found.items():
        cert = e["cert"]
        left = cert.not_valid_after_utc - now
        if left >= timedelta(days=365):
            continue
        sev = "critical" if left < timedelta(days=180) else "warning"
        cn = cert.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)
        name = cn[0].value if cn else cert.subject.rfc4514_string()
        via = ", ".join(sorted(e["via"]))
        issuers = (policies or {}).get("issuers") or {}
        owners = sorted({(issuers.get(v) or {}).get("owner") for v in e["via"]} - {None})
        owner = ", ".join(owners) or "unassigned"
        if left <= timedelta(0):
            msg = f"CA certificate {name} ({via}) expired on {cert.not_valid_after_utc:%Y-%m-%d %H:%M} UTC"
        else:
            msg = f"CA certificate {name} ({via}) expires in {left.days} days"
        if e["leaves"]:
            msg += (f"; {e['leaves']} active certificate(s) chain to it"
                    + (f" (teams: {', '.join(sorted(e['teams']))})" if e["teams"] else "")
                    + " and stop validating when it expires, whatever their own dates; renew it at its CA")
        elif e["locations"]:
            msg += f"; found at {', '.join(sorted(e['locations']))}"
        msg += (f"; needs a person: {owner} renews it at the upstream CA" if owners else
                "; needs a person, and nobody is named: set `owner:` on the issuer in policies.yaml")
        out.append(Alert(_fp("chainca", fp), "UpstreamCAExpiring", sev, msg,
                         {"action": "person", "owner": owner, "ca_fingerprint": fp, "subject": cert.subject.rfc4514_string(), "via": via,
                          "not_after": cert.not_valid_after_utc.isoformat(), "certificates": str(e["leaves"])},
                         runbook=RUNBOOK + "upstreamcaexpiring"))
    return out
