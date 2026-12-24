"""Custodians of break-glass secrets, and the emergency-unlock drill.

The secrets that recover a PKI in an emergency are held by people, not
systems: HSM PINs and partitions, the offline-root passphrase, Vault or
OpenBao unseal or recovery shares. They fail quietly. A holder leaves, nobody
re-splits the secret, and two years later the quorum cannot be met on the
night it is needed.

This module keeps a register of who holds each one (never the secret itself),
and finds three problems:

- a holder has left: marked by an IdP or HR workflow through
  `POST /api/v1/custodians/leavers`, or their Certadillo login was
  deactivated. The secret should be re-split that week;
- fewer usable holders than the quorum needs (or none to spare);
- no passed emergency-unlock drill in the last year.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from certadillo.audit.log import record
from certadillo.db import BreakGlassSecret, Custodian, Principal, UnlockDrill, as_utc

KINDS = ("hsm_pin", "hsm_partition", "offline_root_passphrase", "unseal_shares", "recovery_shares", "other")
DRILL_EVERY = timedelta(days=365)


class BreakGlassError(ValueError):
    pass


@dataclass
class State:
    secret: BreakGlassSecret
    custodians: list[Custodian]
    gone: list[Custodian]          # left, or their login was deactivated
    usable: int
    last_passed: datetime | None
    last_drill: UnlockDrill | None

    def as_dict(self) -> dict:
        s = self.secret
        gone = {c.id for c in self.gone}
        return {
            "name": s.name, "kind": s.kind, "protects": s.protects or "", "threshold": s.threshold,
            "owner": s.owner, "description": s.description or "",
            "custodians": [{"id": c.id, "holder": c.holder, "email": c.email, "principal": c.principal,
                            "share_label": c.share_label or "", "status": "left" if c.id in gone else "active",
                            "added_at": as_utc(c.added_at).isoformat()} for c in self.custodians],
            "usable": self.usable,
            "quorum": "at risk" if self.usable < s.threshold else
                      "no spare" if self.usable == s.threshold else "ok",
            "last_passed_drill": self.last_passed.isoformat() if self.last_passed else None,
            "drill_due": drill_due(self),
        }


def _norm(v: str | None) -> str:
    return (v or "").strip().lower()


def get(session, name: str) -> BreakGlassSecret:
    s = session.query(BreakGlassSecret).filter_by(name=name).one_or_none()
    if s is None:
        raise LookupError(f"break-glass secret {name} not found")
    return s


def state(session, secret: BreakGlassSecret) -> State:
    custodians = session.query(Custodian).filter_by(secret_id=secret.id).order_by(Custodian.id).all()
    inactive = {p.name for p in session.query(Principal).filter_by(active=False)}
    gone = [c for c in custodians if c.status == "left" or (c.principal and c.principal in inactive)]
    drills = session.query(UnlockDrill).filter_by(secret_id=secret.id).order_by(UnlockDrill.held_at.desc()).all()
    passed = next((as_utc(d.held_at) for d in drills if d.outcome == "passed"), None)
    return State(secret, custodians, gone, len(custodians) - len(gone), passed, drills[0] if drills else None)


def states(session) -> list[State]:
    return [state(session, s) for s in session.query(BreakGlassSecret).order_by(BreakGlassSecret.name)]


def drill_due(st: State, now: datetime | None = None) -> bool:
    now = now or datetime.now(timezone.utc)
    since = st.last_passed or as_utc(st.secret.created_at)
    return now - since >= DRILL_EVERY or st.last_passed is None and now - since >= timedelta(days=30)


def add_secret(session, actor: str, name: str, kind: str, threshold: int, protects: str = "",
               owner: str | None = None, description: str = "") -> BreakGlassSecret:
    if kind not in KINDS:
        raise BreakGlassError(f"kind must be one of {', '.join(KINDS)}")
    if threshold < 1:
        raise BreakGlassError("threshold is at least 1")
    if session.query(BreakGlassSecret).filter_by(name=name).first():
        raise BreakGlassError(f"break-glass secret {name} already exists")
    s = BreakGlassSecret(name=name, kind=kind, threshold=threshold, protects=protects or None,
                         owner=owner or None, description=description or None)
    session.add(s)
    session.flush()
    record(session, actor, "breakglass.secret.add", name,
           {"kind": kind, "threshold": threshold, "protects": protects, "owner": owner})
    return s


def add_custodian(session, actor: str, name: str, holder: str, email: str | None = None,
                  principal: str | None = None, share_label: str = "") -> Custodian:
    s = get(session, name)
    current = state(session, s).custodians
    if any(_norm(c.holder) == _norm(holder) and c.status == "active" for c in current):
        raise BreakGlassError(f"{holder} already holds {name}")
    c = Custodian(secret_id=s.id, holder=holder.strip(), email=(email or "").strip() or None,
                  principal=(principal or "").strip() or None, share_label=share_label or None, added_by=actor)
    session.add(c)
    session.flush()
    record(session, actor, "breakglass.custodian.add", name,
           {"holder": c.holder, "email": c.email, "principal": c.principal, "share": share_label})
    return c


def remove_custodian(session, actor: str, name: str, custodian_id: int, reason: str = "") -> None:
    s = get(session, name)
    c = session.get(Custodian, custodian_id)
    if c is None or c.secret_id != s.id:
        raise LookupError(f"custodian {custodian_id} of {name} not found")
    session.delete(c)
    session.flush()
    record(session, actor, "breakglass.custodian.remove", name,
           {"holder": c.holder, "share": c.share_label, "reason": reason})


def mark_leavers(session, actor: str, holders: list[str]) -> list[dict]:
    """Mark every custodian whose name, email or login matches as having
    left. Called by the IdP or HR leaver workflow; matching ignores case."""
    wanted = {_norm(h) for h in holders if _norm(h)}
    out = []
    now = datetime.now(timezone.utc)
    for c in session.query(Custodian).filter_by(status="active"):
        if wanted & {_norm(c.holder), _norm(c.email), _norm(c.principal)} - {""}:
            c.status, c.left_at = "left", now
            secret = session.get(BreakGlassSecret, c.secret_id)
            record(session, actor, "breakglass.custodian.left", secret.name,
                   {"holder": c.holder, "share": c.share_label})
            out.append({"secret": secret.name, "holder": c.holder, "share": c.share_label})
    session.flush()
    return out


def record_drill(session, actor: str, name: str, participants: list[str], outcome: str,
                 notes: str = "") -> UnlockDrill:
    """A drill passes only if at least the quorum of different current
    holders took part: the point is to prove the people who would be called
    can still unlock."""
    if outcome not in ("passed", "failed"):
        raise BreakGlassError("outcome is passed or failed")
    s = get(session, name)
    st = state(session, s)
    usable = {_norm(c.holder): c for c in st.custodians if c not in st.gone}
    for c in st.custodians:
        if c not in st.gone:
            for alias in (c.email, c.principal):
                if alias:
                    usable[_norm(alias)] = c
    present = {usable[_norm(p)].id for p in participants if _norm(p) in usable}
    unknown = [p for p in participants if _norm(p) not in usable]
    if outcome == "passed" and len(present) < s.threshold:
        raise BreakGlassError(f"a passed drill needs {s.threshold} different current holders of {name}; "
                              f"{len(present)} took part" + (f" (not current holders: {', '.join(unknown)})"
                                                             if unknown else ""))
    d = UnlockDrill(secret_id=s.id, participants=list(participants), outcome=outcome, notes=notes or None,
                    recorded_by=actor)
    session.add(d)
    session.flush()
    record(session, actor, "breakglass.drill", name,
           {"outcome": outcome, "participants": participants, "holders_present": len(present)})
    return d
