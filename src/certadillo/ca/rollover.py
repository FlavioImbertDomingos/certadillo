"""Approve-ahead rollover of issuing CAs, and who acts when a CA runs out.

The successor of an issuing CA still needs two people, as it always has: the
application's own credentials should not be enough to mint an intermediate.
What changes is when they act. Instead of at the last minute, the approval is
asked for when the CA passes half its life:

1. due: housekeeping opens a `create_ca` approval for a successor, marked
   standby and needing two different approvers (or, when the server cannot
   sign with the parent, raises a ceremony task for the CA's owner);
2. standby: once approved, the successor exists but signs nothing;
3. switch: when the old CA has less life left than the longest local profile
   plus a margin, the successor becomes the issuing CA. The old one keeps
   publishing CRLs and answering OCSP until its last certificate expires.

`responsibility()` gives every CA expiry alert its answer to "who acts":
either it renews automatically (and when it last did), or it needs a person,
named by the CA's owner.
"""
from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

from cryptography import x509

from certadillo.audit.log import record
from certadillo.db import ApprovalRequest, CertificateAuthority, as_utc

log = logging.getLogger("certadillo.ca.rollover")

REQUESTER = "system:ca-rollover"
APPROVERS_NEEDED = 2


@dataclass
class Plan:
    ca: str
    owner: str | None
    parent: str | None
    not_before: datetime
    not_after: datetime
    due_at: datetime          # when the successor should be asked for
    switch_at: datetime       # when the successor takes over
    mode: str                 # approval | ceremony | off
    state: str                # ok | due | awaiting_approval | standby | switched
    successor: str | None = None
    successor_created: datetime | None = None
    approval_id: int | None = None
    approvals_missing: int = 0
    notes: list[str] = field(default_factory=list)

    def as_dict(self) -> dict:
        d = dict(self.__dict__)
        for k in ("not_before", "not_after", "due_at", "switch_at", "successor_created"):
            d[k] = d[k].isoformat() if d[k] else None
        d["command"] = self.command()
        return d

    def command(self) -> str | None:
        """What the owner runs when a person has to create the successor."""
        if self.mode != "ceremony" or self.state not in ("ok", "due"):
            return None
        name = next_name(self.ca)
        if self.notes and "offline" in self.notes[0]:
            return (f"certadillo ca offline-csr --name {name} --operator NAME --witness NAME, sign it at the "
                    f"offline root, then certadillo ca import-issuing --name {name} --standby --successor-of {self.ca}")
        return (f"certadillo ca create-issuing --name {name} --parent {self.parent} --standby "
                f"--successor-of {self.ca} --operator NAME --witness NAME")


def next_name(name: str, taken: set[str] | None = None) -> str:
    """issuing-ca-1 -> issuing-ca-1-r2 -> issuing-ca-1-r3"""
    m = re.fullmatch(r"(.*)-r(\d+)", name)
    base, n = (m.group(1), int(m.group(2)) + 1) if m else (name, 2)
    taken = taken or set()
    while f"{base}-r{n}" in taken:
        n += 1
    return f"{base}-r{n}"


def key_alg(cert: x509.Certificate) -> str:
    """The `alg` argument that makes a key like this CA's."""
    from certadillo.policy.engine import describe_cert_key

    kind, bits, _ = describe_cert_key(cert)
    if kind == "ec":
        return {256: "ec-p256", 384: "ec-p384"}.get(bits, "ec-p384")
    if kind == "rsa":
        return "rsa-4096" if bits >= 4096 else "rsa-3072"
    if kind.startswith("ml-dsa"):
        return "ml-dsa-87" if "87" in kind else "ml-dsa-65"
    return "ec-p384"


def _cert(ca: CertificateAuthority) -> x509.Certificate:
    return x509.load_pem_x509_certificate(ca.cert_pem.encode())


def _pending(session, ca_name: str) -> ApprovalRequest | None:
    for req in session.query(ApprovalRequest).filter_by(action="create_ca", status="pending"):
        if (req.payload or {}).get("successor_of") == ca_name:
            return req
    return None


def plans(session, settings, policies: dict, now: datetime | None = None) -> list[Plan]:
    """The rollover state of each local issuing CA that is valid now and has
    not been replaced yet (a standby successor does not count as replaced)."""
    from certadillo.ca.authority import max_local_validity, path_length

    now = now or datetime.now(timezone.utc)
    longest = max_local_validity(policies)
    need = longest[1] if longest else timedelta(0)
    margin = timedelta(days=settings.ca_rollover_margin_days)
    cas = session.query(CertificateAuthority).filter_by(is_root=False).all()
    successors = {c.successor_of: c for c in cas if c.successor_of}
    out = []
    for ca in cas:
        if ca.standby or path_length(ca) != 0:
            continue
        cert = _cert(ca)
        nb, na = cert.not_valid_before_utc, cert.not_valid_after_utc
        if now >= na:
            continue
        succ = successors.get(ca.name)
        if succ is not None and not succ.standby:
            st = "switched"
        elif succ is not None:
            st = "standby"
        else:
            st = None
        parent = session.get(CertificateAuthority, ca.parent_id) if ca.parent_id else None
        if parent is not None and parent.is_root:
            # after a root rollover, successors are made under the new root
            newer = session.query(CertificateAuthority).filter_by(successor_of=parent.name, is_root=True,
                                                                  standby=False).one_or_none()
            if newer is not None:
                parent = newer
        mode = settings.ca_rollover if settings.ca_rollover in ("approval", "ceremony", "off") else "approval"
        notes = []
        if parent is not None and parent.signer_type == "offline" and mode != "off":
            mode = "ceremony"
            notes.append(f"the parent {parent.name} is offline: the successor is signed in the offline ceremony")
        # Ask at half life, or earlier if the longest profile needs it: the
        # approvers get at least the margin, and a month on top, to act.
        # A CA that lives shorter than that is asked for at once, and its
        # successor takes over as soon as it is approved.
        due = max(nb, min(nb + (na - nb) / 2, na - need - margin - timedelta(days=30)))
        switch = max(due, na - need - margin)
        p = Plan(ca=ca.name, owner=ca.owner, parent=parent.name if parent else None, not_before=nb,
                 not_after=na, due_at=due, switch_at=switch, mode=mode, state=st or "ok", notes=notes)
        if succ is not None:
            p.successor, p.successor_created = succ.name, as_utc(succ.created_at)
        elif mode != "off":
            req = _pending(session, ca.name)
            if req is not None:
                p.state, p.approval_id = "awaiting_approval", req.id
                p.successor = (req.payload or {}).get("name")
                done = len((req.payload or {}).get("approved_by") or [])
                p.approvals_missing = max(int((req.payload or {}).get("required_approvals", 1)) - done, 0)
            elif now >= due:
                p.state = "due"
        out.append(p)
    return out


def tick(platform, now: datetime | None = None) -> dict:
    """The housekeeping step: ask for successors that are due, and switch to
    standby successors whose time has come. Returns what it did."""
    s, settings = platform.s, platform.settings
    now = now or datetime.now(timezone.utc)
    done = {"requested": [], "switched": []}
    taken = {c.name for c in s.query(CertificateAuthority).all()}
    taken |= {(r.payload or {}).get("name") for r in s.query(ApprovalRequest).filter_by(action="create_ca")}
    for p in plans(s, settings, platform.policies, now):
        if p.state == "due" and p.mode == "approval":
            ca = platform.ca.get(p.ca)
            cert = _cert(ca)
            name = next_name(p.ca, taken)
            taken.add(name)
            life_years = round((p.not_after - p.not_before).days / 365, 2)
            payload = {"name": name, "parent": p.parent, "years": life_years, "alg": key_alg(cert),
                       "standby": True, "successor_of": p.ca, "required_approvals": APPROVERS_NEEDED,
                       "approved_by": [], "owner": p.owner}
            req = ApprovalRequest(action="create_ca", payload=payload, requested_by=REQUESTER)
            s.add(req)
            s.flush()
            record(s, REQUESTER, "ca.rollover.requested", p.ca,
                   {"successor": name, "approval": req.id, "switch_at": p.switch_at.isoformat(),
                    "owner": p.owner})
            done["requested"].append({"ca": p.ca, "successor": name, "approval_id": req.id})
        elif p.state == "standby" and now >= p.switch_at:
            switch(platform, p.ca, actor=REQUESTER)
            done["switched"].append({"ca": p.ca, "successor": p.successor})
    return done


def switch(platform, ca_name: str, actor: str) -> CertificateAuthority:
    """Make the standby successor of `ca_name` the issuing CA. The old CA is
    left as it is: valid, publishing CRLs, answering OCSP for what it signed."""
    s = platform.s
    succ = s.query(CertificateAuthority).filter_by(successor_of=ca_name, standby=True).one_or_none()
    if succ is None:
        raise LookupError(f"CA {ca_name} has no standby successor")
    cert = _cert(succ)
    now = datetime.now(timezone.utc)
    if not cert.not_valid_before_utc <= now < cert.not_valid_after_utc:
        raise ValueError(f"successor {succ.name} is not valid now")
    succ.standby = False
    if not succ.crl_der and not succ.is_root:
        platform.ca.generate_crl(succ)  # a root's CRL is signed when first asked for (or at the ceremony)
    s.flush()
    record(s, actor, "ca.root.activate" if succ.is_root else "ca.rollover.switch", ca_name,
           {"successor": succ.name})
    log.info("issuing CA %s replaced by %s", ca_name, succ.name)
    return succ


def responsibility(session, settings, policies: dict, ca: CertificateAuthority,
                   plan_by_ca: dict[str, Plan] | None = None) -> dict:
    """Who acts before this CA runs out: {"action": "automatic"|"person",
    "owner": name or "unassigned", "detail": a sentence for the alert}."""
    owner = ca.owner or "unassigned"
    nobody = "" if ca.owner else "; nobody is named as its owner: set one with `certadillo ca set-owner`"
    p = (plan_by_ca or {}).get(ca.name)
    if ca.is_root:
        newer = session.query(CertificateAuthority).filter_by(successor_of=ca.name, is_root=True).one_or_none()
        if newer is not None and newer.standby:
            return {"action": "person", "owner": owner,
                    "detail": f"successor root {newer.name} is published but on standby: once trust stores and "
                              f"devices trust it, activate it (`certadillo ca root-activate {ca.name}`) so new "
                              f"issuing CAs are made under it (owner: {owner}){nobody}"}
        if newer is not None:
            return {"action": "person", "owner": owner,
                    "detail": f"successor root {newer.name} is published with its cross certificate; trust "
                              f"stores and devices must add it before this one expires (owner: {owner}){nobody}"}
        return {"action": "person", "owner": owner,
                "detail": f"needs a person: start a root rollover (`certadillo ca root-rollover`, or the offline "
                          f"ceremony) and give relying parties years to trust the new root (owner: {owner}){nobody}"}
    if p is None:
        return {"action": "person", "owner": owner, "detail": f"needs a person (owner: {owner}){nobody}"}
    last = ""
    prev = session.query(CertificateAuthority).filter_by(name=p.ca).one()
    if prev.successor_of:
        last = f", last done on {as_utc(prev.created_at):%Y-%m-%d}"
    if p.mode == "off":
        return {"action": "person", "owner": owner,
                "detail": f"needs a person: rollover is off (owner: {owner}){nobody}"}
    if p.state == "switched":
        return {"action": "automatic", "owner": owner,
                "detail": f"replaced by {p.successor}; still publishing CRLs for what it signed"}
    if p.state == "standby":
        return {"action": "automatic", "owner": owner,
                "detail": f"renews automatically: successor {p.successor} is ready and takes over on "
                          f"{p.switch_at:%Y-%m-%d}{last}"}
    if p.state == "awaiting_approval":
        return {"action": "person", "owner": owner,
                "detail": f"needs a person: approval #{p.approval_id} for successor {p.successor} needs "
                          f"{p.approvals_missing} more approver(s) before {p.switch_at:%Y-%m-%d} "
                          f"(owner: {owner}){nobody}"}
    if p.mode == "ceremony":
        when = "now" if p.state == "due" else f"from {p.due_at:%Y-%m-%d}"
        return {"action": "person", "owner": owner,
                "detail": f"needs a person: {owner} runs the successor ceremony {when}, before "
                          f"{p.switch_at:%Y-%m-%d} ({p.command()}){nobody}"}
    if p.state == "due":
        return {"action": "automatic", "owner": owner,
                "detail": "renews automatically: the successor is being requested now, for two approvers"}
    return {"action": "automatic", "owner": owner,
            "detail": f"renews automatically: a successor is requested on {p.due_at:%Y-%m-%d} for two "
                      f"approvers{last}"}
