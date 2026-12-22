"""Approve-ahead rollover of issuing CAs, and alerts that say who acts.

The successor of an issuing CA is asked for at half the CA's life, approved by
two different people, held unused, and switched in before the old CA can no
longer sign a full-length certificate. Every CA expiry alert says whether it
renews automatically or needs a person, and names that person.
"""
from __future__ import annotations

import datetime as dt

from cryptography import x509

from certadillo.alerting import evaluator
from certadillo.ca import rollover
from certadillo.db import ApprovalRequest, AuditEvent
from certadillo.runtime import get_runtime
from conftest import ADMIN, APPROVER, make_csr, onboard


def _plan(name="issuing-ca-1", now=None) -> rollover.Plan:
    with get_runtime().platform() as p:
        return {pl.ca: pl for pl in rollover.plans(p.s, p.settings, p.policies, now)}[name]


def _tick(now) -> dict:
    with get_runtime().platform() as p:
        out = rollover.tick(p, now)
        p.commit()
        return out


def _alerts(rule=None) -> list:
    with get_runtime().platform() as p:
        out = evaluator.evaluate(p.s, p.settings, p.policies)
    return [a for a in out if rule is None or a.rule == rule]


def _second_approver(client) -> dict:
    r = client.post("/api/v1/principals", headers=ADMIN, json={"name": "approver-2", "role": "approver"})
    assert r.status_code == 201, r.text
    return {"X-API-Key": r.json()["api_key"]}


def _issuer_of(client, h) -> str:
    _, csr = make_csr("api.pay.bank.internal", dns=["api.pay.bank.internal"])
    r = client.post("/api/v1/certificates", json={"csr_pem": csr}, headers=h)
    assert r.status_code == 201, r.text
    return x509.load_pem_x509_certificate(r.json()["pem"].encode()).issuer.rfc4514_string()


def test_nothing_is_asked_for_before_half_life(client):
    pl = _plan()
    assert pl.state == "ok" and pl.mode == "approval"
    assert pl.not_before + (pl.not_after - pl.not_before) / 2 >= pl.due_at
    assert pl.due_at < pl.switch_at < pl.not_after
    assert _tick(dt.datetime.now(dt.timezone.utc)) == {"requested": [], "switched": []}


def test_full_rollover_needs_two_approvers_then_switches(client):
    _, h = onboard(client)
    pl = _plan()
    done = _tick(pl.due_at + dt.timedelta(days=1))
    assert [r["successor"] for r in done["requested"]] == ["issuing-ca-1-r2"]
    approval = done["requested"][0]["approval_id"]
    # asked once only
    assert _tick(pl.due_at + dt.timedelta(days=2))["requested"] == []
    assert _plan().state == "awaiting_approval" and _plan().approvals_missing == 2

    # first approver: still pending, nothing created
    r = client.post(f"/api/v1/approvals/{approval}/approve", headers=APPROVER)
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "pending"
    assert _plan().approvals_missing == 1
    # the same person cannot be the second approver
    assert client.post(f"/api/v1/approvals/{approval}/approve", headers=APPROVER).status_code == 403
    r = client.post(f"/api/v1/approvals/{approval}/approve", headers=_second_approver(client))
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "approved"

    with get_runtime().platform() as p:
        succ = p.ca.get("issuing-ca-1-r2")
        assert succ.standby and succ.successor_of == "issuing-ca-1" and succ.crl_der
        assert p.ca.default_issuing().name == "issuing-ca-1"
        events = [e.action for e in p.s.query(AuditEvent).order_by(AuditEvent.id)]
    assert "ca.rollover.requested" in events and "approval.partial" in events
    # a standby successor signs nothing
    assert "issuing-ca-1-r2" not in _issuer_of(client, h)
    assert _plan().state == "standby"

    # not before its time
    assert _tick(pl.switch_at - dt.timedelta(days=1))["switched"] == []
    assert _tick(pl.switch_at + dt.timedelta(hours=1))["switched"] == [
        {"ca": "issuing-ca-1", "successor": "issuing-ca-1-r2"}]
    assert "issuing-ca-1-r2" in _issuer_of(client, h)
    # the old CA keeps publishing CRLs for what it signed
    with get_runtime().platform() as p:
        old = p.ca.get("issuing-ca-1")
        before = old.crl_number
        p.ca.generate_crl(old)
        assert old.crl_number == before + 1
    # and the successor's own rollover is planned from its own dates
    assert _plan("issuing-ca-1-r2").state == "ok"


def test_rejected_rollover_is_asked_again(client):
    pl = _plan()
    approval = _tick(pl.due_at + dt.timedelta(days=1))["requested"][0]["approval_id"]
    assert client.post(f"/api/v1/approvals/{approval}/reject", headers=APPROVER,
                       json={"comment": "wrong key size"}).status_code == 200
    again = _tick(pl.due_at + dt.timedelta(days=2))["requested"]
    assert again and again[0]["successor"] == "issuing-ca-1-r3"


def test_admin_can_switch_early(client):
    pl = _plan()
    approval = _tick(pl.due_at + dt.timedelta(days=1))["requested"][0]["approval_id"]
    client.post(f"/api/v1/approvals/{approval}/approve", headers=APPROVER)
    client.post(f"/api/v1/approvals/{approval}/approve", headers=_second_approver(client))
    assert client.post("/api/v1/cas/issuing-ca-1/switch", headers=APPROVER).status_code == 403
    r = client.post("/api/v1/cas/issuing-ca-1/switch", headers=ADMIN)
    assert r.status_code == 200, r.text
    with get_runtime().platform() as p:
        assert p.ca.default_issuing().name == "issuing-ca-1-r2"
    # nothing left to switch
    assert client.post("/api/v1/cas/issuing-ca-1/switch", headers=ADMIN).status_code == 404


# ------------------------------------------------------------------ who acts
def test_ca_expiry_alerts_name_who_acts(client):
    # a short-lived issuing CA: its successor is due at once
    with get_runtime().platform() as p:
        p.ca.create_subordinate(p.ca.get("root-ca"), "issuing-short", years=200 / 365)
        p.commit()
    a = {x.labels["ca"]: x for x in _alerts("CAExpiring")}["issuing-short"]
    assert a.labels["owner"] == "unassigned" and a.labels["action"] == "automatic"
    assert "being requested now" in a.summary
    pl = _plan("issuing-short")
    assert pl.state == "due" and pl.due_at == pl.switch_at <= dt.datetime.now(dt.timezone.utc)
    _tick(dt.datetime.now(dt.timezone.utc))
    # now two people must act, and nobody is named
    waiting = _alerts("CARolloverAwaitingApproval")
    assert waiting[0].labels["owner"] == "unassigned" and "set-owner" in waiting[0].summary

    r = client.put("/api/v1/cas/issuing-short/owner", headers=ADMIN, json={"owner": "pki-team@bank.example"})
    assert r.status_code == 200, r.text
    assert client.put("/api/v1/cas/issuing-short/owner", headers=APPROVER,
                      json={"owner": "x"}).status_code == 403
    waiting = _alerts("CARolloverAwaitingApproval")
    assert len(waiting) == 1 and waiting[0].labels["owner"] == "pki-team@bank.example"
    assert waiting[0].labels["action"] == "person" and waiting[0].labels["approval_id"]
    exp = {x.labels["ca"]: x for x in _alerts("CAExpiring")}["issuing-short"]
    assert exp.labels["action"] == "person" and "2 more approver(s)" in exp.summary

    # the root needs a person, always
    with get_runtime().platform() as p:
        who = rollover.responsibility(p.s, p.settings, p.policies, p.ca.get("root-ca"))
    assert who["action"] == "person"

    rows = client.get("/api/v1/cas/rollover", headers=ADMIN).json()
    short = next(r for r in rows if r["ca"] == "issuing-short")
    assert short["state"] == "awaiting_approval"
    assert short["responsibility"]["owner"] == "pki-team@bank.example"
    cas = {c["name"]: c for c in client.get("/api/v1/cas", headers=ADMIN).json()}
    assert cas["issuing-short"]["owner"] == "pki-team@bank.example"


def test_on_track_rollover_is_only_info(client):
    with get_runtime().platform() as p:
        p.ca.create_subordinate(p.ca.get("root-ca"), "issuing-short", years=300 / 365)
        p.commit()
    approval = _tick(dt.datetime.now(dt.timezone.utc))["requested"][0]["approval_id"]
    client.post(f"/api/v1/approvals/{approval}/approve", headers=APPROVER)
    client.post(f"/api/v1/approvals/{approval}/approve", headers=_second_approver(client))
    a = {x.labels["ca"]: x for x in _alerts("CAExpiring")}["issuing-short"]
    assert a.severity == "info" and a.labels["action"] == "automatic"
    assert "renews automatically" in a.summary
    assert not _alerts("CARolloverAwaitingApproval")
    # the standby successor itself is not reported as expiring
    assert "issuing-short-r2" not in {x.labels["ca"] for x in _alerts("CAExpiring")}


def test_ceremony_mode_raises_a_task_instead_of_an_approval(client):
    rt = get_runtime()
    rt.settings.ca_rollover = "ceremony"
    try:
        with rt.platform() as p:
            p.ca.create_subordinate(p.ca.get("root-ca"), "issuing-short", years=200 / 365)
            p.ca.get("issuing-short").owner = "alice"
            p.commit()
        assert _tick(dt.datetime.now(dt.timezone.utc))["requested"] == []
        with rt.platform() as p:
            assert p.s.query(ApprovalRequest).filter_by(action="create_ca").count() == 0
        due = _alerts("CARolloverDue")
        assert len(due) == 1 and due[0].labels["owner"] == "alice"
        assert "ca create-issuing --name issuing-short-r2" in due[0].summary
        assert "--standby --successor-of issuing-short" in due[0].summary
    finally:
        rt.settings.ca_rollover = "approval"


def test_ceremony_successor_from_the_cli(client, monkeypatch):
    from click.testing import CliRunner

    from certadillo.cli import main

    rt = get_runtime()
    monkeypatch.setattr("certadillo.runtime.init_runtime", lambda *a, **k: rt)
    res = CliRunner().invoke(main, ["ca", "create-issuing", "--name", "issuing-ca-1-r2", "--standby",
                                    "--operator", "alice", "--witness", "bob"])
    assert res.exit_code != 0 and "--successor-of" in res.output
    res = CliRunner().invoke(main, ["ca", "create-issuing", "--name", "issuing-ca-1-r2", "--standby",
                                    "--successor-of", "issuing-ca-1", "--operator", "alice", "--witness", "bob"])
    assert res.exit_code == 0, res.output
    assert _plan().state == "standby"
    with rt.platform() as p:
        assert p.ca.default_issuing().name == "issuing-ca-1"


def test_upstream_alerts_name_the_issuer_owner(client):
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    from certadillo.ca.authority import cert_row_fields
    from certadillo.db import Certificate

    now = dt.datetime.now(dt.timezone.utc)
    ca_key, leaf_key = ec.generate_private_key(ec.SECP256R1()), ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "Upstream Issuing CA")])
    ca = (x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name).public_key(ca_key.public_key())
          .serial_number(1).not_valid_before(now - dt.timedelta(days=1)).not_valid_after(now + dt.timedelta(days=30))
          .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True).sign(ca_key, hashes.SHA256()))
    leaf = (x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "svc.bank.internal")]))
            .issuer_name(ca_name).public_key(leaf_key.public_key()).serial_number(2)
            .not_valid_before(now - dt.timedelta(days=1)).not_valid_after(now + dt.timedelta(days=20))
            .sign(ca_key, hashes.SHA256()))
    rt = get_runtime()
    with rt.platform() as p:
        p.s.add(Certificate(source="issued", backend="vault-lab", status="active",
                            chain_pem=ca.public_bytes(serialization.Encoding.PEM).decode(), **cert_row_fields(leaf)))
        p.commit()
        policies = {**p.policies, "issuers": {"vault-lab": {"type": "vault-pki", "owner": "platform-team"}}}
        alerts = [a for a in evaluator.evaluate(p.s, p.settings, policies) if a.rule == "UpstreamCAExpiring"]
        assert len(alerts) == 1
        assert alerts[0].labels["owner"] == "platform-team" and alerts[0].labels["action"] == "person"
        assert "platform-team renews it" in alerts[0].summary
        bare = [a for a in evaluator.evaluate(p.s, p.settings, p.policies) if a.rule == "UpstreamCAExpiring"]
        assert bare[0].labels["owner"] == "unassigned" and "nobody is named" in bare[0].summary
