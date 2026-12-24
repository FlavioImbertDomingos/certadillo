"""Custodians of break-glass secrets and the emergency-unlock drill.

The secrets that recover the PKI are held by people. These tests cover the
register (holders only, never secrets), the two ways a leaver is noticed, the
quorum check and the yearly drill.
"""
from __future__ import annotations

import datetime as dt

from click.testing import CliRunner

from certadillo import breakglass
from certadillo.alerting import evaluator
from certadillo.cli import main
from certadillo.db import AuditEvent, BreakGlassSecret, UnlockDrill
from certadillo.runtime import get_runtime
from conftest import ADMIN, APPROVER


def _alerts(rule):
    with get_runtime().platform() as p:
        return [a for a in evaluator.evaluate(p.s, p.settings, p.policies) if a.rule == rule]


def _secret(client, name="root-hsm-pin", threshold=2, holders=("alice", "bob", "carol")):
    r = client.post("/api/v1/break-glass", headers=ADMIN, json={
        "name": name, "kind": "hsm_pin", "threshold": threshold, "protects": "root-ca", "owner": "pki-team"})
    assert r.status_code == 201, r.text
    ids = {}
    for i, h in enumerate(holders, 1):
        r = client.post(f"/api/v1/break-glass/{name}/custodians", headers=ADMIN, json={
            "holder": h, "email": f"{h}@bank.example", "share_label": f"{i}/{len(holders)}"})
        assert r.status_code == 201, r.text
        ids[h] = r.json()["id"]
    return ids


def _get(client, name="root-hsm-pin") -> dict:
    return {s["name"]: s for s in client.get("/api/v1/break-glass", headers=ADMIN).json()}[name]


def test_register_holds_people_not_secrets(client):
    _secret(client)
    s = _get(client)
    assert s["quorum"] == "ok" and s["usable"] == 3 and s["owner"] == "pki-team"
    assert {c["holder"] for c in s["custodians"]} == {"alice", "bob", "carol"}
    assert set(s) == {"name", "kind", "protects", "threshold", "owner", "description", "custodians", "usable",
                      "quorum", "last_passed_drill", "drill_due"}
    # only admins change it; auditors and approvers read it
    assert client.post("/api/v1/break-glass", headers=APPROVER, json={
        "name": "x", "kind": "hsm_pin"}).status_code == 403
    assert client.get("/api/v1/break-glass", headers=APPROVER).status_code == 200
    assert client.post("/api/v1/break-glass", headers=ADMIN, json={
        "name": "bad", "kind": "password-in-a-drawer"}).status_code == 400
    assert client.post("/api/v1/break-glass/root-hsm-pin/custodians", headers=ADMIN,
                       json={"holder": "Alice"}).status_code == 400  # already holds it


def test_a_leaver_reported_by_the_idp_flags_the_share(client):
    ids = _secret(client)
    r = client.post("/api/v1/custodians/leavers", headers=ADMIN,
                    json={"holders": ["BOB@bank.example", "someone-else@bank.example"]})
    assert r.status_code == 200
    assert r.json()["marked"] == [{"secret": "root-hsm-pin", "holder": "bob", "share": "2/3"}]
    [a] = _alerts("CustodianLeft")
    assert a.severity == "critical" and a.labels["holder"] == "bob" and a.labels["owner"] == "pki-team"
    assert "re-split it this week" in a.summary and "share 2/3" in a.summary
    # two usable for a quorum of two: no spare
    [q] = _alerts("BreakGlassQuorumAtRisk")
    assert q.severity == "warning" and "no spare holder" in q.summary

    # re-split: a new holder, then bob comes off the register
    client.post("/api/v1/break-glass/root-hsm-pin/custodians", headers=ADMIN, json={"holder": "dave"})
    assert client.delete(f"/api/v1/break-glass/root-hsm-pin/custodians/{ids['bob']}?reason=re-split",
                         headers=ADMIN).status_code == 200
    assert _alerts("CustodianLeft") == [] and _alerts("BreakGlassQuorumAtRisk") == []
    with get_runtime().platform() as p:
        actions = [e.action for e in p.s.query(AuditEvent)]
    assert {"breakglass.custodian.left", "breakglass.custodian.remove"} <= set(actions)


def test_a_deactivated_login_counts_as_leaving(client):
    client.post("/api/v1/principals", headers=ADMIN, json={"name": "carol", "role": "approver"})
    client.post("/api/v1/break-glass", headers=ADMIN, json={
        "name": "openbao-unseal", "kind": "unseal_shares", "threshold": 2, "protects": "openbao-prod"})
    for h, login in (("alice", None), ("carol", "carol")):
        client.post("/api/v1/break-glass/openbao-unseal/custodians", headers=ADMIN,
                    json={"holder": h, "principal": login})
    assert _alerts("CustodianLeft") == []
    client.post("/api/v1/principals/carol/deactivate", headers=ADMIN)
    [a] = _alerts("CustodianLeft")
    assert "carol was deactivated" in a.summary
    [q] = _alerts("BreakGlassQuorumAtRisk")
    assert q.severity == "critical" and "cannot be unlocked" in q.summary


def test_drills_need_the_quorum_of_current_holders(client):
    _secret(client)
    # a brand-new secret is not due yet
    assert _alerts("EmergencyUnlockDrillDue") == []
    r = client.post("/api/v1/break-glass/root-hsm-pin/drills", headers=APPROVER,
                    json={"participants": ["alice", "mallory"], "outcome": "passed"})
    assert r.status_code == 400 and "2 different current holders" in r.text and "mallory" in r.text
    # the same person twice, by name and email, is one holder
    r = client.post("/api/v1/break-glass/root-hsm-pin/drills", headers=APPROVER,
                    json={"participants": ["alice", "alice@bank.example"], "outcome": "passed"})
    assert r.status_code == 400
    # a failed drill can be recorded with anyone
    assert client.post("/api/v1/break-glass/root-hsm-pin/drills", headers=APPROVER,
                       json={"participants": ["alice"], "outcome": "failed",
                             "notes": "PED key 2 missing"}).status_code == 201
    r = client.post("/api/v1/break-glass/root-hsm-pin/drills", headers=APPROVER,
                    json={"participants": ["alice", "bob@bank.example"], "outcome": "passed"})
    assert r.status_code == 201, r.text
    assert _get(client)["last_passed_drill"] is not None and not _get(client)["drill_due"]


def test_the_drill_is_due_every_year(client):
    _secret(client)
    rt = get_runtime()
    with rt.platform() as p:
        s = p.s.query(BreakGlassSecret).filter_by(name="root-hsm-pin").one()
        s.created_at = dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=45)
        p.commit()
    [a] = _alerts("EmergencyUnlockDrillDue")
    assert "never been drilled" in a.summary
    client.post("/api/v1/break-glass/root-hsm-pin/drills", headers=APPROVER,
                json={"participants": ["alice", "carol"], "outcome": "passed"})
    assert _alerts("EmergencyUnlockDrillDue") == []
    with rt.platform() as p:
        d = p.s.query(UnlockDrill).filter_by(outcome="passed").one()
        d.held_at = dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=400)
        p.commit()
    [a] = _alerts("EmergencyUnlockDrillDue")
    assert "the last passed drill was on" in a.summary


def test_cli(client, monkeypatch):
    rt = get_runtime()
    monkeypatch.setattr("certadillo.runtime.init_runtime", lambda *a, **k: rt)
    run = CliRunner().invoke
    assert run(main, ["break-glass", "add", "offline-root-pass", "--kind", "offline_root_passphrase",
                      "--threshold", "1", "--protects", "root-ca"]).exit_code == 0
    assert run(main, ["break-glass", "add-custodian", "offline-root-pass", "erin", "--email",
                      "erin@bank.example"]).exit_code == 0
    r = run(main, ["break-glass", "leaver", "erin@bank.example"])
    assert r.exit_code == 0 and "offline-root-pass" in r.output
    r = run(main, ["break-glass", "drill", "offline-root-pass", "--participant", "erin", "--outcome", "passed"])
    assert r.exit_code != 0 and "current holders" in r.output
    r = run(main, ["break-glass", "list"])
    assert r.exit_code == 0 and '"quorum": "at risk"' in r.output
    with rt.platform() as p:
        assert breakglass.state(p.s, breakglass.get(p.s, "offline-root-pass")).usable == 0
