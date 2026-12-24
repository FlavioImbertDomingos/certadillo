"""The AI assistant role, and proposals decided by people.

An assistant key reads what an auditor reads and can only propose. Every call
it makes is audited with what it reports about itself. Each proposal becomes
an ordinary approval request carrying the agent's reasoning and evidence, and
a person decides it. A kill switch and caps keep it in bounds.
"""
from __future__ import annotations

import datetime as dt

import pytest
from click.testing import CliRunner
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi.testclient import TestClient

from certadillo.ca.authority import cert_row_fields
from certadillo.cli import main
from certadillo.db import App, AuditEvent, Certificate, PolicyFolder, RenewalCampaign
from certadillo.mcp_server import ReadOnlyAPI, Server, ToolError
from certadillo.runtime import get_runtime
from conftest import ADMIN, APPROVER, onboard

META = {"X-Certadillo-Client": "test-agent", "X-Certadillo-Model": "claude-opus-5-5",
        "X-Certadillo-Prompt-Version": "owner-finder-3"}
EVIDENCE = [{"type": "dns", "ref": "billing.pay.bank.internal", "excerpt": "CNAME to the card-api load balancer"}]


def _assistant(client, name="claude-agent") -> dict:
    r = client.post("/api/v1/principals", headers=ADMIN, json={"name": name, "role": "assistant"})
    assert r.status_code == 201, r.text
    return {"X-API-Key": r.json()["api_key"], **META}


def _unmanaged(cn="billing.pay.bank.internal") -> int:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, cn)])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - dt.timedelta(days=1))
            .not_valid_after(now + dt.timedelta(days=60)).sign(key, hashes.SHA256()))
    with get_runtime().platform() as p:
        row = Certificate(source="discovered", status="active", location="10.0.0.5:443", **cert_row_fields(cert))
        p.s.add(row)
        p.commit()
        return row.id


def _propose(client, h, *items):
    return client.post("/api/v1/proposals", headers=h, json={"proposals": list(items)})


def _owner_item(cert_id, app_id, **kw):
    return {"kind": "assign_owner", "params": {"certificate_id": cert_id, "app_id": app_id},
            "reasoning": kw.get("reasoning", "The name resolves to card-api's load balancer."),
            "evidence": kw.get("evidence", EVIDENCE)}


# ------------------------------------------------------------------ the role
def test_an_assistant_reads_and_cannot_write(client):
    h = _assistant(client)
    assert client.get("/api/v1/certificates", headers=h).status_code == 200
    assert client.get("/api/v1/alerts", headers=h).status_code == 200
    for method, path, body in (("post", "/api/v1/teams", {"name": "x", "contact_email": "x@example.com"}),
                               ("post", "/api/v1/approvals/1/approve", {}),
                               ("post", "/api/v1/certificates/1/revoke", {"reason": "superseded"}),
                               ("put", "/api/v1/cas/root-ca/owner", {"owner": "me"}),
                               ("post", "/api/v1/cas/issuing-ca-1/switch", None)):
        r = getattr(client, method)(path, headers=h, json=body)
        assert r.status_code == 403, (path, r.status_code, r.text)
    with get_runtime().platform() as p:
        calls = [e for e in p.s.query(AuditEvent).filter_by(actor="claude-agent")]
    assert calls and calls[0].details["model"] == "claude-opus-5-5"
    assert calls[0].details["prompt_version"] == "owner-finder-3"
    assert {c.target for c in calls if c.action == "assistant.call"} >= {"/api/v1/certificates"}
    refused = {c.target for c in calls if c.action == "assistant.refused"}
    assert {"/api/v1/teams", "/api/v1/approvals/1/approve"} <= refused


def test_the_kill_switch_and_revoking_the_key_stop_it(client):
    h = _assistant(client)
    rt = get_runtime()
    rt.settings.assistant_disabled = True
    try:
        r = client.get("/api/v1/certificates", headers=h)
        assert r.status_code == 403 and "switched off" in r.text
        assert client.get("/api/v1/certificates", headers=ADMIN).status_code == 200  # people are unaffected
    finally:
        rt.settings.assistant_disabled = False
    client.post("/api/v1/principals/claude-agent/deactivate", headers=ADMIN)
    assert client.get("/api/v1/certificates", headers=h).status_code == 401


def test_an_assistant_is_never_a_ceremony_witness(client, monkeypatch):
    _assistant(client)
    rt = get_runtime()
    monkeypatch.setattr("certadillo.runtime.init_runtime", lambda *a, **k: rt)
    r = CliRunner().invoke(main, ["ca", "create-issuing", "--name", "issuing-ca-9", "--operator", "alice",
                                  "--witness", "Claude-Agent"])
    assert r.exit_code != 0 and "AI assistant" in r.output
    r = CliRunner().invoke(main, ["ca", "root-rollover", "--name", "root-ca-2", "--operator", "claude-agent",
                                  "--witness", "bob"])
    assert r.exit_code != 0 and "AI assistant" in r.output


# ------------------------------------------------------------------ proposals
def test_an_owner_proposal_is_decided_by_a_person(client):
    app_id, _ = onboard(client)
    cert_id = _unmanaged()
    h = _assistant(client)
    r = _propose(client, h, _owner_item(cert_id, app_id))
    assert r.status_code == 201, r.text
    [prop] = r.json()["proposals"]
    with get_runtime().platform() as p:
        assert p.s.get(Certificate, cert_id).app_id is None  # nothing changed yet

    appr = {a["id"]: a for a in client.get("/api/v1/approvals", headers=APPROVER).json()}[prop["approval_id"]]
    assert appr["action"] == "assign_certificate" and appr["requested_by"] == "claude-agent"
    pr = appr["payload"]["proposal"]
    assert pr["reasoning"].startswith("The name resolves") and pr["evidence"][0]["ref"] == EVIDENCE[0]["ref"]
    assert pr["model"] == "claude-opus-5-5" and pr["batch"] == prop["batch"]

    r = client.post(f"/api/v1/approvals/{prop['approval_id']}/approve", headers=APPROVER)
    assert r.status_code == 200 and r.json()["status"] == "approved"
    with get_runtime().platform() as p:
        assert p.s.get(Certificate, cert_id).app_id == app_id
        ev = p.s.query(AuditEvent).filter_by(action="certificate.assign").one()
        assert ev.actor == "bootstrap-approver" and ev.details["proposed_by"] == "claude-agent"


def test_proposals_are_checked_before_they_reach_a_person(client):
    app_id, h_app = onboard(client)
    cert_id = _unmanaged()
    h = _assistant(client)
    assert _propose(client, h, _owner_item(cert_id, app_id, evidence=[])).status_code == 422
    assert _propose(client, h, _owner_item(cert_id, 99999)).status_code == 400
    r = _propose(client, h, {"kind": "renewal_campaign", "reasoning": "weak keys", "evidence": EVIDENCE,
                             "params": {"name": "now", "reason": "x", "criteria": {"ca": "issuing-ca-1"},
                                        "immediate": True}})
    assert r.status_code == 400 and "immediate revocation" in r.text
    assert _propose(client, h, {"kind": "delete_everything", "params": {}, "reasoning": "x",
                                "evidence": EVIDENCE}).status_code == 400
    # people use the normal endpoints
    assert _propose(client, ADMIN, _owner_item(cert_id, app_id)).status_code == 403
    # all or nothing: one bad item and none is created
    r = _propose(client, h, _owner_item(cert_id, app_id), _owner_item(cert_id, 99999))
    assert r.status_code == 400
    with get_runtime().platform() as p:
        assert not [e for e in p.s.query(AuditEvent).filter_by(action="assistant.propose")]


def test_a_proposal_is_refused_if_the_world_changed(client):
    app_id, _ = onboard(client)
    cert_id = _unmanaged()
    h = _assistant(client)
    aid = _propose(client, h, _owner_item(cert_id, app_id)).json()["proposals"][0]["approval_id"]
    client.post(f"/api/v1/certificates/{cert_id}/assign", headers=ADMIN, json={"app_id": app_id})
    r = client.post(f"/api/v1/approvals/{aid}/approve", headers=APPROVER)
    assert r.status_code == 403 and "assigned since" in r.text


def test_budget_and_open_cap(client):
    app_id, _ = onboard(client)
    ids = [_unmanaged(f"h{i}.pay.bank.internal") for i in range(4)]
    h = _assistant(client)
    rt = get_runtime()
    rt.settings.assistant_open_proposals = 2
    try:
        assert _propose(client, h, _owner_item(ids[0], app_id), _owner_item(ids[1], app_id)).status_code == 201
        r = _propose(client, h, _owner_item(ids[2], app_id))
        assert r.status_code == 400 and "already waiting" in r.text
    finally:
        rt.settings.assistant_open_proposals = 10
    rt.settings.assistant_daily_proposals = 3
    try:
        assert _propose(client, h, _owner_item(ids[2], app_id)).status_code == 201
        r = _propose(client, h, _owner_item(ids[3], app_id))
        assert r.status_code == 400 and "daily proposal budget" in r.text
    finally:
        rt.settings.assistant_daily_proposals = 20
    big = [_owner_item(ids[0], app_id)] * 6
    assert _propose(client, h, *big).status_code == 422  # at most five per batch


def test_ca_successor_campaign_and_folder_proposals(client):
    from conftest import issue

    _, h_app = onboard(client)
    issue(client, h_app)  # the campaign's criteria must match a real certificate
    h = _assistant(client)
    r = _propose(client, h,
                 {"kind": "ca_successor", "params": {"ca": "issuing-ca-1"}, "reasoning": "expires in 4 years",
                  "evidence": [{"type": "ca", "ref": "issuing-ca-1"}]},
                 {"kind": "renewal_campaign", "reasoning": "SHA-1 leftovers", "evidence": [{"ref": "cert:1"}],
                  "params": {"name": "rsa-2048-sunset", "reason": "move to P-256",
                             "criteria": {"ca": "issuing-ca-1"}, "renew_within_hours": 168}})
    assert r.status_code == 201, r.text
    ca_req, camp_req = (x["approval_id"] for x in r.json()["proposals"])
    second = client.post("/api/v1/principals", headers=ADMIN, json={"name": "approver-2", "role": "approver"})
    client.post(f"/api/v1/approvals/{ca_req}/approve", headers=APPROVER)
    r = client.post(f"/api/v1/approvals/{ca_req}/approve", headers={"X-API-Key": second.json()["api_key"]})
    assert r.json()["status"] == "approved"
    with get_runtime().platform() as p:
        succ = p.ca.get("issuing-ca-1-r2")
        assert succ.standby and succ.successor_of == "issuing-ca-1"
    assert client.post(f"/api/v1/approvals/{camp_req}/approve", headers=APPROVER).json()["status"] == "approved"
    with get_runtime().platform() as p:
        assert p.s.query(RenewalCampaign).filter_by(name="rsa-2048-sunset").one().created_by == "bootstrap-approver"

    r = client.post("/api/v1/folders", headers=ADMIN, json={"name": "Payments", "settings": {}})
    fid = client.post(f"/api/v1/approvals/{r.json()['approval_id']}/approve",
                      headers=APPROVER).json()["payload"]["folder_id"]
    r = _propose(client, h, {"kind": "folder_setting", "reasoning": "pin to the new CA", "evidence": EVIDENCE,
                             "params": {"folder_id": fid, "key": "issuing_ca", "value": "issuing-ca-1-r2"}})
    assert r.status_code == 201, r.text
    client.post(f"/api/v1/approvals/{r.json()['proposals'][0]['approval_id']}/approve", headers=APPROVER)
    with get_runtime().platform() as p:
        assert p.s.get(PolicyFolder, fid).settings["issuing_ca"]["value"] == "issuing-ca-1-r2"


# ------------------------------------------------------------------ MCP
def test_mcp_proposal_tools_only_with_the_flag(client):
    app_id, _ = onboard(client)
    cert_id = _unmanaged()
    h = _assistant(client)
    http = TestClient(client.app, headers={"X-API-Key": h["X-API-Key"]})
    plain = Server(ReadOnlyAPI(http))
    names = {t["name"] for t in plain.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})["result"]["tools"]}
    assert not any(n.startswith("propose_") for n in names)
    with pytest.raises(ToolError, match="proposals are off"):
        ReadOnlyAPI(http).propose({}, "x")

    api = ReadOnlyAPI(http, proposals=True, meta={"model": "claude-opus-5-5", "prompt_version": "7"})
    srv = Server(api)
    tools = {t["name"]: t for t in srv.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})["result"]["tools"]}
    assert tools["propose_owner"]["annotations"]["readOnlyHint"] is False
    init = srv.handle({"jsonrpc": "2.0", "id": 2, "method": "initialize", "params": {}})["result"]
    assert "a person decides it" in init["instructions"]
    res = srv.handle({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {
        "name": "propose_owner", "arguments": {"certificate_id": cert_id, "app_id": app_id,
                                               "reasoning": "DNS points at card-api", "evidence": EVIDENCE}}})
    assert res["result"]["isError"] is False, res
    assert "a person decides each proposal" in res["result"]["content"][0]["text"]
    with get_runtime().platform() as p:
        ev = p.s.query(AuditEvent).filter_by(action="assistant.propose").one()
        assert ev.details["client"] == "mcp/propose_owner" and ev.details["prompt_version"] == "7"
        assert p.s.get(App, app_id) is not None
