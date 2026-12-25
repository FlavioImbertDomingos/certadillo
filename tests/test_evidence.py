"""Audit questions, PCI DSS evidence, and the optional model.

Structured queries over certificates and the audit trail, with citations;
the PCI DSS 4.2.1.1 evidence pack; and the model provider setting: off by
default, two kinds of provider, calls through the egress allow-list, and
nothing but the question and the query schema sent to the model.
"""
from __future__ import annotations

import datetime as dt
import json

import httpx
from click.testing import CliRunner
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient

from certadillo import ai
from certadillo.ca.authority import cert_row_fields
from certadillo.cli import main
from certadillo.db import App, AuditEvent, Certificate
from certadillo.mcp_server import ReadOnlyAPI, Server
from certadillo.runtime import get_runtime
from conftest import ADMIN, APPROVER, issue, onboard

NOW = dt.datetime.now(dt.timezone.utc)


def _legacy(cn, app_id=None, bits=2048, source="discovered", days=200) -> int:
    key = rsa.generate_private_key(65537, bits)
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, cn)])
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(NOW - dt.timedelta(days=10))
            .not_valid_after(NOW + dt.timedelta(days=days)).sign(key, hashes.SHA256()))
    with get_runtime().platform() as p:
        row = Certificate(source=source, status="active", location="10.0.0.7:443", app_id=app_id,
                          **cert_row_fields(cert))
        p.s.add(row)
        p.commit()
        return row.id


def _estate(client):
    prod, hp = onboard(client, name="card-api", env="prod", domains=("*.pay.bank.internal",))
    dev, hd = onboard(client, name="card-dev", env="dev", domains=("*.dev.bank.internal",))
    with get_runtime().platform() as p:
        p.s.get(App, prod).data_classification = "pci"
        p.commit()
    issue(client, hp, cn="api.pay.bank.internal")                 # issued here, EC
    outside = _legacy("legacy.pay.bank.internal", app_id=prod)    # RSA-2048 in prod, issued elsewhere
    _legacy("old.dev.bank.internal", app_id=dev)                  # RSA-2048 but dev
    _legacy("stray.bank.internal")                                # unowned
    return prod, dev, outside


def _q(client, body, h=ADMIN):
    return client.post("/api/v1/evidence/query", headers=h, json=body)


def test_rsa_2048_in_production_issued_elsewhere(client):
    prod, dev, outside = _estate(client)
    r = _q(client, {"source": "certificates", "filters": {
        "key_type": "rsa", "key_size": 2048, "environment": "prod", "issued_by_certadillo": False}})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["count"] == 1 and body["rows"][0]["cite"] == f"certificate:{outside}"
    assert body["rows"][0]["app"] == "card-api" and body["rows"][0]["classification"] == "pci"
    unowned = _q(client, {"source": "certificates", "filters": {"owned": "false"}}).json()
    assert [r["common_name"] for r in unowned["rows"]] == ["stray.bank.internal"]
    assert _q(client, {"source": "certificates", "filters": {"colour": "red"}}).status_code == 400
    assert _q(client, {"source": "secrets", "filters": {}}).status_code == 400
    assert _q(client, {"source": "certificates", "filters": {"expires_before": "soon"}}).status_code == 400


def test_who_approved_what(client):
    _estate(client)
    r = _q(client, {"source": "audit", "filters": {"action": "approval.", "app": "card-api"}})
    rows = r.json()["rows"]
    assert rows and all(x["action"].startswith("approval.") for x in rows)
    assert all(x["cite"].startswith("audit:") and len(x["hash"]) == 64 for x in rows)
    decided = [x for x in rows if x["action"] == "approval.approved"]
    assert decided and decided[0]["actor"] == "bootstrap-approver"
    r = _q(client, {"source": "audit", "filters": {"after": (NOW + dt.timedelta(days=1)).isoformat()}})
    assert r.json()["count"] == 0


def test_pci_evidence_pack(client):
    _estate(client)
    pack = client.get("/api/v1/reports/pci-evidence", headers=APPROVER).json()
    assert pack["status"].startswith("draft") and pack["requirement"] == "PCI DSS v4.0 4.2.1.1"
    s = {x["id"]: x for x in pack["sections"]}
    assert {r["common_name"] for r in s["inventory"]["rows"]} == {"api.pay.bank.internal", "legacy.pay.bank.internal"}
    assert "card-api" in s["inventory"]["text"]
    assert s["integrity"]["data"]["valid"] is True
    assert s["changes"]["rows"] and all(r["cite"].startswith("approval:") for r in s["changes"]["rows"])
    assert any("no owning app" in g for g in pack["gaps"])
    md = client.get("/api/v1/reports/pci-evidence?format=markdown", headers=ADMIN)
    assert md.headers["content-type"].startswith("text/markdown")
    assert md.text.startswith("# PCI DSS v4.0 4.2.1.1 evidence") and "## Gaps to resolve" in md.text
    assert "| common_name |" in md.text


# ------------------------------------------------------------------ the model
def _settings(**kw):
    rt = get_runtime()
    for k, v in kw.items():
        setattr(rt.settings, k, v)
    return rt


def test_off_by_default(client):
    assert get_runtime().settings.ai_provider == "off"
    r = client.post("/api/v1/evidence/ask", headers=ADMIN, json={"question": "which certificates expire soon?"})
    assert r.status_code == 503 and r.json()["hint"].endswith("/api/v1/evidence/query")


def test_anthropic_picks_the_query_and_sees_no_records(client):
    prod, dev, outside = _estate(client)
    sent = []

    def handler(req: httpx.Request):
        sent.append(json.loads(req.content))
        assert req.url.path == "/v1/messages" and req.headers["x-api-key"] == "k"
        return httpx.Response(200, json={"content": [{"type": "text", "text": json.dumps({
            "source": "certificates", "filters": {"key_size": 2048, "environment": "prod",
                                                  "issued_by_certadillo": False}})}]})

    rt = _settings(ai_provider="anthropic", ai_model="claude-opus-5-5", ai_api_key="k")
    try:
        with rt.platform() as p:
            out = ai.ask(p.s, p.settings, "every RSA-2048 certificate in production issued outside Certadillo",
                         "auditor-1", http=httpx.Client(transport=httpx.MockTransport(handler)))
            p.commit()
        assert out["answered"] and out["result"]["rows"][0]["cite"] == f"certificate:{outside}"
        body = json.dumps(sent[0])
        assert "RSA-2048 certificate in production" in body and "key_size_below" in body  # question + schema
        for secret in ("legacy.pay.bank.internal", "api.pay.bank.internal", "card-api", "10.0.0.7"):
            assert secret not in body  # no records leave
        with rt.platform() as p:
            ev = p.s.query(AuditEvent).filter_by(action="ai.ask").one()
            assert ev.details["model"] == "claude-opus-5-5" and "no records" in ev.details["sent"]
    finally:
        _settings(ai_provider="off", ai_model=None, ai_api_key=None)


def test_a_self_hosted_model_and_bad_answers(client):
    _estate(client)
    answers = iter([
        '{"unsupported": "there is no filter for HSM serial numbers"}',
        'Sure! {"source": "certificates", "filters": {"drop_table": "certificates"}}',
        "I cannot help with that.",
    ])

    def handler(req: httpx.Request):
        assert req.url.host == "llm.bank.internal" and req.url.path == "/v1/chat/completions"
        assert "Authorization" not in req.headers  # no key configured for the local model
        return httpx.Response(200, json={"choices": [{"message": {"content": next(answers)}}]})

    rt = _settings(ai_provider="openai-compatible", ai_model="llama-3.3-70b", ai_base_url="http://llm.bank.internal:8000")
    http = httpx.Client(transport=httpx.MockTransport(handler))
    try:
        with rt.platform() as p:
            a = ai.ask(p.s, p.settings, "which HSM serial holds the root?", "u", http=http)
            assert not a["answered"] and "HSM serial" in a["reason"]
            b = ai.ask(p.s, p.settings, "drop everything", "u", http=http)
            assert not b["answered"] and "unknown filter" in b["reason"]
            c = ai.ask(p.s, p.settings, "anything", "u", http=http)
            assert not c["answered"] and "JSON" in c["reason"]
    finally:
        _settings(ai_provider="off", ai_model=None, ai_base_url=None)


def test_model_calls_go_through_the_egress_list(client, monkeypatch):
    rt = _settings(ai_provider="openai-compatible", ai_model="m", ai_base_url="https://llm.outside.example")
    monkeypatch.setenv("CERTADILLO_EGRESS_ALLOW", "llm.bank.internal")
    monkeypatch.setattr(rt.settings, "egress_allow", ["llm.bank.internal"], raising=False)
    try:
        r = client.post("/api/v1/evidence/ask", headers=ADMIN, json={"question": "which certificates expire soon?"})
        assert r.status_code == 503 and "could not be used" in r.json()["message"]
    finally:
        _settings(ai_provider="off", ai_model=None, ai_base_url=None)


# ------------------------------------------------------------------ MCP and CLI
def test_agents_query_but_bring_their_own_model(client, monkeypatch):
    _estate(client)
    key = client.post("/api/v1/principals", headers=ADMIN, json={"name": "claude-agent", "role": "assistant"})
    h = {"X-API-Key": key.json()["api_key"]}
    srv = Server(ReadOnlyAPI(TestClient(client.app, headers=h)))
    res = srv.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
        "name": "evidence_query", "arguments": {"source": "certificates", "filters": {"owned": "false"}}}})
    assert res["result"]["isError"] is False
    assert json.loads(res["result"]["content"][0]["text"])["count"] == 1
    res = srv.handle({"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                      "params": {"name": "pci_evidence", "arguments": {}}})
    assert json.loads(res["result"]["content"][0]["text"])["status"].startswith("draft")
    assert client.post("/api/v1/evidence/ask", headers=h, json={"question": "anything at all"}).status_code == 403

    rt = get_runtime()
    monkeypatch.setattr("certadillo.runtime.init_runtime", lambda *a, **k: rt)
    out = CliRunner().invoke(main, ["evidence", "query", "--source", "certificates", "--filter", "key_size=2048",
                                    "--filter", "environment=prod"])
    assert out.exit_code == 0 and '"count": 1' in out.output
    out = CliRunner().invoke(main, ["evidence", "pci", "--markdown"])
    assert out.exit_code == 0 and out.output.startswith("# PCI DSS")
    out = CliRunner().invoke(main, ["evidence", "ask", "anything"])
    assert out.exit_code != 0 and "evidence query" in out.output
