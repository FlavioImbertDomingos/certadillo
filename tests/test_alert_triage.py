"""Alert triage write-ups.

For a certificate alert, an issuing CA alert and an upstream CA alert: what
depends on it, who acts, by when, and drafts of the change, built from the
inventory. Posting sends text to Slack, Jira or ServiceNow and changes nothing.
"""
from __future__ import annotations

import datetime as dt
import json

import httpx
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi.testclient import TestClient

from certadillo.alerting import evaluator, triage
from certadillo.alerting.notifiers import JiraNotifier, ServiceNowNotifier, SlackNotifier
from certadillo.ca.authority import cert_row_fields
from certadillo.db import AlertState, Certificate
from certadillo.mcp_server import ReadOnlyAPI, Server
from certadillo.runtime import get_runtime
from conftest import ADMIN, APPROVER, onboard

NOW = dt.datetime.now(dt.timezone.utc)


def _reconcile():
    with get_runtime().platform() as p:
        evaluator.reconcile(p.s, p.settings, p.policies, [])
        p.commit()


def _alert(client, rule, **labels) -> dict:
    _reconcile()
    rows = client.get("/api/v1/alerts", headers=ADMIN).json()
    hits = [a for a in rows if a["rule"] == rule and all(a["labels"].get(k) == v for k, v in labels.items())]
    assert hits, [(a["rule"], a["labels"]) for a in rows]
    return hits[0]


def _cert(cn, days, app_id=None, chain=None, location="10.0.0.5:443") -> int:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, cn)])
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(NOW - dt.timedelta(days=80))
            .not_valid_after(NOW + dt.timedelta(days=days))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(cn)]), critical=False)
            .sign(key, hashes.SHA256()))
    with get_runtime().platform() as p:
        row = Certificate(source="discovered", status="active", location=location, app_id=app_id,
                          chain_pem=chain, **cert_row_fields(cert))
        p.s.add(row)
        p.commit()
        return row.id


def test_an_expiring_certificate(client):
    app_id, _ = onboard(client, name="card-api", env="prod", domains=("*.pay.bank.internal",))
    cid = _cert("api.pay.bank.internal", 3, app_id=app_id)
    a = _alert(client, "CertificateExpiringSoon", common_name="api.pay.bank.internal")
    t = client.get(f"/api/v1/alerts/{a['fingerprint']}/triage", headers=APPROVER).json()
    assert t["subject"].startswith("api.pay.bank.internal expires")
    assert t["who"]["team"] == "team-card-api" and t["who"]["contact"] == "t@example.com"
    assert {d["what"] for d in t["depends_on"]} >= {"certificate", "app", "location"}
    assert t["by_when"] < t["expires"]  # act before it expires
    kinds = [x["kind"] for x in t["actions"]]
    assert "replace" in kinds and "ticket" in kinds
    assert "Who acts: team-card-api (t@example.com)" in t["text"] and "By when:" in t["text"]
    assert f"certificate:{cid}" in json.dumps(t)


def test_an_unowned_certificate_names_the_best_guess(client):
    onboard(client, name="card-api", domains=("*.pay.bank.internal",))
    _cert("billing.pay.bank.internal", 3)
    a = _alert(client, "CertificateExpiringSoon", common_name="billing.pay.bank.internal")
    t = client.get(f"/api/v1/alerts/{a['fingerprint']}/triage", headers=ADMIN).json()
    assert t["who"]["unowned"] and t["who"]["app"] == "card-api"
    assert t["who"]["owner_evidence"]
    assert "assign_owner" in [x["kind"] for x in t["actions"]]
    assert "best guess" in t["text"]


def test_an_issuing_ca_running_short(client):
    _, h = onboard(client, name="card-api", domains=("*.pay.bank.internal",))
    from conftest import issue

    issue(client, h)
    with get_runtime().platform() as p:
        p.ca.create_subordinate(p.ca.get("root-ca"), "issuing-short", years=200 / 365)
        p.ca.get("issuing-short").owner = "pki-team"
        p.commit()
    a = _alert(client, "CAExpiring", ca="issuing-short")
    t = client.get(f"/api/v1/alerts/{a['fingerprint']}/triage", headers=ADMIN).json()
    assert t["who"]["owner"] == "pki-team"
    assert t["subject"].startswith("CA issuing-short (issuing)")
    kinds = [x["kind"] for x in t["actions"]]
    assert "ca_request" in kinds  # the rollover is due and nothing has been asked yet
    # issuing-ca-1 has certificates: a campaign draft moves them once a successor issues
    with get_runtime().platform() as p:
        st = AlertState(fingerprint="x" * 16, rule="IssuanceTruncated", severity="critical",
                        summary="issuing-ca-1 test", labels={"ca": "issuing-ca-1"})
        t = triage.triage(p.s, p.settings, p.policies, st)
    camp = next(x for x in t["actions"] if x["kind"] == "renewal_campaign")
    assert camp["draft"]["criteria"] == {"ca": "issuing-ca-1"}
    assert any(d["what"] == "app" and d["ref"] == "card-api" for d in t["depends_on"])


def test_an_upstream_ca_with_its_dependents(client):
    app_id, _ = onboard(client, name="card-api", domains=("*.pay.bank.internal",))
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "Vault Intermediate")])
    up = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
          .serial_number(5).not_valid_before(NOW - dt.timedelta(days=1)).not_valid_after(NOW + dt.timedelta(days=40))
          .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True).sign(key, hashes.SHA256()))
    chain = up.public_bytes(serialization.Encoding.PEM).decode()
    c1 = _cert("a.pay.bank.internal", 60, app_id=app_id, chain=chain)
    _cert("b.pay.bank.internal", 60, app_id=app_id, chain=chain)
    a = _alert(client, "UpstreamCAExpiring")
    t = client.get(f"/api/v1/alerts/{a['fingerprint']}/triage", headers=ADMIN).json()
    assert t["depends_on"][0]["ref"] == "card-api" and "2 certificate(s)" in t["depends_on"][0]["detail"]
    camp = next(x for x in t["actions"] if x["kind"] == "renewal_campaign")
    assert c1 in camp["draft"]["criteria"]["cert_ids"]
    assert "Certadillo cannot" in t["who"]["detail"]


def test_posting_sends_text_and_changes_nothing(client):
    app_id, _ = onboard(client, name="card-api", domains=("*.pay.bank.internal",))
    _cert("api.pay.bank.internal", 3, app_id=app_id)
    a = _alert(client, "CertificateExpiringSoon")
    with get_runtime().platform() as p:
        t = triage.triage(p.s, p.settings, p.policies, p.s.get(AlertState, a["fingerprint"]))
    sent = []

    def handler(req: httpx.Request):
        sent.append((str(req.url), json.loads(req.content)))
        return httpx.Response(201, json={})

    http = httpx.Client(transport=httpx.MockTransport(handler))
    triage.post(t, SlackNotifier("https://hooks.slack.example/x", client=http))
    triage.post(t, JiraNotifier("https://jira.example", "u", "t", "PKI", client=http))
    triage.post(t, ServiceNowNotifier("https://snow.example", "u", "p", "PKI Ops", client=http))
    assert sent[0][1]["text"].startswith("[CRITICAL] CertificateExpiringSoon")
    assert sent[1][1]["fields"]["labels"] == ["certadillo", "CertificateExpiringSoon", "triage"]
    assert sent[2][1]["correlation_id"] == a["fingerprint"] and sent[2][1]["assignment_group"] == "PKI Ops"
    with pytest.raises(ValueError, match="cannot post"):
        triage.post(t, type("N", (), {"name": "log"})())
    # no channel configured on this server
    r = client.post(f"/api/v1/alerts/{a['fingerprint']}/triage/post", headers=ADMIN, json={"channel": "jira"})
    assert r.status_code == 400 and "no jira channel" in r.text
    assert client.post(f"/api/v1/alerts/{a['fingerprint']}/triage/post", headers=APPROVER,
                       json={"channel": "slack"}).status_code == 403
    assert client.get("/api/v1/alerts/nope/triage", headers=ADMIN).status_code == 404


def test_mcp_and_cli(client, monkeypatch):
    app_id, _ = onboard(client, name="card-api", domains=("*.pay.bank.internal",))
    _cert("api.pay.bank.internal", 3, app_id=app_id)
    a = _alert(client, "CertificateExpiringSoon")
    key = client.post("/api/v1/principals", headers=ADMIN, json={"name": "claude-agent", "role": "assistant"})
    srv = Server(ReadOnlyAPI(TestClient(client.app, headers={"X-API-Key": key.json()["api_key"]})))
    res = srv.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                      "params": {"name": "triage_alert", "arguments": {"fingerprint": a["fingerprint"]}}})
    assert res["result"]["isError"] is False
    assert json.loads(res["result"]["content"][0]["text"])["who"]["team"] == "team-card-api"
    from click.testing import CliRunner

    from certadillo.cli import main

    rt = get_runtime()
    monkeypatch.setattr("certadillo.runtime.init_runtime", lambda *k, **kw: rt)
    out = CliRunner().invoke(main, ["triage", a["fingerprint"]])
    assert out.exit_code == 0 and out.output.startswith("[CRITICAL] CertificateExpiringSoon")
