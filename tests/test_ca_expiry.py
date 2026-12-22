"""Issuing CAs running out, and CA certificates Certadillo does not hold.

A certificate cannot outlive the CA that signs it. These tests cover the
failure in which an intermediate quietly expires under certificates that are
still in date: issuance must never use an expired CA, must say when it cuts a
certificate short, and must warn about the CAs in upstream chains as early as
about its own.
"""
from __future__ import annotations

import datetime as dt

import pytest
import yaml
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi.testclient import TestClient

from certadillo.alerting import evaluator
from certadillo.api.app import create_app
from certadillo.ca.authority import CAUnusable
from certadillo.db import AuditEvent, Certificate
from certadillo.observability.metrics import ISSUANCE_TRUNCATED
from certadillo.runtime import get_runtime
from conftest import ADMIN, APPROVER, make_csr, make_settings, onboard

NOW = dt.datetime.now(dt.timezone.utc)


def _short_ca(name: str, days: float):
    """An issuing CA under the root that lives `days` days (0: already expired)."""
    with get_runtime().platform() as p:
        p.ca.create_subordinate(p.ca.get("root-ca"), name, years=days / 365)
        p.commit()


def _alerts(rule: str | None = None) -> list:
    with get_runtime().platform() as p:
        out = evaluator.evaluate(p.s, p.settings, p.policies)
    return [a for a in out if rule is None or a.rule == rule]


def _pin(client, folder_name: str, ca: str) -> int:
    r = client.post("/api/v1/folders", headers=ADMIN, json={
        "name": folder_name, "settings": {"issuing_ca": {"value": ca, "locked": False}}})
    assert r.status_code == 202, r.text
    return client.post(f"/api/v1/approvals/{r.json()['approval_id']}/approve",
                       headers=APPROVER).json()["payload"]["folder_id"]


def _app_in(client, folder: int, name: str, domains=("*.pay.bank.internal",)) -> dict:
    team = client.post("/api/v1/teams", json={"name": f"team-{name}", "contact_email": "t@example.com"},
                       headers=ADMIN).json()["id"]
    app = client.post("/api/v1/apps", headers=ADMIN, json={
        "team_id": team, "name": name, "environment": "dev", "profile": "tls-server",
        "allowed_domains": list(domains), "folder_id": folder}).json()
    if app["status"] == "pending_approval":
        client.post(f"/api/v1/approvals/{app['approval_id']}/approve", headers=APPROVER)
    return {"X-API-Key": client.post(f"/api/v1/apps/{app['id']}/credentials", headers=ADMIN).json()["api_key"]}


def _request(client, h, cn="api.pay.bank.internal"):
    _, csr = make_csr(cn, dns=[cn])
    return client.post("/api/v1/certificates", json={"csr_pem": csr}, headers=h)


# ------------------------------------------------------------------ never sign with an expired CA
def test_an_expired_issuing_ca_is_never_picked(client):
    _short_ca("issuing-dead", 0)  # newest, and already expired
    _, h = onboard(client)
    r = _request(client, h)
    assert r.status_code == 201, r.text
    cert = x509.load_pem_x509_certificate(r.json()["pem"].encode())
    assert "issuing-ca-1" in cert.issuer.rfc4514_string()
    assert cert.not_valid_after_utc > dt.datetime.now(dt.timezone.utc)
    # EST, SCEP, CMP and the TSA use the same choice
    with get_runtime().platform() as p:
        assert p.ca.default_issuing().name == "issuing-ca-1"


def test_a_folder_pinned_to_an_expired_ca_gets_503_and_an_alert(client):
    _short_ca("issuing-dead", 0)
    h = _app_in(client, _pin(client, "Pinned", "issuing-dead"), "pinned-app")
    r = _request(client, h)
    assert r.status_code == 503, r.text
    assert r.json()["error"] == "ca_unavailable" and "issuing-dead expired" in r.json()["message"]
    with get_runtime().platform() as p:
        assert p.s.query(Certificate).filter_by(source="issued").count() == 0  # nothing born expired
    [a] = _alerts("PinnedIssuingCAUnusable")
    assert a.severity == "critical" and a.labels == {"ca": "issuing-dead", "folder": "Pinned",
                                                  "action": "person", "owner": "unassigned"}


def test_the_newest_ca_that_outlives_the_request_is_preferred(client):
    _short_ca("issuing-short", 10)  # newest, but shorter than tls-server's 30-day default
    _, h = onboard(client)
    cert = x509.load_pem_x509_certificate(_request(client, h).json()["pem"].encode())
    assert "issuing-ca-1" in cert.issuer.rfc4514_string()
    with get_runtime().platform() as p:
        # without a validity to cover, the newest valid CA is the default
        assert p.ca.default_issuing().name == "issuing-short"
        assert p.ca.default_issuing(min_remaining=dt.timedelta(days=30)).name == "issuing-ca-1"


def test_no_valid_issuing_ca_stops_issuance_and_alerts(client, monkeypatch):
    import certadillo.ca.authority as authority

    later = dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=365 * 6)  # issuing-ca-1 lives 5 years

    class Later(dt.datetime):
        @classmethod
        def now(cls, tz=None):
            return later

    _, h = onboard(client)
    monkeypatch.setattr(authority, "datetime", Later)
    r = _request(client, h)
    assert r.status_code == 503 and "every issuing CA has expired" in r.json()["message"]
    with get_runtime().platform() as p:
        with pytest.raises(CAUnusable):
            p.ca.default_issuing()
        found = evaluator._issuing_ca_alerts(p.s, p.policies, later)
    assert [a.rule for a in found] == ["NoValidIssuingCA"]


# ------------------------------------------------------------------ say when certificates are cut short
@pytest.fixture
def long_profile_client(tmp_path):
    """A profile that may live longer than the 5-year issuing CA."""
    pol = tmp_path / "policies.yaml"
    pol.write_text(yaml.safe_dump({"include_defaults": True, "profiles": {"tls-server": {
        "default_validity_days": 2000, "max_validity_days": 2000}}}))
    with TestClient(create_app(make_settings(tmp_path, policy_file=str(pol)), background=False)) as c:
        yield c


def test_a_certificate_cut_short_is_counted_audited_and_alerted(long_profile_client):
    client = long_profile_client
    before = ISSUANCE_TRUNCATED.labels(ca="issuing-ca-1", profile="tls-server")._value.get()
    _, h = onboard(client)
    r = _request(client, h)
    assert r.status_code == 201, r.text
    cert = x509.load_pem_x509_certificate(r.json()["pem"].encode())
    with get_runtime().platform() as p:
        ca_cert = x509.load_pem_x509_certificate(p.ca.get("issuing-ca-1").cert_pem.encode())
        event = p.s.query(AuditEvent).filter_by(action="certificate.issue").order_by(AuditEvent.id.desc()).first()
    assert cert.not_valid_after_utc == ca_cert.not_valid_after_utc  # capped, not 2000 days
    assert ISSUANCE_TRUNCATED.labels(ca="issuing-ca-1", profile="tls-server")._value.get() == before + 1
    details = event.details if isinstance(event.details, dict) else __import__("json").loads(event.details)
    assert details["truncated_from_days"] == 2000
    [a] = _alerts("IssuanceTruncated")
    assert a.labels == {"ca": "issuing-ca-1", "profile": "tls-server", "action": "person",
                        "owner": "unassigned"} and "2000-day maximum" in a.summary


def test_no_truncation_alert_while_a_ca_outlives_every_profile(client):
    _, h = onboard(client)
    assert _request(client, h).status_code == 201
    assert _alerts("IssuanceTruncated") == [] and _alerts("NoValidIssuingCA") == []
    _short_ca("issuing-short", 10)  # a short newer CA does not matter while issuing-ca-1 covers 90 days
    assert _alerts("IssuanceTruncated") == []


# ------------------------------------------------------------------ CA certificates in upstream chains
def _ca_cert(cn: str, days: int, issuer_key=None, issuer_name=None):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, cn)])
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(issuer_name or name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(NOW - dt.timedelta(days=700)).not_valid_after(NOW + dt.timedelta(days=days))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .sign(issuer_key or key, hashes.SHA256()))
    return cert, key


def _leaf(issuer_cert, issuer_key, days=30):
    key = ec.generate_private_key(ec.SECP256R1())
    return (x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "svc.bank.internal")]))
            .issuer_name(issuer_cert.subject).public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(NOW - dt.timedelta(days=1)).not_valid_after(NOW + dt.timedelta(days=days))
            .sign(issuer_key, hashes.SHA256()))


def _store_upstream(leaf, chain, app_id=None, backend="openbao"):
    from certadillo.ca.authority import cert_row_fields

    pem = lambda c: c.public_bytes(serialization.Encoding.PEM).decode()  # noqa: E731
    with get_runtime().platform() as p:
        p.s.add(Certificate(source="issued", backend=backend, profile="tls-server", app_id=app_id,
                            chain_pem="".join(pem(c) for c in chain), **cert_row_fields(leaf)))
        p.commit()


def test_an_expiring_intermediate_in_an_upstream_chain_alerts_once(client):
    root, root_key = _ca_cert("Bao Root", 3650)
    inter, inter_key = _ca_cert("Bao Intermediate", 14, root_key, root.subject)
    app_id, _ = onboard(client)
    for _ in range(3):  # three in-date certificates share one dying intermediate
        _store_upstream(_leaf(inter, inter_key), [inter, root], app_id)
    [a] = _alerts("UpstreamCAExpiring")
    assert a.severity == "critical" and "Bao Intermediate (openbao) expires in 13 days" in a.summary
    assert "3 active certificate(s) chain to it (teams: team-card-api)" in a.summary
    assert a.labels["certificates"] == "3"  # the root, 10 years out, is not reported


def test_an_expired_upstream_intermediate_is_reported_as_expired(client):
    root, root_key = _ca_cert("Bao Root", 3650)
    inter, inter_key = _ca_cert("Old Intermediate", -1, root_key, root.subject)
    _store_upstream(_leaf(inter, inter_key), [inter, root])
    [a] = _alerts("UpstreamCAExpiring")
    assert "expired on" in a.summary and a.severity == "critical"


def test_upstream_warning_a_year_ahead_and_nothing_beyond(client):
    root, root_key = _ca_cert("Bao Root", 3650)
    inter, inter_key = _ca_cert("Mid Intermediate", 300, root_key, root.subject)
    _store_upstream(_leaf(inter, inter_key), [inter, root])
    [a] = _alerts("UpstreamCAExpiring")
    assert a.severity == "warning"
    root2, root2_key = _ca_cert("Long Root", 3650)
    inter2, inter2_key = _ca_cert("Long Intermediate", 900, root2_key, root2.subject)
    _store_upstream(_leaf(inter2, inter2_key), [inter2, root2])
    assert [x.labels["subject"] for x in _alerts("UpstreamCAExpiring")] == ["CN=Mid Intermediate"]


def test_certadillos_own_cas_are_left_to_caexpiring(client):
    with get_runtime().platform() as p:
        chain = p.ca.chain(p.ca.get("issuing-ca-1"))
    leaf_key = ec.generate_private_key(ec.SECP256R1())
    leaf = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "x")]))
            .issuer_name(chain[0].subject).public_key(leaf_key.public_key()).serial_number(1)
            .not_valid_before(NOW).not_valid_after(NOW + dt.timedelta(days=1)).sign(leaf_key, hashes.SHA256()))
    _store_upstream(leaf, chain)
    assert _alerts("UpstreamCAExpiring") == []


def test_a_discovered_ca_certificate_gets_a_cas_lead_time(client):
    inter, _ = _ca_cert("Vendor Intermediate", 60)  # 60 days: too far out for a leaf warning, not for a CA
    pem = inter.public_bytes(serialization.Encoding.PEM).decode()
    r = client.post("/api/v1/inventory/import", headers=ADMIN, json={"pem": pem, "location": "f5-dmz-01"})
    assert r.status_code in (200, 201), r.text
    [a] = _alerts("UpstreamCAExpiring")
    assert "Vendor Intermediate (imported) expires in" in a.summary and "found at f5-dmz-01" in a.summary
    assert not [x for x in _alerts("CertificateExpiringSoon") if "Vendor Intermediate" in x.summary]


def test_upstream_ca_expiry_is_exported_to_prometheus(client):
    from prometheus_client import generate_latest

    root, root_key = _ca_cert("Bao Root", 3650)
    inter, inter_key = _ca_cert("Bao Intermediate", 14, root_key, root.subject)
    _store_upstream(_leaf(inter, inter_key), [inter, root])
    text = generate_latest().decode()
    assert 'certadillo_upstream_ca_expiry_timestamp_seconds{fingerprint="' in text
    assert 'subject="CN=Bao Intermediate"' in text and 'via="openbao"' in text
