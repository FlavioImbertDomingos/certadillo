"""Renewal paths that depend on themselves.

If Certadillo's own access (Vault's TLS, a login or client certificate, a peer
it must reach) chains to one of its own CAs, that CA expiring can lock it out
of the very systems it needs to fix the expiry. These tests check the finding,
the alert, and that nothing else is reported.
"""
from __future__ import annotations

import datetime as dt
import logging

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from certadillo import selfdeps
from certadillo.alerting import evaluator
from certadillo.runtime import get_runtime
from conftest import make_csr, onboard


def _pem(cert) -> bytes:
    return cert.public_bytes(serialization.Encoding.PEM)


def _own(name="root-ca"):
    with get_runtime().platform() as p:
        return x509.load_pem_x509_certificate(p.ca.get(name).cert_pem.encode())


def _foreign_ca():
    key = ec.generate_private_key(ec.SECP256R1())
    n = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "Somebody Else's CA")])
    now = dt.datetime.now(dt.timezone.utc)
    return (x509.CertificateBuilder().subject_name(n).issuer_name(n).public_key(key.public_key()).serial_number(7)
            .not_valid_before(now - dt.timedelta(days=1)).not_valid_after(now + dt.timedelta(days=900))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .sign(key, hashes.SHA256()))


def _issued_leaf(client) -> x509.Certificate:
    _, h = onboard(client)
    _, csr = make_csr("vault-agent.pay.bank.internal", dns=["vault-agent.pay.bank.internal"])
    r = client.post("/api/v1/certificates", json={"csr_pem": csr}, headers=h)
    assert r.status_code == 201, r.text
    return x509.load_pem_x509_certificate(r.json()["pem"].encode())


def _alerts():
    with get_runtime().platform() as p:
        return [a for a in evaluator.evaluate(p.s, p.settings, p.policies) if a.rule == "SelfDependency"]


def test_a_vault_bundle_holding_our_root_is_reported(client, tmp_path):
    rt = get_runtime()
    bundle = tmp_path / "vault-ca.pem"
    bundle.write_bytes(_pem(_foreign_ca()) + _pem(_own()))
    rt.settings.vault_cacert = str(bundle)
    try:
        [a] = _alerts()
        assert a.labels["ca"] == "root-ca" and a.labels["source"] == "CERTADILLO_VAULT_CACERT"
        assert a.labels["action"] == "person"
        assert "Vault's TLS" in a.summary and "trusts only certificates from" in a.summary
    finally:
        rt.settings.vault_cacert = None
    assert _alerts() == []


def test_a_credential_issued_by_our_issuing_ca_is_reported(client, tmp_path):
    rt = get_runtime()
    cred = tmp_path / "agent-login.pem"
    cred.write_bytes(_pem(_issued_leaf(client)))
    rt.settings.self_dependency_files = [str(cred)]
    try:
        [a] = _alerts()
        assert a.labels["ca"] == "issuing-ca-1"
        assert "agent-login.pem" in a.summary and "issued by" in a.summary
        # the issuing CA lives five years: a warning, not a page
        assert a.severity == "warning"
    finally:
        rt.settings.self_dependency_files = []


def test_foreign_and_unreadable_files_are_not_findings(client, tmp_path):
    rt = get_runtime()
    other = tmp_path / "other.pem"
    other.write_bytes(_pem(_foreign_ca()))
    rt.settings.self_dependency_files = [str(other), str(tmp_path / "missing.pem")]
    rt.settings.audit_ship_cacert = str(other)
    try:
        assert _alerts() == []
    finally:
        rt.settings.self_dependency_files = []
        rt.settings.audit_ship_cacert = None


def test_database_tls_files_come_from_the_url(client, tmp_path):
    root = tmp_path / "db-root.pem"
    root.write_bytes(_pem(_own()))

    class S:
        db_url = f"postgresql+psycopg://certadillo@db/certadillo?sslmode=verify-full&sslrootcert={root}"
        vault_cacert = audit_ship_cacert = None
        self_dependency_files = []

    with get_runtime().platform() as p:
        [d] = selfdeps.find(p.s, S())
    assert d.source == "sslrootcert in CERTADILLO_DB_URL" and d.ca == "root-ca"


def test_peers_are_probed_through_the_egress_list(client, monkeypatch):
    rt = get_runtime()
    leaf = _issued_leaf(client)
    asked = []

    def fake_fetch(url):
        asked.append(url)
        return [leaf] if "vault" in url else [_foreign_ca()]

    monkeypatch.setattr(rt.settings, "vault_addr", "https://vault.bank.internal:8200")
    monkeypatch.setattr(rt.settings, "base_url", "https://pki.bank.internal")
    try:
        with rt.platform() as p:
            deps = selfdeps.refresh_probes(p.s, rt.settings, fetch=fake_fetch)
        assert [d.source for d in deps] == ["https://vault.bank.internal:8200"]
        assert "https://pki.bank.internal" in asked
        [a] = _alerts()
        assert a.labels["source"] == "https://vault.bank.internal:8200" and "Vault presents" in a.summary

        # a peer outside the egress allow-list is not contacted
        monkeypatch.setenv("CERTADILLO_EGRESS_ALLOW", "pki.bank.internal")
        monkeypatch.setattr(rt.settings, "egress_allow", ["pki.bank.internal"], raising=False)
        asked.clear()
        with rt.platform() as p:
            selfdeps.refresh_probes(p.s, rt.settings, fetch=fake_fetch)
        assert asked == ["https://pki.bank.internal"]
    finally:
        selfdeps._probed.update(at=None, deps=[])


def test_plain_http_peers_are_not_probed(client):
    class S:
        base_url = "http://localhost:8080"
        vault_addr = "http://127.0.0.1:8200"
        oidc_issuer = oidc_jwks_uri = None
        audit_ship = ["file:///var/log/x"]

    assert selfdeps.probe_targets(S()) == []


def test_startup_logs_a_warning(client, tmp_path):
    rt = get_runtime()
    bundle = tmp_path / "vault-ca.pem"
    bundle.write_bytes(_pem(_own()))
    rt.settings.vault_cacert = str(bundle)
    seen: list[str] = []

    class Grab(logging.Handler):
        def emit(self, record):
            seen.append(record.getMessage())

    h = Grab(level=logging.WARNING)
    selfdeps.log.addHandler(h)
    try:
        with rt.platform() as p:
            assert len(selfdeps.warn_at_startup(p.s, rt.settings)) == 1
        assert seen and "self-dependency" in seen[0] and "root-ca" in seen[0]
    finally:
        selfdeps.log.removeHandler(h)
        rt.settings.vault_cacert = None
