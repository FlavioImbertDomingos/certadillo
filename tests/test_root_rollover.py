"""Root lead time and root rollover.

A root is built into trust stores and devices, so it gets years of warning,
and its successor is published cross-signed both ways: certificates under the
new root validate for clients that only trust the old one, and old
certificates validate for clients that already moved to the new one. The
chains are checked with OpenSSL, not only with our own code.
"""
from __future__ import annotations

import datetime as dt
import shutil
import subprocess

import pytest
from click.testing import CliRunner
from cryptography import x509
from cryptography.hazmat.primitives import serialization

from certadillo.alerting import evaluator
from certadillo.ca import rollover
from certadillo.ca.offline import CeremonyError, offline_cross_sign, offline_init
from certadillo.ca.rootroll import RootRolloverError, import_root, link_builder, roll_online
from certadillo.cli import main
from certadillo.runtime import get_runtime
from conftest import ADMIN, APPROVER, make_csr, onboard

needs_openssl = pytest.mark.skipif(shutil.which("openssl") is None, reason="openssl not installed")


def _roll(name="root-ca-2", old="root-ca"):
    with get_runtime().platform() as p:
        res = roll_online(p, old, name, operator="alice", witness="bob")
        p.commit()
    return res


def _cert(name):
    with get_runtime().platform() as p:
        return x509.load_pem_x509_certificate(p.ca.get(name).cert_pem.encode())


def _pem(c) -> str:
    return c.public_bytes(serialization.Encoding.PEM).decode()


def _issue(client, h, cn="api.pay.bank.internal") -> dict:
    _, csr = make_csr(cn, dns=[cn])
    r = client.post("/api/v1/certificates", json={"csr_pem": csr}, headers=h)
    assert r.status_code == 201, r.text
    return r.json()


def _verify(tmp_path, trust: str, untrusted: str, leaf: str) -> subprocess.CompletedProcess:
    (tmp_path / "trust.pem").write_text(trust)
    (tmp_path / "untrusted.pem").write_text(untrusted or "")
    (tmp_path / "leaf.pem").write_text(leaf)
    args = ["openssl", "verify", "-CAfile", str(tmp_path / "trust.pem")]
    if untrusted:
        args += ["-untrusted", str(tmp_path / "untrusted.pem")]
    return subprocess.run(args + [str(tmp_path / "leaf.pem")], capture_output=True, text=True)


def _move_issuing(client, issuing: str, root: str):
    """Approve-ahead rollover of `issuing`, whose successor lands under `root`."""
    with get_runtime().platform() as p:
        pl = {x.ca: x for x in rollover.plans(p.s, p.settings, p.policies)}[issuing]
        assert pl.parent == root
        req = rollover.tick(p, pl.due_at + dt.timedelta(days=1))["requested"][0]
        p.commit()
    r = client.post("/api/v1/principals", headers=ADMIN, json={"name": f"approver-{root}", "role": "approver"})
    client.post(f"/api/v1/approvals/{req['approval_id']}/approve", headers=APPROVER)
    assert client.post(f"/api/v1/approvals/{req['approval_id']}/approve",
                       headers={"X-API-Key": r.json()["api_key"]}).json()["status"] == "approved"
    assert client.post(f"/api/v1/cas/{issuing}/switch", headers=ADMIN).status_code == 200
    return req["successor"]


# ------------------------------------------------------------------ online rollover
def test_online_root_rollover_publishes_both_links(client):
    res = _roll()
    old, new = _cert("root-ca"), _cert("root-ca-2")
    assert new.subject != old.subject and new.issuer == new.subject
    assert new.extensions.get_extension_for_class(x509.BasicConstraints).value.path_length == 2
    # the original root allows one CA level, so the cross path cannot work through it:
    # the new root waits until relying parties trust it
    assert res["standby"] and "root-activate" in res["note"]
    assert res["previous"] == "root-ca" and res["published"]["cross"].endswith("/pki/ca/root-ca-2/cross.crt")

    cross = x509.load_pem_x509_certificate(client.get("/pki/ca/root-ca-2/cross.pem").text.encode())
    link = x509.load_der_x509_certificate(client.get("/pki/ca/root-ca/link.crt").content)
    assert cross.subject == new.subject and cross.public_key() == new.public_key()
    cross.verify_directly_issued_by(old)
    assert link.subject == old.subject and link.public_key() == old.public_key()
    link.verify_directly_issued_by(new)
    assert cross.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    assert cross.not_valid_after_utc <= old.not_valid_after_utc

    assert client.get("/pki/ca/root-ca/cross.pem").status_code == 404
    assert client.get("/pki/ca/root-ca/other.pem").status_code == 404
    cas = {c["name"]: c for c in client.get("/api/v1/cas", headers=ADMIN).json()}
    assert cas["root-ca-2"]["successor_of"] == "root-ca" and cas["root-ca-2"]["cross_signed"]
    assert cas["root-ca"]["reverse_link"]
    with get_runtime().platform() as p, pytest.raises(RootRolloverError, match="already has a successor"):
        roll_online(p, "root-ca", "root-ca-3")


def test_cli_ceremony_needs_two_people(client, monkeypatch):
    rt = get_runtime()
    monkeypatch.setattr("certadillo.runtime.init_runtime", lambda *a, **k: rt)
    r = CliRunner().invoke(main, ["ca", "root-rollover", "--name", "root-ca-2", "--operator", "alice",
                                  "--witness", "Alice"])
    assert r.exit_code != 0 and "different person" in r.output
    r = CliRunner().invoke(main, ["ca", "root-rollover", "--name", "root-ca-2", "--operator", "alice",
                                  "--witness", "bob"])
    assert r.exit_code == 0, r.output
    assert '"previous": "root-ca"' in r.output


def test_a_link_needs_a_different_name():
    old = _cert_selfsigned("Same Root")
    with pytest.raises(RootRolloverError, match="different name"):
        link_builder(old, old)


@needs_openssl
def test_activation_moves_issuing_cas_to_the_new_root(client, tmp_path):
    _, h = onboard(client)
    _roll()
    with get_runtime().platform() as p:
        pl = {x.ca: x for x in rollover.plans(p.s, p.settings, p.policies)}["issuing-ca-1"]
    assert pl.parent == "root-ca"  # standby root: successors stay under the old root
    assert client.post("/api/v1/cas/root-ca/switch", headers=APPROVER).status_code == 403
    assert client.post("/api/v1/cas/root-ca/switch", headers=ADMIN).json()["successor"] == "root-ca-2"
    succ = _move_issuing(client, "issuing-ca-1", "root-ca-2")
    issued = _issue(client, h)
    assert x509.load_pem_x509_certificate(issued["pem"].encode()).issuer == _cert(succ).subject
    r = _verify(tmp_path, _pem(_cert("root-ca-2")), issued["chain_pem"], issued["pem"])
    assert r.returncode == 0, r.stdout + r.stderr


@needs_openssl
def test_cross_path_validates_against_either_root(client, tmp_path):
    """From a successor root on (path length 2), the next rollover's new
    hierarchy validates for clients of the old root through the cross
    certificate, from the first day."""
    _, h = onboard(client)
    _roll()
    client.post("/api/v1/cas/root-ca/switch", headers=ADMIN)
    mid = _move_issuing(client, "issuing-ca-1", "root-ca-2")
    res = _roll("root-ca-3", old="root-ca-2")
    assert not res["standby"]
    last = _move_issuing(client, mid, "root-ca-3")
    issued = _issue(client, h)
    chain = x509.load_pem_x509_certificates(issued["chain_pem"].encode())
    # the issuing CA, then the new root's cross certificate
    assert [c.subject for c in chain] == [_cert(last).subject, _cert("root-ca-3").subject]
    assert chain[1].issuer == _cert("root-ca-2").subject

    old_only = _verify(tmp_path, _pem(_cert("root-ca-2")), issued["chain_pem"], issued["pem"])
    assert old_only.returncode == 0, old_only.stdout + old_only.stderr
    new_only = _verify(tmp_path, _pem(_cert("root-ca-3")), issued["chain_pem"], issued["pem"])
    assert new_only.returncode == 0, new_only.stdout + new_only.stderr


@needs_openssl
def test_old_certificates_validate_for_clients_on_the_new_root(client, tmp_path):
    _, h = onboard(client)
    before = _issue(client, h)  # under issuing-ca-1 and the old root
    _roll()
    link = client.get("/pki/ca/root-ca/link.pem").text
    r = _verify(tmp_path, _pem(_cert("root-ca-2")), before["chain_pem"] + link, before["pem"])
    assert r.returncode == 0, r.stdout + r.stderr
    # without the reverse link it does not
    r = _verify(tmp_path, _pem(_cert("root-ca-2")), before["chain_pem"], before["pem"])
    assert r.returncode != 0


# ------------------------------------------------------------------ lead time and who acts
def test_roots_are_warned_about_years_ahead(client):
    with get_runtime().platform() as p:
        p.ca.create_root("root-short", years=2, common_name="Short Root")
        p.ca.create_root("root-shorter", years=0.5, common_name="Shorter Root")
        p.ca.get("root-short").owner = "pki-team"
        p.commit()
    with get_runtime().platform() as p:
        alerts = {a.labels["ca"]: a for a in evaluator.evaluate(p.s, p.settings, p.policies)
                  if a.rule == "CAExpiring"}
    assert alerts["root-short"].severity == "warning" and alerts["root-short"].labels["kind"] == "root"
    assert alerts["root-short"].labels["owner"] == "pki-team"
    assert "root-rollover" in alerts["root-short"].summary
    assert alerts["root-shorter"].severity == "critical"
    assert "root-ca" not in alerts  # twenty years left


def test_root_alert_names_the_successor(client):
    rt = get_runtime()
    rt.settings.root_expiry_warn_days = 365 * 30
    try:
        _roll()
        with rt.platform() as p:
            alerts = {a.labels["ca"]: a for a in evaluator.evaluate(p.s, p.settings, p.policies)
                      if a.rule == "CAExpiring"}
        assert "on standby" in alerts["root-ca"].summary and "root-activate root-ca" in alerts["root-ca"].summary
        client.post("/api/v1/cas/root-ca/switch", headers=ADMIN)
        with rt.platform() as p:
            alerts = {a.labels["ca"]: a for a in evaluator.evaluate(p.s, p.settings, p.policies)
                      if a.rule == "CAExpiring"}
        assert "successor root root-ca-2 is published" in alerts["root-ca"].summary
    finally:
        rt.settings.root_expiry_warn_days = 1095


# ------------------------------------------------------------------ offline roots
def test_offline_root_rollover(client, tmp_path):
    old_dir, new_dir = tmp_path / "old", tmp_path / "new"
    offline_init(old_dir, "Example Bank", "old-passphrase-long-enough")
    offline_init(new_dir, "Example Bank", "new-passphrase-long-enough", common_name="Example Bank Root CA 2",
                 path_length=2)
    old_pem, new_pem = (old_dir / "root.pem").read_text(), (new_dir / "root.pem").read_text()
    with pytest.raises(CeremonyError, match="wrong passphrase"):
        offline_cross_sign(old_dir, new_pem, "nope")
    cross = offline_cross_sign(old_dir, new_pem, "old-passphrase-long-enough")
    link = offline_cross_sign(new_dir, old_pem, "new-passphrase-long-enough")
    assert '"cross-sign"' in (old_dir / "signed.jsonl").read_text()

    with get_runtime().platform() as p:
        # publish the old offline root as Certadillo's, then its successor
        from certadillo.ca.offline import OFFLINE
        from certadillo.db import CertificateAuthority

        oc = x509.load_pem_x509_certificate(old_pem.encode())
        p.s.add(CertificateAuthority(name="offline-root", subject=oc.subject.rfc4514_string(), cert_pem=old_pem,
                                     key_ref=f"{OFFLINE}:x", signer_type=OFFLINE, is_root=True))
        p.s.flush()
        with pytest.raises(RootRolloverError, match="not for"):
            import_root(p, "offline-root-2", new_pem, "offline-root", link, cross)  # files swapped
        res = import_root(p, "offline-root-2", new_pem, "offline-root", cross, link, "alice", "bob")
        p.commit()
        assert res["previous"] == "offline-root"
        new = p.ca.get("offline-root-2")
        assert new.signer_type == "offline" and new.cross_cert_pem and p.ca.get("offline-root").link_cert_pem
        assert new.standby  # the old offline root allows one CA level
        with pytest.raises(RootRolloverError, match="offline root"):
            roll_online(p, "offline-root", "offline-root-3")


def _cert_selfsigned(cn: str) -> x509.Certificate:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec

    key = ec.generate_private_key(ec.SECP256R1())
    n = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, cn)])
    now = dt.datetime.now(dt.timezone.utc)
    return (x509.CertificateBuilder().subject_name(n).issuer_name(n).public_key(key.public_key()).serial_number(1)
            .not_valid_before(now).not_valid_after(now + dt.timedelta(days=10))
            .add_extension(x509.BasicConstraints(ca=True, path_length=1), critical=True).sign(key, hashes.SHA256()))
