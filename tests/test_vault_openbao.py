"""HashiCorp Vault and OpenBao as issuer, discovery source and credential store.

The live tests start `vault server -dev` and `bao server -dev` for each binary
that is installed, and run the same checks against both products. CI runs them
in a matrix (one binary per job); CERTADILLO_TEST_VAULT_BIN limits a run to one
binary. The CEL backstop tests run on OpenBao only: Vault has no CEL roles.
The shipped ACL policies in deploy/ are loaded as they are, so a policy that
grants too much or too little fails here.
"""
from __future__ import annotations

import datetime as dt
import json
import os
import shutil
import socket
import subprocess
import time
from pathlib import Path

import httpx
import pytest
import yaml
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID
from fastapi.testclient import TestClient

from certadillo.ca.backends import clear_backends
from certadillo.ca.cel_policy import CelCompileError, compilable_profiles, compile_profile, push_roles
from certadillo.ca.issuers.vault_pki import VaultPkiError, VaultPkiIssuer, colon_serial
from certadillo.policy.engine import Decision, load_policies
from conftest import ADMIN, make_csr, make_settings

ROOT = Path(__file__).resolve().parent.parent
ROOT_TOKEN = "certadillo-test-root"
_only = os.environ.get("CERTADILLO_TEST_VAULT_BIN")
BINARIES = [_only] if _only else ["vault", "bao"]


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Server:
    def __init__(self, binary: str, addr: str):
        self.binary, self.addr = binary, addr
        self.is_openbao = binary.endswith("bao")

    def call(self, method, path, token=ROOT_TOKEN, **kw):
        return httpx.request(method, f"{self.addr}/v1/{path}", headers={"X-Vault-Token": token}, timeout=10, **kw)

    def admin(self, method, path, **kw):
        r = self.call(method, path, **kw)
        assert r.status_code < 300, f"{method} {path}: {r.status_code} {r.text}"
        return r.json() if r.content else {}

    def token_for(self, policy_file: str, name: str) -> str:
        self.admin("PUT", f"sys/policies/acl/{name}", json={"policy": (ROOT / policy_file).read_text()})
        return self.admin("POST", "auth/token/create", json={"policies": [name], "no_default_policy": True}
                          )["auth"]["client_token"]


@pytest.fixture(scope="module", params=BINARIES)
def server(request):
    binary = request.param
    if shutil.which(binary) is None:
        pytest.skip(f"{binary} binary not installed")
    port = _free_port()
    addr = f"http://127.0.0.1:{port}"
    proc = subprocess.Popen([binary, "server", "-dev", f"-dev-root-token-id={ROOT_TOKEN}",
                             f"-dev-listen-address=127.0.0.1:{port}"],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(300):
        try:
            if httpx.get(f"{addr}/v1/sys/health", timeout=1).status_code == 200:
                break
        except httpx.HTTPError:
            pass
        time.sleep(0.1)
    else:
        proc.kill()
        pytest.skip(f"{binary} dev server did not start")
    s = Server(binary, addr)
    s.admin("POST", "sys/mounts/pki", json={"type": "pki", "config": {"max_lease_ttl": "87600h"}})
    s.admin("POST", "pki/root/generate/internal", json={"common_name": f"{binary} test root", "key_type": "ec",
                                                         "key_bits": 384, "ttl": "8760h"})
    s.admin("POST", "pki/roles/certadillo", json={"allowed_domains": "bank.internal", "allow_subdomains": True,
                                                  "max_ttl": "2160h", "key_type": "any"})
    s.admin("POST", "sys/mounts/kv1", json={"type": "kv", "options": {"version": "1"}})
    yield s
    proc.terminate()
    proc.wait(timeout=10)


@pytest.fixture(autouse=True)
def _fresh_registry():
    clear_backends()
    yield
    clear_backends()


def csr_for(cn="api.pay.bank.internal", key=None, dns=None):
    key = key or ec.generate_private_key(ec.SECP256R1())
    b = x509.CertificateSigningRequestBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)]))
    if dns:
        b = b.add_extension(x509.SubjectAlternativeName([x509.DNSName(d) for d in dns]), critical=False)
    return b.sign(key, hashes.SHA256())


def issuer(server, token, tmp_path, **cfg):
    tf = tmp_path / f"token-{abs(hash(token))}"
    tf.write_text(token)
    base = {"addr": server.addr, "insecure_http": True, "token_ref": f"file:{tf}", "cel_domains": ["bank.internal"]}
    return VaultPkiIssuer("upstream", {**base, **cfg})


def decision(profile="tls-server", dns=("api.pay.bank.internal",), days=30, **kw):
    return Decision(profile=profile, validity=dt.timedelta(days=days), dns_names=list(dns),
                    common_name=kw.pop("common_name", dns[0] if dns else None), **kw)


# ------------------------------------------------------------------ role mode, both products
def test_role_mode_signs_revokes_and_is_discovered(server, tmp_path, monkeypatch):
    app_token = server.token_for("deploy/vault/certadillo-pki.hcl", "certadillo-pki")
    iss = issuer(server, app_token, tmp_path, policy="role")
    csr = csr_for()
    leaf, chain, ref = iss.sign(csr, decision())
    assert leaf.public_key().public_numbers() == csr.public_key().public_numbers()
    sans = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)
    assert sans == ["api.pay.bank.internal"] and chain and ref == colon_serial(format(leaf.serial_number, "x"))

    from certadillo.discovery.sources import build

    monkeypatch.setenv("CDL_DISCOVERY_TOKEN", app_token)
    src = build("pki", {"type": "vault-pki", "addr": server.addr, "insecure_http": True, "mount": "pki",
                        "token_ref": "env:CDL_DISCOVERY_TOKEN"})
    found = {loc for _, loc in src.collect()}
    assert f"vault:pki/{ref}" in found

    iss.revoke(format(leaf.serial_number, "x"), "key_compromise", ref=ref)
    revoked = server.admin("LIST", "pki/certs/revoked")["data"]["keys"]
    assert ref in revoked
    # the PKI role still applies its own rules after Certadillo's
    with pytest.raises(VaultPkiError):
        iss.sign(csr_for("x.other.example"), decision(dns=("x.other.example",)))


def test_shipped_role_policy_grants_nothing_more(server):
    t = server.token_for("deploy/vault/certadillo-pki.hcl", "certadillo-pki")
    assert server.call("POST", "pki/issue/certadillo", token=t, json={"common_name": "a.bank.internal"}).status_code == 403
    assert server.call("POST", "pki/roles/evil", token=t, json={"allow_any_name": True}).status_code == 403
    assert server.call("POST", "pki/root/generate/internal", token=t, json={"common_name": "x"}).status_code == 403
    assert server.call("GET", "secret/data/other/thing", token=t).status_code == 403


# ------------------------------------------------------------------ KV credentials, both products
def test_vault_credential_refs_read_kv_v1_and_v2(server, tmp_path):
    from certadillo.provisioning.credentials import CredentialError, resolve

    server.admin("POST", "secret/data/certadillo/targets/f5", json={"data": {"username": "svc", "password": "p1"}})
    server.admin("POST", "kv1/targets/nitro", json={"password": "p2"})
    app_token = server.token_for("deploy/vault/certadillo-pki.hcl", "certadillo-pki")
    tf = tmp_path / "token"
    tf.write_text(app_token)
    s = make_settings(tmp_path, vault_addr=server.addr, vault_token_file=str(tf))
    assert resolve("vault:secret/data/certadillo/targets/f5#password", s) == "p1"
    assert resolve("vault:secret/data/certadillo/targets/f5#username", s) == "svc"
    with pytest.raises(CredentialError, match="403"):  # outside the shipped policy's path
        resolve("vault:kv1/targets/nitro#password", s)
    tf.write_text(ROOT_TOKEN)  # a renewed token in the Agent sink is picked up on the next read
    assert resolve("vault:kv1/targets/nitro#password", s) == "p2"
    with pytest.raises(CredentialError, match="not found"):
        resolve("vault:kv1/targets/nitro#missing", s)


# ------------------------------------------------------------------ the platform end to end, both products
def test_platform_issues_and_revokes_through_vault_or_openbao(server, tmp_path, monkeypatch):
    policy = "cel" if server.is_openbao else "role"
    if server.is_openbao:
        admin_token = server.token_for("deploy/openbao/certadillo-cel-admin.hcl", "cel-admin")
        app_token = server.token_for("deploy/openbao/certadillo-app.hcl", "certadillo-app")
    else:
        app_token = server.token_for("deploy/vault/certadillo-pki.hcl", "certadillo-pki")
    tf = tmp_path / "app-token"
    tf.write_text(app_token)
    pol = tmp_path / "policies.yaml"
    pol.write_text(yaml.safe_dump({"include_defaults": True, "issuers": {"upstream": {
        "type": "vault-pki", "addr": server.addr, "insecure_http": True, "mount": "pki", "policy": policy,
        "cel_domains": ["bank.internal"]}}}))
    s = make_settings(tmp_path, policy_file=str(pol), dual_control_actions=[], vault_token_file=str(tf))
    if server.is_openbao:
        monkeypatch.setenv("CDL_CEL_ADMIN", admin_token)
        target = VaultPkiIssuer("upstream", {"addr": server.addr, "insecure_http": True, "policy": "cel",
                                             "cel_domains": ["bank.internal"], "token_ref": "env:CDL_CEL_ADMIN"})
        push_roles(target, load_policies(str(pol)), ["tls-server"])
    from certadillo.api.app import create_app

    with TestClient(create_app(s, background=False)) as c:
        r = c.post("/api/v1/folders", json={"name": "via-upstream", "settings": {
            "issuer": {"value": "upstream", "locked": True}}}, headers=ADMIN)
        assert r.status_code == 201, r.text
        team = c.post("/api/v1/teams", json={"name": "payments", "contact_email": "t@example.com"}, headers=ADMIN).json()["id"]
        app = c.post("/api/v1/apps", json={"team_id": team, "name": "pay", "environment": "dev", "profile": "tls-server",
                                           "allowed_domains": ["*.pay.bank.internal"],
                                           "folder_id": r.json()["folder_id"]}, headers=ADMIN).json()
        h = {"X-API-Key": c.post(f"/api/v1/apps/{app['id']}/credentials", headers=ADMIN).json()["api_key"]}
        _, csr = make_csr("api.pay.bank.internal", dns=["api.pay.bank.internal"])
        r = c.post("/api/v1/certificates", json={"csr_pem": csr}, headers=h)
        assert r.status_code == 201, r.text
        cert = r.json()
        assert cert["backend"] == "upstream" and f"{server.binary} test root" in cert["issuer"]
        # the server's root, valid for a year, is in the stored chain and is watched like a local CA
        from certadillo.alerting import evaluator
        from certadillo.runtime import get_runtime

        with get_runtime().platform() as p:
            upstream = [a for a in evaluator.evaluate(p.s, p.settings, p.policies) if a.rule == "UpstreamCAExpiring"]
        assert [a.labels["subject"] for a in upstream] == [f"CN={server.binary} test root"]
        assert upstream[0].severity == "warning" and "(upstream)" in upstream[0].summary
        # Certadillo's own scope check still runs first
        _, bad = make_csr("www.other.bank.internal", dns=["www.other.bank.internal"])
        assert c.post("/api/v1/certificates", json={"csr_pem": bad}, headers=h).status_code == 422
        assert c.post(f"/api/v1/certificates/{cert['id']}/revoke", json={"reason": "superseded"},
                      headers=h).status_code == 200
        leaf = x509.load_pem_x509_certificate(cert["pem"].encode())
        assert colon_serial(format(leaf.serial_number, "x")) in server.admin("LIST", "pki/certs/revoked")["data"]["keys"]


# ------------------------------------------------------------------ the CEL backstop, OpenBao only
@pytest.fixture
def cel(server, tmp_path):
    if not server.is_openbao:
        pytest.skip("CEL roles are an OpenBao feature")
    admin_token = server.token_for("deploy/openbao/certadillo-cel-admin.hcl", "cel-admin")
    app_token = server.token_for("deploy/openbao/certadillo-app.hcl", "certadillo-app")
    pol = load_policies()
    iss = issuer(server, app_token, tmp_path, policy="cel")
    result = push_roles(iss, pol, client=issuer(server, admin_token, tmp_path).client())
    assert set(result["written"].values()) == set(compilable_profiles(pol)[0])
    return server, iss, app_token


def _direct(server, token, profile, **body):
    """What a caller holding a leaked application token sends straight to OpenBao."""
    csr = body.pop("csr", None) or csr_for()
    body.setdefault("ttl", "86400s")
    return server.call("POST", f"pki/cel/sign/certadillo-{profile}", token=token,
                       json={"csr": csr.public_bytes(serialization.Encoding.PEM).decode(), **body})


def test_cel_roles_issue_what_the_profiles_allow(cel):
    server, iss, _ = cel
    leaf, _, _ = iss.sign(csr_for(key=rsa.generate_private_key(65537, 2048)), decision())
    ku = leaf.extensions.get_extension_for_class(x509.KeyUsage).value
    eku = list(leaf.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value)
    assert ku.digital_signature and ku.key_encipherment and eku == [x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]
    assert leaf.extensions.get_extension_for_class(x509.BasicConstraints).value.ca is False

    svid, _, _ = iss.sign(csr_for(), Decision(profile="spiffe-svid", validity=dt.timedelta(hours=24),
                                              uris=["spiffe://bank.internal/ns/pay/sa/api"]))
    uris = svid.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert uris.get_values_for_type(x509.UniformResourceIdentifier) == ["spiffe://bank.internal/ns/pay/sa/api"]

    kdc, _, _ = iss.sign(csr_for("dc1.bank.internal"), decision("windows-kdc", dns=("dc1.bank.internal",)))
    oids = {e.dotted_string for e in kdc.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value}
    assert "1.3.6.1.5.2.3.5" in oids  # KDC authentication, through UnknownExtKeyUsage


@pytest.mark.parametrize("profile,body,why", [
    ("tls-server", {"dns_names": ["www.evil.example"], "common_name": "www.evil.example"}, "outside"),
    ("tls-server", {"dns_names": ["*.pay.bank.internal"]}, "wildcard"),
    ("tls-server", {"dns_names": ["a.bank.internal"], "ttl": "8000000s"}, "lifetime"),
    ("tls-server", {"dns_names": ["a.bank.internal"], "uri_sans": ["spiffe://bank.internal/x"]}, "URI SANs"),
    ("tls-server", {"dns_names": []}, "DNS SAN is required"),
    ("tls-server", {"dns_names": ["a.bank.internal"], "common_name": "b.bank.internal"}, "common name"),
    ("tls-server", {"dns_names": ["a.bank.internal"], "csr": "rsa1024"}, "key algorithm"),
    ("tls-server", {"dns_names": ["a.bank.internal"], "csr": "p521"}, "key algorithm"),
    ("spiffe-svid", {"uri_sans": ["spiffe://evil.org/x"]}, "trust domain"),
    ("spiffe-svid", {"uri_sans": ["spiffe://bank.internal/a/../b"]}, "trust domain"),
    ("smime", {"email_sans": ["eve@evil.example"]}, "email"),
    ("code-signing", {"dns_names": ["a.bank.internal"]}, "DNS name"),
])
def test_cel_roles_refuse_direct_requests_the_profile_forbids(cel, profile, body, why):
    server, _, app_token = cel
    keys = {"rsa1024": lambda: rsa.generate_private_key(65537, 1024), "p521": lambda: ec.generate_private_key(ec.SECP521R1())}
    if body.get("csr") in keys:
        body = {**body, "csr": csr_for(key=keys[body["csr"]]())}
    r = _direct(server, app_token, profile, **body)
    assert r.status_code >= 400, r.text
    assert why.lower() in r.text.lower() or "certadillo policy" in r.text


def test_cel_roles_ignore_names_smuggled_in_the_csr(cel):
    server, _, app_token = cel
    csr = csr_for("www.evil.example", dns=["www.evil.example"])
    r = _direct(server, app_token, "tls-server", csr=csr, dns_names=["a.bank.internal"], common_name="a.bank.internal")
    assert r.status_code == 200, r.text
    leaf = x509.load_pem_x509_certificate(r.json()["data"]["certificate"].encode())
    sans = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)
    assert sans == ["a.bank.internal"] and leaf.subject.rfc4514_string() == "CN=a.bank.internal"


def test_the_app_token_has_no_path_around_the_cel_roles(cel):
    server, _, app_token = cel
    body = {"common_name": "www.evil.example", "csr": csr_for().public_bytes(serialization.Encoding.PEM).decode()}
    for path in ("pki/sign/certadillo", "pki/issue/certadillo", "pki/sign-verbatim", "pki/cel/issue/certadillo-tls-server",
                 "pki/cel/roles/certadillo-tls-server", "pki/roles/certadillo", "pki/config/acme"):
        assert server.call("POST", path, token=app_token, json=body).status_code == 403, path


# ------------------------------------------------------------------ no server needed
def test_profiles_cel_cannot_express_are_refused():
    pol = load_policies()
    ok, skipped = compilable_profiles(pol)
    assert {"tls-server", "spiffe-svid", "smime", "code-signing"} <= set(ok)
    assert set(skipped) == {"windows-logon", "tls-server-pq", "adcs-user"}
    with pytest.raises(CelCompileError, match="cel_domains"):
        compile_profile("tls-server", pol["profiles"]["tls-server"], [])
    with pytest.raises(CelCompileError, match="SID"):
        compilable_profiles(pol, ["windows-logon"])
    body = compile_profile("tls-server", pol["profiles"]["tls-server"], ["*.bank.internal", "Bank.Internal."])
    zones = {v["name"]: v["expression"] for v in body["cel_program"]["variables"]}["zones"]
    assert json.loads(zones) == ["bank.internal"]  # zones normalised


def test_issuer_config_is_checked(tmp_path):
    with pytest.raises(ValueError, match="https"):
        VaultPkiIssuer("x", {"addr": "http://bao:8200", "token_ref": "env:T"})
    with pytest.raises(ValueError, match="policy"):
        VaultPkiIssuer("x", {"addr": "https://bao:8200", "token_ref": "env:T", "policy": "maybe"})
    with pytest.raises(ValueError, match="token"):
        VaultPkiIssuer("x", {"addr": "https://bao:8200"}, make_settings(tmp_path))
    with pytest.raises(ValueError, match="credential_ref"):
        VaultPkiIssuer("x", {"addr": "https://bao:8200", "token_ref": "s.literal-token"})
    iss = VaultPkiIssuer("x", {"addr": "https://bao:8200", "token_ref": "env:T", "policy": "cel", "mount": "/pki_int/"})
    assert iss.sign_path("tls-server") == "pki_int/cel/sign/certadillo-tls-server"


def test_issuer_inventory_never_shows_the_token(tmp_path):
    from certadillo.ca.issuers import build, describe

    d = describe("bao", build("bao", {"type": "vault-pki", "addr": "https://bao:8200", "token_ref": "file:/run/t",
                                      "policy": "cel", "cel_domains": ["bank.internal"]}))
    assert d["type"] == "vault-pki" and d["config"]["policy"] == "cel" and d["credentials"] == {"token_ref": "file reference"}


def test_include_defaults_merges_over_the_shipped_profiles(tmp_path):
    p = tmp_path / "p.yaml"
    p.write_text(yaml.safe_dump({"include_defaults": True, "issuers": {"bao": {"type": "vault-pki"}},
                                 "profiles": {"tls-server": {"max_validity_days": 47}}}))
    pol = load_policies(str(p))
    assert pol["issuers"] == {"bao": {"type": "vault-pki"}} and "include_defaults" not in pol
    assert pol["profiles"]["tls-server"]["max_validity_days"] == 47
    assert pol["profiles"]["tls-server"]["require_dns_san"] is True and "smime" in pol["profiles"]
    p.write_text(yaml.safe_dump({"profiles": {"only": {}}}))
    assert list(load_policies(str(p))["profiles"]) == ["only"]  # without the flag the file stands alone
