"""Policy refusals explained as steps, with a request that would pass.

A 422 keeps its violations and gains an explanation: one step per problem
(what is wrong, why, what to do, who can do it) and a CSR command built from
the request's names that are in scope and a key type the profile accepts.
The command is run for real here, and the CSR it makes is issued.
"""
from __future__ import annotations

import shlex
import shutil
import subprocess

import pytest
from cryptography.hazmat.primitives.asymmetric import ec, rsa

from certadillo.policy.explain import explain
from conftest import ADMIN, make_csr, onboard

needs_openssl = pytest.mark.skipif(shutil.which("openssl") is None, reason="openssl not installed")


def _request(client, h, csr):
    return client.post("/api/v1/certificates", json={"csr_pem": csr}, headers=h)


@needs_openssl
def test_a_refusal_comes_with_steps_and_a_command_that_passes(client, tmp_path):
    _, h = onboard(client, name="card-api", domains=("*.pay.bank.internal",))
    _, csr = make_csr("api.pay.bank.internal", dns=["api.pay.bank.internal", "api.marketing.example",
                                                   "admin.pay.bank.internal"],
                      key=ec.generate_private_key(ec.SECP521R1()))
    r = _request(client, h, csr)
    assert r.status_code == 422
    body = r.json()
    assert {v["rule"] for v in body["violations"]} >= {"san_scope", "key_curve"}  # the violations stay
    exp = body["explanation"]
    rules = {s["rule"]: s for s in exp["steps"]}
    assert rules["san_scope"]["who"] == "the PKI team" and "*.pay.bank.internal" in rules["san_scope"]["fix"]
    assert rules["key_curve"]["who"] == "you" and rules["key_curve"]["why"]
    assert "some need the PKI team" in exp["summary"]
    assert exp["passing_names"] == ["api.pay.bank.internal", "admin.pay.bank.internal"]
    assert "api.marketing.example" in exp["csr_note"] and exp["key"] == "EC P-256"
    assert exp["certadillo_command"] == ("certadillo cert request --cn api.pay.bank.internal "
                                         "--san api.pay.bank.internal --san admin.pay.bank.internal --key-type ec")

    # run the suggested openssl command and send the CSR it makes
    subprocess.run(shlex.split(exp["csr_command"]), cwd=tmp_path, check=True, capture_output=True)
    r = _request(client, h, (tmp_path / "tls.csr").read_text())
    assert r.status_code == 201, r.text


def test_weak_rsa_and_a_name_that_cannot_pass(client):
    _, h = onboard(client, name="card-api", domains=("*.pay.bank.internal",))
    _, csr = make_csr("www.other.example", dns=["www.other.example"], key=rsa.generate_private_key(65537, 1024))
    exp = _request(client, h, csr).json()["explanation"]
    rules = [s["rule"] for s in exp["steps"]]
    assert "key_strength" in rules and "san_scope" in rules
    assert exp["passing_names"] == [] and "csr_command" not in exp  # nothing to suggest


def test_the_dry_run_check_explains_too(client):
    app_id, _ = onboard(client, name="card-api", domains=("*.pay.bank.internal",))
    _, csr = make_csr("x.pay.bank.internal", dns=["*.pay.bank.internal"])
    r = client.post("/api/v1/policy/check", headers=ADMIN, json={"app_id": app_id, "csr_pem": csr})
    assert r.status_code == 200
    body = r.json()
    assert not body["allowed"]
    steps = {s["rule"]: s for s in body["explanation"]["steps"]}
    assert "wildcard" in steps and "each host name" in steps["wildcard"]["fix"]
    r = client.post("/api/v1/policy/check", headers=ADMIN, json={"app_id": app_id, "csr_pem": "not a csr"})
    assert r.json()["explanation"]["steps"][0]["rule"] == "csr_format"
    _, good = make_csr("x.pay.bank.internal", dns=["x.pay.bank.internal"])
    body = client.post("/api/v1/policy/check", headers=ADMIN, json={"app_id": app_id, "csr_pem": good}).json()
    assert body["allowed"] and "explanation" not in body


def test_key_choices_follow_the_profile():
    p384 = {"allowed_keys": {"rsa_min_bits": 3072, "ec_curves": ["secp384r1"]}}
    exp = explain([("key_curve", "curve secp256r1 not allowed")], app="signer", allowed_domains=["*.x.internal"],
                  profile=p384, requested_names=["a.x.internal"])
    assert exp["key"] == "EC P-384" and "ec_paramgen_curve:P-384" in exp["csr_command"]
    assert exp["certadillo_command"].endswith("--key-type rsa")  # the CLI's RSA is 3072
    pq = explain([("key_type", "RSA keys are not allowed")], allowed_domains=["*.x.internal"],
                 profile={"allowed_keys": {"ml_dsa": ["ml-dsa-65"]}}, requested_names=["a.x.internal"])
    assert pq["certadillo_command"].endswith("--key-type ml-dsa-65")
    unknown = explain([("folder_rule_xyz", "something")])
    assert unknown["steps"][0]["who"] == "the PKI team"


def test_cli_prints_steps():
    from certadillo.cli import _refusal_text

    class R:
        text = "raw"

        def json(self):
            return {"error": "policy_violation", "violations": [], "explanation": explain(
                [("san_scope", "a.other.example is outside the app's approved domains")], app="card-api",
                allowed_domains=["*.pay.bank.internal"], profile={"allowed_keys": {"ec_curves": ["secp256r1"]}},
                requested_names=["a.other.example", "b.pay.bank.internal"])}

    out = _refusal_text(R())
    assert out.startswith("Refused: 1 thing(s) to change for card-api")
    assert "(ask the PKI team)" in out and "Fix:" in out
    assert "certadillo cert request --cn b.pay.bank.internal" in out
