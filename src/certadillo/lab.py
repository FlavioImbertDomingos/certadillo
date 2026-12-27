"""The learning path: five tracks, each a list of steps that can be run.

Each step says what to do, why, and what to expect, and is one API call (or a
key and CSR made locally). From this one file:

- `render()` writes the guide pages (docs/learn/*.md), so the commands in the
  guide are the commands that are run;
- `run()` performs a track against a Certadillo server (a live lab, or the
  app in the tests), checking every expected status, so a product change that
  breaks a step fails the build instead of leaving the guide wrong;
- the training videos follow the same steps.

`certadillo lab run TRACK --server URL` runs a track against a lab server.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Callable

KEYS = {"admin": "$ADMIN_KEY", "approver": "$APPROVER_KEY", "app": "$APP_KEY", "auditor": "$AUDITOR_KEY",
        "assistant": "$ASSISTANT_KEY", "approver2": "$APPROVER2_KEY"}


@dataclass
class Step:
    title: str
    why: str
    method: str = ""                   # GET, POST, PUT, DELETE; empty for a local step
    path: str = ""
    body: Any = None
    key: str = "admin"                 # whose key: see KEYS
    expect: int | tuple[int, ...] = 200
    capture: dict[str, str] = field(default_factory=dict)   # var -> dotted path in the response
    local: str | None = None           # "csr" or "found_cert": made on your machine, not by the server
    local_args: dict = field(default_factory=dict)
    shows: str = ""                    # what to look for in the answer
    cli: str = ""                      # the same thing with the certadillo CLI, when there is one
    check: Callable[[Any, dict], None] | None = None


@dataclass
class Track:
    slug: str
    title: str
    who: str
    minutes: int
    intro: str
    setup: list[Step]                  # done by others before the track starts
    steps: list[Step]
    checklist: list[str]


def _today(days: int = 0) -> str:
    return (datetime.now(timezone.utc) + timedelta(days=days)).date().isoformat()


# ------------------------------------------------------------------ shared setup
def _onboard(name: str, env: str = "dev", domains=("*.cards.lab.internal",), classification="internal",
             approve: bool = True) -> list[Step]:
    steps = [
        Step(f"Create the {name} team", "Alerts for the app's certificates go to its team.", "POST", "/api/v1/teams",
             {"name": f"{name}-team", "contact_email": f"{name}-sre@lab.example"}, expect=201,
             capture={"team_id": "id"}),
        Step(f"Onboard the {name} app", "The app's scope is the names it may put in certificates.", "POST",
             "/api/v1/apps", {"team_id": "${team_id}", "name": name, "environment": env, "profile": "tls-server",
                              "allowed_domains": list(domains), "data_classification": classification},
             expect=201, capture={"app_id": "id"}),
    ]
    if approve:
        steps += [
            Step(f"Find the {name} onboarding request", "A new app waits for a second person.", "GET",
                 "/api/v1/approvals?status=pending", capture={"approval_id": "0.id"}),
            Step(f"Approve {name}, as the approver", "", "POST", "/api/v1/approvals/${approval_id}/approve",
                 {"comment": "lab"}, key="approver"),
        ]
    return steps


def _credential() -> Step:
    return Step("Give the app a credential", "Shown once; the app keeps it in its secrets store.", "POST",
                "/api/v1/apps/${app_id}/credentials", expect=201, capture={"app_key": "api_key"},
                shows="`api_key` is the app's key from now on.")


# ------------------------------------------------------------------ tracks
def _check_explained(r, v):
    exp = r["explanation"]
    assert any(s["rule"] == "san_scope" for s in exp["steps"]), exp
    assert exp.get("csr_command"), exp


APP_TEAM = Track(
    "app-team", "Get and renew certificates for your app", "app teams", 30,
    "You own a service that needs TLS. Your PKI team has onboarded your app and given you a key. You will ask "
    "for a certificate, read a refusal and fix it, then renew.",
    setup=_onboard("card-auth") + [_credential()],
    steps=[
        Step("Make a key and a CSR, with one name too many", "The key never leaves your machine; only the CSR is sent.",
             local="csr", local_args={"var": "csr_bad", "names": ["auth.cards.lab.internal", "auth.marketing.example"]}),
        Step("Ask for the certificate", "Certadillo checks every name against your app's scope.", "POST",
             "/api/v1/certificates", {"csr_pem": "${csr_bad}"}, key="app", expect=422,
             shows="`explanation.steps`: what is wrong, why, the fix, and who can make it; `explanation.csr_command`: "
                   "a CSR that would pass.", check=_check_explained),
        Step("Make the CSR the refusal suggests", "Only the names in your scope, with a key the profile accepts.",
             local="csr", local_args={"var": "csr_ok", "names": ["auth.cards.lab.internal"]}),
        Step("Ask again", "This time every rule passes.", "POST", "/api/v1/certificates", {"csr_pem": "${csr_ok}"},
             key="app", expect=201, capture={"cert_id": "id"},
             shows="`pem` is your certificate and `chain_pem` the intermediates to serve with it.",
             cli="certadillo cert request --cn auth.cards.lab.internal --san auth.cards.lab.internal --out ./tls"),
        Step("See your certificates", "An app key sees only its own app's certificates.", "GET",
             "/api/v1/certificates", key="app"),
        Step("Make a new key for the renewal", "A renewal always gets a new key pair.", local="csr",
             local_args={"var": "csr_renew", "names": ["auth.cards.lab.internal"]}),
        Step("Renew", "The old certificate is marked superseded once the new one is issued.", "POST",
             "/api/v1/certificates/${cert_id}/renew", {"csr_pem": "${csr_renew}"}, key="app", expect=201,
             cli="certadillo cert renew-if-due --dir ./tls  # from cron or a systemd timer"),
    ],
    checklist=["I can read a refusal and know whether I fix it or ask the PKI team",
               "My key is made on my host and never sent", "Renewal runs on a timer, with a new key each time"],
)

PKI_ADMIN = Track(
    "pki-admin", "Run the platform", "PKI administrators", 90,
    "You run Certadillo for the organization. You will check the CA hierarchy, onboard a production app with a "
    "second person's approval, bring a certificate found on the network under management, and look at what "
    "needs attention.",
    setup=[],
    steps=[
        Step("Look at the CA hierarchy", "Every CA, its key's home, and when it expires.", "GET", "/api/v1/cas",
             shows="`root-ca` and `issuing-ca-1`, with `not_after` and `owner`."),
        Step("Name who acts for the issuing CA", "Expiry alerts name this person or team.", "PUT",
             "/api/v1/cas/issuing-ca-1/owner", {"owner": "pki-team@lab.example"},
             cli="certadillo ca set-owner issuing-ca-1 pki-team@lab.example"),
        Step("See the rollover plan", "When the successor will be asked for, and when it takes over.", "GET",
             "/api/v1/cas/rollover", cli="certadillo ca rollover"),
        *_onboard("payments", env="prod", domains=("*.payments.lab.internal",), classification="pci", approve=False),
        Step("Find the approval it waits for", "A production app needs a second person.", "GET",
             "/api/v1/approvals?status=pending", capture={"approval_id": "0.id"}),
        Step("Approve it, as the approver", "The requester cannot approve their own request.", "POST",
             "/api/v1/approvals/${approval_id}/approve", {"comment": "CHG0001 approved at CAB"}, key="approver"),
        Step("Bring in a certificate found on a server", "Discovery and imports put certificates Certadillo did "
             "not issue into the inventory.", local="found_cert",
             local_args={"var": "found_pem", "cn": "billing.payments.lab.internal"}),
        Step("Import it", "It arrives unmanaged: no app owns it.", "POST", "/api/v1/inventory/import",
             {"pem": "${found_pem}", "location": "10.20.0.15:443"}, capture={"found_id": "0.certificate_id"}),
        Step("Find its owner", "Evidence from approved domains, related certificates and the host.", "GET",
             "/api/v1/certificates/${found_id}/owner-candidates", cli="certadillo find-owners",
             shows="`candidates[0].app` is `payments`, with its evidence."),
        Step("Assign it", "From now on its alerts reach the payments team.", "POST",
             "/api/v1/certificates/${found_id}/assign", {"app_id": "${app_id}"}),
        Step("Evaluate alerts now", "Housekeeping does this on a schedule.", "POST", "/api/v1/alerts/evaluate"),
        Step("See what needs attention", "Each alert says who acts.", "GET", "/api/v1/alerts"),
    ],
    checklist=["Each CA has an owner and a rollover plan", "Production onboarding needs two people",
               "Found certificates get an owner", "I know where alerts go and what they ask"],
)

APPROVER = Track(
    "approver", "Approve changes and handle alerts", "approvers and security leads", 30,
    "You are the second person. You will decide requests, read an alert's write-up, and run a break-glass drill.",
    setup=_onboard("vault-gw", env="prod", domains=("*.vault.lab.internal",)) + [
        Step("Register a break-glass secret", "Certadillo records who holds it, never the secret.", "POST",
             "/api/v1/break-glass", {"name": "root-hsm-pin", "kind": "hsm_pin", "threshold": 2, "protects": "root-ca",
                                     "owner": "pki-team"}, expect=201),
        *[Step(f"Add custodian {h}", "One holder of the PIN.", "POST", "/api/v1/break-glass/root-hsm-pin/custodians",
               {"holder": h, "email": f"{h}@lab.example", "share_label": f"{i}/3"}, expect=201)
          for i, h in enumerate(("alice", "bob", "carol"), 1)],
        Step("Bring in a certificate that is about to expire", "So there is an alert to read.", local="found_cert",
             local_args={"var": "expiring_pem", "cn": "old.vault.lab.internal", "days": 3}),
        Step("Import it", "Into the vault-gw app.", "POST", "/api/v1/inventory/import",
             {"pem": "${expiring_pem}", "location": "10.20.0.30:443", "app_id": "${app_id}"}),
        *_onboard("wildcard-gw", env="prod", domains=("*.lab.internal",), approve=False),
    ],
    steps=[
        Step("See what waits for you", "Each request says what it would do and who asked.", "GET",
             "/api/v1/approvals?status=pending", key="approver", capture={"approval_id": "0.id"}),
        Step("Reject it with a reason", "The requester sees the comment; the audit trail keeps it.", "POST",
             "/api/v1/approvals/${approval_id}/reject", {"comment": "Scope too wide: use the exact host names"},
             key="approver"),
        Step("Evaluate alerts", "Normally housekeeping does this.", "POST", "/api/v1/alerts/evaluate"),
        Step("Find the expiring certificate's alert", "", "GET", "/api/v1/alerts", key="approver",
             capture={"fingerprint": "rule=CertificateExpiringSoon.fingerprint"}),
        Step("Read its write-up", "What depends on it, who acts, by when, and the change to make.", "GET",
             "/api/v1/alerts/${fingerprint}/triage", key="approver", cli="certadillo triage <fingerprint>",
             shows="`who`, `by_when`, `depends_on` and `actions`; `text` is the same as a message."),
        Step("Record the yearly unlock drill", "A passed drill needs two current holders.", "POST",
             "/api/v1/break-glass/root-hsm-pin/drills", {"participants": ["alice", "bob"], "outcome": "passed"},
             key="approver", expect=201),
        Step("Check the quorum", "", "GET", "/api/v1/break-glass", key="approver",
             shows="`quorum` is `ok` and `last_passed_drill` is today."),
    ],
    checklist=["I never approve my own requests", "A rejection says why", "I can read a triage write-up",
               "Each break-glass secret was drilled this year"],
)

AUDITOR = Track(
    "auditor", "Answer audit questions with evidence", "auditors and compliance", 30,
    "You need evidence, not screenshots. Every answer here cites the record it came from.",
    setup=_onboard("cards-core", env="prod", domains=("*.core.lab.internal",), classification="pci") + [
        Step("Bring in a legacy RSA-2048 certificate", "One issued outside Certadillo.", local="found_cert",
             local_args={"var": "legacy_pem", "cn": "legacy.core.lab.internal", "rsa": 2048, "days": 200}),
        Step("Import it into cards-core", "", "POST", "/api/v1/inventory/import",
             {"pem": "${legacy_pem}", "location": "10.20.0.40:443", "app_id": "${app_id}"}),
        Step("Create your auditor key", "", "POST", "/api/v1/principals", {"name": "lab-auditor", "role": "auditor"},
             expect=201, capture={"auditor_key": "api_key"}),
    ],
    steps=[
        Step("Check the audit trail is intact", "Every event is hash-chained to the one before.", "GET",
             "/api/v1/audit/verify", key="auditor", shows="`valid: true` and the number of events."),
        Step("Ask: RSA-2048 in production, issued outside Certadillo", "A fixed set of filters, refused if unknown.",
             "POST", "/api/v1/evidence/query", {"source": "certificates", "filters": {
                 "key_type": "rsa", "key_size": 2048, "environment": "prod", "issued_by_certadillo": False}},
             key="auditor", cli="certadillo evidence query --source certificates --filter key_size=2048 ...",
             shows="each row's `cite` (certificate:N)."),
        Step("Ask: who approved what for cards-core", "Approvals, rejections and who decided.", "POST", "/api/v1/evidence/query",
             {"source": "audit", "filters": {"action": "approval.", "app": "cards-core"}}, key="auditor"),
        Step("Build the PCI DSS 4.2.1.1 evidence pack", "A draft to review, with the gaps first.", "GET",
             "/api/v1/reports/pci-evidence?format=markdown", key="auditor", cli="certadillo evidence pci --markdown"),
        Step("Download the 4.2.1.1 inventory as CSV", "", "GET", "/api/v1/reports/pci-inventory?format=csv",
             key="auditor"),
    ],
    checklist=["The audit chain verifies", "Every answer cites its records",
               "The PCI pack's gaps are resolved before an assessor sees it"],
)

ASSISTANT = Track(
    "ai-assistant", "Connect an AI assistant safely", "PKI administrators", 20,
    "An AI agent gets its own key. It can read and propose; a person decides every change.",
    setup=_onboard("orders", domains=("*.orders.lab.internal",)) + [
        Step("A certificate nobody owns", "For the agent to find an owner for.", local="found_cert",
             local_args={"var": "stray_pem", "cn": "api.orders.lab.internal"}),
        Step("Import it", "", "POST", "/api/v1/inventory/import", {"pem": "${stray_pem}", "location": "10.20.0.50:443"},
             capture={"stray_id": "0.certificate_id"}),
    ],
    steps=[
        Step("Create the agent's key", "Role `assistant`: reads like an auditor, writes only proposals.", "POST",
             "/api/v1/principals", {"name": "lab-agent", "role": "assistant"}, expect=201,
             capture={"assistant_key": "api_key"}, cli="certadillo principal lab-agent --role assistant"),
        Step("The agent cannot change things", "Anything but reading and proposing is refused, and audited.",
             "POST", "/api/v1/teams", {"name": "x", "contact_email": "x@lab.example"}, key="assistant", expect=403),
        Step("It looks for the owner", "The same evidence a person sees.", "GET",
             "/api/v1/certificates/${stray_id}/owner-candidates", key="assistant"),
        Step("It proposes the owner", "With its evidence and reasoning; nothing changes yet.", "POST",
             "/api/v1/proposals", {"proposals": [{"kind": "assign_owner",
                                                  "params": {"certificate_id": "${stray_id}", "app_id": "${app_id}"},
                                                  "reasoning": "The name is in the approved domains of the orders app.",
                                                  "evidence": [{"type": "approved_domain",
                                                                "ref": "api.orders.lab.internal"}]}]},
             key="assistant", expect=201, capture={"approval_id": "proposals.0.approval_id"}),
        Step("A person decides", "The console shows the agent's reasoning, marked as the agent's.", "POST",
             "/api/v1/approvals/${approval_id}/approve", {"comment": "evidence checks out"}, key="approver"),
    ],
    checklist=["The agent has its own key, never a person's", "Its proposals wait for a person",
               "I know how to stop it: deactivate its key, or CERTADILLO_ASSISTANT_DISABLED=true"],
)

TRACKS = {t.slug: t for t in (APP_TEAM, PKI_ADMIN, APPROVER, AUDITOR, ASSISTANT)}


# ------------------------------------------------------------------ local steps
def _local(step: Step, v: dict) -> None:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    a = step.local_args
    if step.local == "csr":
        key = ec.generate_private_key(ec.SECP256R1())
        names = a["names"]
        csr = (x509.CertificateSigningRequestBuilder()
               .subject_name(x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, names[0])]))
               .add_extension(x509.SubjectAlternativeName([x509.DNSName(n) for n in names]), critical=False)
               .sign(key, hashes.SHA256()))
        v[a["var"]] = csr.public_bytes(serialization.Encoding.PEM).decode()
    elif step.local == "found_cert":
        v[a["var"]] = found_cert(a["cn"], a.get("days", 60), a.get("rsa"))


def found_cert(cn: str, days_left: int = 60, rsa_bits: int | None = None) -> str:
    """A self-signed server certificate issued 30 days ago, standing in for one found on a server."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec, rsa

    key = rsa.generate_private_key(65537, rsa_bits) if rsa_bits else ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, cn)])
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(days=30))
            .not_valid_after(now + timedelta(days=days_left))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(cn)]), critical=False)
            .sign(key, hashes.SHA256()))
    return cert.public_bytes(serialization.Encoding.PEM).decode()


def _sub(value: Any, v: dict) -> Any:
    if isinstance(value, str):
        m = re.fullmatch(r"\$\{(\w+)\}", value)
        if m:
            return v[m.group(1)]
        return re.sub(r"\$\{(\w+)\}", lambda m: str(v[m.group(1)]), value)
    if isinstance(value, list):
        return [_sub(x, v) for x in value]
    if isinstance(value, dict):
        return {k: _sub(x, v) for k, x in value.items()}
    return value


def _pick(data: Any, path: str) -> Any:
    for part in path.split("."):
        if "=" in part and isinstance(data, list):
            k, want = part.split("=", 1)
            data = next(x for x in data if str(x.get(k)) == want)
        elif isinstance(data, list):
            data = data[int(part)]
        else:
            data = data[part]
    return data


# ------------------------------------------------------------------ running
def run(http, track: Track, keys: dict[str, str], log: Callable[[str], None] = lambda s: None) -> dict:
    """Run a track's setup and steps with an httpx-like client whose base URL is the server.
    `keys` holds at least admin and approver. Returns the variables it collected."""
    v: dict[str, Any] = {}
    for phase, steps in (("setup", track.setup), ("step", track.steps)):
        for i, step in enumerate(steps, 1):
            if step.local:
                _local(step, v)
                log(f"{phase} {i}: {step.title} (on your machine)")
                continue
            key = {"app": v.get("app_key"), "auditor": v.get("auditor_key"),
                   "assistant": v.get("assistant_key")}.get(step.key) or keys.get(step.key)
            body = _sub(step.body, v) if step.body is not None else None
            r = http.request(step.method, _sub(step.path, v), headers={"X-API-Key": key or ""},
                             **({"json": body} if body is not None else {}))
            want = step.expect if isinstance(step.expect, tuple) else (step.expect,)
            if r.status_code not in want:
                raise AssertionError(f"{track.slug} {phase} {i} ({step.title}): {step.method} {step.path} gave "
                                     f"{r.status_code}, expected {step.expect}: {r.text[:300]}")
            data = r.json() if "json" in r.headers.get("content-type", "") else r.text
            for var, path in step.capture.items():
                v[var] = _pick(data, path)
            if step.check:
                step.check(data, v)
            log(f"{phase} {i}: {step.title} -> {r.status_code}")
    return v


# ------------------------------------------------------------------ the guide
def _curl(step: Step) -> str:
    key = KEYS.get(step.key, "$ADMIN_KEY")
    path = re.sub(r"\$\{(\w+)\}", lambda m: "$" + m.group(1).upper(), step.path)
    cmd = f'curl -s -H "X-API-Key: {key}"'
    if step.method != "GET":
        cmd += f" -X {step.method}"
    if step.body is not None:
        files = {}

        def show(x):
            if isinstance(x, str):
                m = re.fullmatch(r"\$\{(\w+)\}", x)
                if m and (m.group(1).startswith("csr") or m.group(1).endswith("_pem")):
                    files[m.group(1)] = m.group(1)
                    return f"${m.group(1)}"
                return re.sub(r"\$\{(\w+)\}", lambda mm: "$" + mm.group(1).upper(), x)
            if isinstance(x, list):
                return [show(y) for y in x]
            if isinstance(x, dict):
                return {k: show(y) for k, y in x.items()}
            return x

        shown = json.dumps(show(step.body)).replace("'", "'\\''")
        if files:
            for name in files:
                shown = shown.replace(f'"${name}"', f"${name}")
            args = " ".join(f"--rawfile {n} {n.replace('_pem', '.pem').replace('csr_', '')}"
                            + ("" if n.endswith("_pem") else ".csr") for n in files)
            cmd += f" -H 'Content-Type: application/json' -d \"$(jq -n {args} '{shown}')\""
        else:
            cmd += f" -H 'Content-Type: application/json' -d '{shown}'"
    cmd += f" $S{path}"
    return cmd


def _file(var: str) -> str:
    """The file a local step writes: csr_bad -> bad.csr, found_pem -> found.pem."""
    return var.replace("csr_", "") + ".csr" if var.startswith("csr") else var.replace("_pem", ".pem")


def _local_md(step: Step) -> str:
    a = step.local_args
    if step.local == "csr":
        names = a["names"]
        out = _file(a["var"])[:-4]
        return (f"openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout {out}.key "
                f"-out {out}.csr -subj \"/CN={names[0]}\" "
                f"-addext \"subjectAltName={','.join('DNS:' + n for n in names)}\"")
    rsa = f" --rsa {a['rsa']}" if a.get("rsa") else ""
    return (f"# stands in for a certificate found on a server, issued 30 days ago\n"
            f"certadillo lab cert --cn {a['cn']} --days-left {a.get('days', 60)}{rsa} --out {_file(a['var'])}")


def _shvar(text: str) -> str:
    return re.sub(r"\$\{(\w+)\}", lambda m: "$" + m.group(1).upper(), text)


def _api(step: Step) -> str:
    """The step as a command for docs/learn/lab.sh."""
    parts = ["api"]
    if step.key != "admin":
        parts += ["-k", f'"{KEYS[step.key]}"']
    exp = step.expect if isinstance(step.expect, int) else step.expect[0]
    if exp != 200:
        parts += ["-e", str(exp)]
    path = _shvar(step.path)
    parts += [step.method, f'"{path}"' if "?" in path else path]
    for name, value in (step.body or {}).items():
        m = re.fullmatch(r"\$\{(\w+)\}", value) if isinstance(value, str) else None
        if m and (m.group(1).startswith("csr") or m.group(1).endswith("_pem")):
            parts.append(f"{name}=@{_file(m.group(1))}")
        elif m:
            parts.append(f"{name}:=${m.group(1).upper()}")
        elif isinstance(value, str):
            parts.append(f'{name}="{_shvar(value)}"' if (" " in value or "$" in value or "'" in value)
                         else f"{name}={value}")
        else:
            js = re.sub(r'"\$\{(\w+)\}"', lambda mm: "$" + mm.group(1).upper(), json.dumps(value))
            if "$" in js:
                parts.append(f'{name}:="{js.replace(chr(34), chr(92) + chr(34))}"')
            else:
                parts.append(f"{name}:='{js}'")
    return " ".join(parts)


def _jq(path: str) -> str:
    out = ""
    for part in path.split("."):
        if "=" in part:
            k, v = part.split("=", 1)
            out += f'[] | select(.{k}=="{v}")'
        elif part.isdigit():
            out += f"[{part}]"
        else:
            out += f".{part}" if out else f".{part}"
    return out if out.startswith(".") else "." + out


def _keeps(step: Step) -> list[str]:
    return [f"keep {var.upper()} '{_jq(path)}'" for var, path in step.capture.items()]


def script(track: Track) -> str:
    """docs/learn/scripts/<track>.sh: the whole track, step by step."""
    lines = ["#!/usr/bin/env bash", f"# {track.title} ({track.who}, about {track.minutes} minutes).",
             f"# Generated from src/certadillo/lab.py; the page is docs/learn/{track.slug}.md.",
             "# Run it against a LAB server, never production:",
             "#   export S=http://localhost:8080 ADMIN_KEY=... APPROVER_KEY=...",
             f"#   bash docs/learn/scripts/{track.slug}.sh     (LAB_AUTO=1 runs it without pauses)",
             "set -euo pipefail", 'source "$(dirname "$0")/../lab.sh"',
             'cd "${LAB_WORK:-$(mktemp -d)}"', 'echo "files go to $PWD"', ""]
    if track.setup:
        lines += ['echo "== Before you start (done for you)"']
        for st in track.setup:
            lines += [f"# {st.title}", _local_md(st) if st.local else _api(st) + " >/dev/null"]
            lines += _keeps(st)
        lines.append("")
    for i, st in enumerate(track.steps, 1):
        lines.append(f"step {_q(f'{i}. {st.title}')} {_q(st.why)}")
        lines.append(_local_md(st) if st.local else _api(st))
        lines += _keeps(st)
        lines.append("")
    lines += [f'echo; echo "{track.slug}: every step passed"', ""]
    return "\n".join(lines)


def _q(text: str) -> str:
    return "'" + text.replace("'", "'\\''") + "'"


def render(track: Track) -> str:
    video = f"{RELEASE_VIDEOS}/certadillo-{track.slug}.mp4"
    lines = [f"# {track.title}", "", f"For {track.who}. About {track.minutes} minutes.", "",
             f"Watch it first: [the video]({video}) (also in "
             f"[training-videos](../../training-videos/certadillo-{track.slug}.mp4)).", "", track.intro, "",
             "Every command below is run by `tests/test_learning_path.py` against a real Certadillo, so it works "
             "as written. Start the lab ([setup](00-lab.md)), load the helper with `source docs/learn/lab.sh`, "
             f"and run each step; or run the whole track with `bash docs/learn/scripts/{track.slug}.sh`.", ""]
    var_steps = [s for s in track.setup + track.steps if s.capture]
    if track.setup:
        lines += ["## Before you start", "",
                  "Someone else has already done this (the lab script does it for you):", ""]
        for s in track.setup:
            lines.append(f"- {s.title}")
        lines.append("")
    lines += ["## Steps", ""]
    for i, s in enumerate(track.steps, 1):
        lines += [f"### {i}. {s.title}", ""]
        if s.why:
            lines += [s.why, ""]
        lines += ["```bash", _local_md(s) if s.local else _api(s), *_keeps(s), "```", ""]
        if not s.local:
            lines += ["<details><summary>Without the helper</summary>", "", "```bash", _curl(s), "```", "",
                      "</details>", ""]
        if s.cli:
            lines += ["With the CLI:", "", "```bash", s.cli, "```", ""]
        if not s.local:
            exp = s.expect if isinstance(s.expect, int) else s.expect[0]
            lines.append(f"Expect `{exp}`." + (f" Look at {s.shows}" if s.shows else ""))
            lines.append("")
    lines += ["## Check yourself", ""] + [f"- [ ] {c}" for c in track.checklist] + [""]
    _ = var_steps
    return "\n".join(lines)


RELEASE_VIDEOS = "https://github.com/FlavioImbertDomingos/certadillo/releases/download/v0.4.0"


def index() -> str:
    lines = ["# Learning path", "",
             "Five tracks, one per role. Each is a short hands-on lab against a Certadillo you run yourself, with "
             "the reason for every step. Start with the one for your role; the PKI admin track is the longest.", "",
             "| Track | For | Time | Video |", "| --- | --- | --- | --- |"]
    for t in TRACKS.values():
        lines.append(f"| [{t.title}]({t.slug}.md) | {t.who} | {t.minutes} min | "
                     f"[watch]({RELEASE_VIDEOS}/certadillo-{t.slug}.mp4) |")
    lines += ["", "Start with the [lab setup](00-lab.md). The reference pages in [the guide](../guide/README.md) "
                  "explain each feature in full.", ""]
    return "\n".join(lines)
