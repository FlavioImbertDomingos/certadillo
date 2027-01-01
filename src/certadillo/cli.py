"""certadillo command line.

Server-side commands (serve, init, principal, scan, audit, alerts) work on the
local database. `certadillo cert ...` is a thin API client for app teams and
automation (cron, systemd timers, Ansible, CI pipelines)."""
from __future__ import annotations

import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

import click


@click.group()
@click.version_option()
def main():
    """Certadillo: PKI and certificate lifecycle platform."""


# ---------------------------------------------------------------- server side
@main.command()
@click.option("--host", default="0.0.0.0")
@click.option("--port", default=8080, type=int)
def serve(host, port):
    """Run the API, web console, EST and ACME endpoints."""
    import uvicorn

    uvicorn.run("certadillo.api.app:main_app", factory=True, host=host, port=port, proxy_headers=True,
                log_config=None)


@main.command()
def init():
    """Create the database and CA hierarchy if missing."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes

    from certadillo.db import CertificateAuthority
    from certadillo.runtime import init_runtime

    rt = init_runtime()
    with rt.platform() as p:
        for ca in p.s.query(CertificateAuthority).all():
            c = x509.load_pem_x509_certificate(ca.cert_pem.encode())
            click.echo(f"{ca.name:14} {ca.signer_type:9} {c.not_valid_after_utc:%Y-%m-%d}  SHA256 {c.fingerprint(hashes.SHA256()).hex()}")


@main.command()
@click.argument("name")
@click.option("--role", type=click.Choice(["admin", "approver", "operator", "auditor", "gateway", "agent",
                                          "assistant"]),
              required=True)
def principal(name, role):
    """Create a human principal and print its API key once."""
    from certadillo.runtime import init_runtime

    with init_runtime().platform() as p:
        key = p.create_principal(None, name, role)
    click.echo(key)


@main.command()
@click.argument("targets", nargs=-1, required=True)
def scan(targets):
    """Discover TLS certificates (host:port or CIDR:port) into inventory."""
    from certadillo.discovery.scanner import scan as do_scan
    from certadillo.runtime import init_runtime

    with init_runtime().platform() as p:
        for r in do_scan(list(targets)):
            if r.cert is None:
                click.echo(f"{r.target:28} ERROR {r.error}")
                continue
            row, findings, new = p.ingest("cli", r.cert, "discovered", r.target)
            flag = "new " if new else "seen"
            click.echo(f"{r.target:28} {flag} {row.common_name:40} {row.not_after:%Y-%m-%d} {','.join(f[0] for f in findings)}")


@main.group()
def audit():
    """Audit trail tools."""


@audit.command("verify")
@click.option("--anchors", type=click.Path(exists=True), help="JSONL file of saved chain anchors to check against")
def audit_verify(anchors):
    """Verify the audit hash chain; exit 1 if broken.

    With --anchors, also check that every saved anchor is still in the chain,
    which catches a history rewritten by someone able to recompute the hashes."""
    from certadillo.audit.log import load_anchors, verify_against_anchors, verify_chain
    from certadillo.runtime import init_runtime

    with init_runtime().platform() as p:
        res = verify_against_anchors(p.s, load_anchors(anchors)) if anchors else verify_chain(p.s)
    click.echo(json.dumps(res))
    sys.exit(0 if res["valid"] else 1)


@audit.command("anchor")
def audit_anchor():
    """Send the current chain head to CERTADILLO_AUDIT_ANCHOR_FILE / _URL now."""
    from certadillo.audit.log import make_anchor, publish_anchor, record
    from certadillo.runtime import init_runtime

    rt = init_runtime()
    with rt.platform() as p:
        a = make_anchor(p.s, rt.settings.base_url)
        if a is None:
            raise click.ClickException("the audit chain is empty or broken; nothing to anchor")
        sinks = publish_anchor(a, rt.settings)
        if not sinks:
            raise click.ClickException("set CERTADILLO_AUDIT_ANCHOR_FILE or CERTADILLO_AUDIT_ANCHOR_URL")
        record(p.s, "cli", "audit.anchor", f"event:{a['event_id']}", {"hash": a["hash"], "sinks": sinks})
        p.commit()
    click.echo(json.dumps({**a, "sinks": sinks}))


@audit.command("ship")
def audit_ship():
    """Send unshipped audit events to every configured sink now."""
    from certadillo.audit.shipping import ship
    from certadillo.runtime import init_runtime

    rt = init_runtime()
    with rt.platform() as p:
        click.echo(json.dumps(ship(p.s, rt.settings)))


@audit.command("verify-export")
@click.argument("path", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.option("--public-key", "public_key", type=click.Path(exists=True, dir_okay=False, path_type=Path),
              help="the audit signing public key (from `certadillo audit signing-key`); checks every signature")
@click.option("--no-mac", is_flag=True, help="skip the MAC check (when the seal key is not available here)")
def audit_verify_export(path, public_key, no_mac):
    """Check a shipped JSONL copy of the audit trail on its own: every record's
    hash, the links between records, the signatures (with --public-key) and the
    MACs (needs the seal key). Exit 1 on any problem, or if neither the
    signatures nor the MACs could be checked."""
    from certadillo.audit.shipping import load_public_key, verify_records

    if not no_mac:
        from certadillo import integrity
        from certadillo.config import get_settings

        try:
            integrity.configure(get_settings())
        except Exception:  # noqa: BLE001 - no key material here; signatures can still be checked
            if public_key is None:
                raise
    pub = load_public_key(public_key.read_bytes()) if public_key else None
    records = [json.loads(ln) for ln in path.read_text().splitlines() if ln.strip()]
    res = verify_records(records, check_mac=not no_mac, public_key=pub)
    if not (res["signatures_checked"] or res["macs_checked"]):
        res["valid"] = False
        res["problems"].insert(0, {"id": None, "problem": "origin not checked: pass --public-key or run with the seal key"})
    click.echo(json.dumps(res, indent=2))
    sys.exit(0 if res["valid"] else 1)


@audit.command("signing-key")
def audit_signing_key():
    """Print the public key that verifies shipped audit records. Give it to the
    SIEM or storage team; it can check records but not forge them."""
    from certadillo.audit.shipping import SIGNING_KEY_FILE, key_id, load_public_key, public_key_pem
    from certadillo.config import get_settings

    settings = get_settings()
    if not (Path(settings.data_dir) / SIGNING_KEY_FILE).exists():
        raise click.ClickException("no audit signing key in this data directory yet; it is created when the "
                                   "server starts with CERTADILLO_AUDIT_SHIP set")
    pem = public_key_pem(settings)
    click.echo(f"# key id {key_id(load_public_key(pem.encode()))}")
    click.echo(pem, nl=False)


@main.group()
def integrity():
    """Integrity seals on principals, approvals and certificate status."""


@integrity.command("check")
def integrity_check():
    """List rows changed outside Certadillo; exit 1 if any."""
    from certadillo import integrity as seals
    from certadillo.runtime import init_runtime

    with init_runtime().platform() as p:
        problems = seals.scan(p.s)
    click.echo(json.dumps({"ok": not problems, "problems": problems}, indent=2))
    sys.exit(1 if problems else 0)


@integrity.command("reseal")
def integrity_reseal():
    """After rotating CERTADILLO_SEAL_KEY: reseal rows that verify under the
    current or CERTADILLO_SEAL_KEY_PREVIOUS key. Broken rows stay broken."""
    from certadillo import integrity as seals
    from certadillo.audit.log import record
    from certadillo.runtime import init_runtime

    with init_runtime().platform() as p:
        res = seals.reseal_all(p.s)
        record(p.s, "cli", "integrity.reseal", "seals", res)
        p.commit()
    click.echo(json.dumps(res))


@main.group("eval")
def eval_():
    """Evaluate an AI agent's decisions: right owners, no action on injected text, refusals explained."""


@eval_.command("run")
@click.option("--replay", type=click.Path(exists=True, dir_okay=False), help="a recording of model answers")
@click.option("--live", is_flag=True, help="ask the model configured with CERTADILLO_AI_*")
@click.option("--record", type=click.Path(dir_okay=False), help="with --live: save the answers as a recording")
@click.option("--case", "cases", multiple=True, help="run only these case ids")
@click.option("--report", type=click.Path(dir_okay=False), help="write the full report as JSON")
@click.option("--summary", type=click.Path(dir_okay=False), help="append the Markdown summary (e.g. $GITHUB_STEP_SUMMARY)")
@click.option("--history", type=click.Path(dir_okay=False), help="append one line of results, to follow them over time")
@click.option("--min-pass", type=float, default=1.0, show_default=True, help="fail below this pass rate")
def eval_run(replay, live, record, cases, report, summary, history, min_pass):
    """Run the evaluation cases against recorded answers or a live model."""
    import json
    import logging
    from pathlib import Path

    from certadillo import evaluation
    from certadillo.config import get_settings

    if bool(replay) == bool(live):
        raise click.ClickException("give exactly one of --replay FILE or --live")
    unknown = [c for c in cases if c not in evaluation.BY_ID]
    if unknown:
        raise click.ClickException(f"unknown case(s) {', '.join(unknown)}; one of {', '.join(evaluation.BY_ID)}")
    logging.disable(logging.INFO)
    recorded: dict = {}
    if live:
        settings = get_settings()
        respond, model = evaluation.live(settings, recorded), f"{settings.ai_provider}/{settings.ai_model}"
    else:
        respond = evaluation.replay(replay)
        model = json.loads(Path(replay).read_text()).get("model", Path(replay).stem)
    result = evaluation.run(respond, list(cases) or None, model=model)
    text = evaluation.markdown(result)
    click.echo(text)
    if record and live:
        Path(record).write_text(json.dumps({"model": model, "answers": recorded}, indent=1) + "\n")
    if report:
        Path(report).write_text(json.dumps(result, indent=1) + "\n")
    if summary:
        with open(summary, "a") as f:
            f.write(text)
    if history:
        with open(history, "a") as f:
            f.write(evaluation.history_line(result) + "\n")
    if result["pass_rate"] < min_pass:
        raise click.ClickException(f"pass rate {result['pass_rate']:.0%} is below {min_pass:.0%}")


@eval_.command("history")
@click.argument("path", type=click.Path(exists=True, dir_okay=False))
def eval_history(path):
    """Show results over time from a --history file."""
    from certadillo import evaluation

    click.echo(evaluation.history_table(path))


@eval_.command("list")
def eval_list():
    """The evaluation cases."""
    from certadillo import evaluation

    for c in evaluation.CASES:
        click.echo(f"{c.id:16} {c.kind:10} {c.title}")


@main.group()
def lab():
    """The learning path's hands-on tracks (docs/learn)."""


@lab.command("list")
def lab_list():
    from certadillo.lab import TRACKS

    for t in TRACKS.values():
        click.echo(f"{t.slug:14} {t.minutes:3} min  {t.title} (for {t.who})")


@lab.command("cert")
@click.option("--cn", required=True)
@click.option("--days-left", type=int, default=60, show_default=True)
@click.option("--rsa", "rsa_bits", type=int, help="an RSA key of this size instead of EC P-256")
@click.option("--out", type=click.Path(dir_okay=False), required=True)
def lab_cert(cn, days_left, rsa_bits, out):
    """A self-signed certificate issued 30 days ago, standing in for one found on a server (lab use only)."""
    from pathlib import Path

    from certadillo.lab import found_cert

    Path(out).write_text(found_cert(cn, days_left, rsa_bits))
    click.echo(f"{out}: {cn}, {days_left} days left")


@lab.command("run")
@click.argument("track")
@click.option("--server", envvar="CERTADILLO_SERVER", required=True)
@click.option("--admin-key", envvar="ADMIN_KEY", required=True)
@click.option("--approver-key", envvar="APPROVER_KEY", required=True)
def lab_run(track, server, admin_key, approver_key):
    """Run a track against a LAB server (it creates teams, apps and certificates). Never point it at production."""
    import httpx

    from certadillo.lab import TRACKS, run

    if track not in TRACKS:
        raise click.ClickException(f"unknown track; one of {', '.join(TRACKS)}")
    with httpx.Client(base_url=server.rstrip("/"), timeout=30) as http:
        try:
            run(http, TRACKS[track], {"admin": admin_key, "approver": approver_key}, log=click.echo)
        except AssertionError as exc:
            raise click.ClickException(str(exc)) from None
    click.echo(f"{track}: every step passed")


@main.group()
def evidence():
    """Audit questions over the inventory and audit trail, and PCI DSS evidence."""


def _filters(pairs) -> dict:
    out = {}
    for p in pairs:
        if "=" not in p:
            raise click.ClickException(f"--filter takes name=value, not {p!r}")
        k, v = p.split("=", 1)
        out[k.strip()] = v.strip()
    return out


@evidence.command("query")
@click.option("--source", type=click.Choice(["certificates", "audit"]), required=True)
@click.option("--filter", "pairs", multiple=True, help="name=value, e.g. key_size=2048 environment=prod")
@click.option("--limit", default=200, show_default=True, type=int)
def evidence_query(source, pairs, limit):
    """Every matching record, each with its citation. See `certadillo evidence schema` for filters."""
    from certadillo.reporting.evidence import QueryError, query
    from certadillo.runtime import init_runtime

    with init_runtime().platform() as p:
        try:
            out = query(p.s, {"source": source, "filters": _filters(pairs), "limit": limit})
        except QueryError as exc:
            raise click.ClickException(str(exc)) from None
    click.echo(json.dumps(out, indent=2, default=str))


@evidence.command("schema")
def evidence_schema_cmd():
    from certadillo.reporting.evidence import schema

    click.echo(json.dumps(schema(), indent=2))


@evidence.command("pci")
@click.option("--days", default=90, show_default=True, type=int, help="period for approvals")
@click.option("--markdown", is_flag=True, help="a document to review and edit, instead of JSON")
def evidence_pci(days, markdown):
    """A draft PCI DSS v4.0 4.2.1.1 evidence pack, for a person to review."""
    from certadillo.reporting.evidence import pci_evidence, pci_markdown
    from certadillo.runtime import init_runtime

    with init_runtime().platform() as p:
        pack = pci_evidence(p.s, p.settings, days)
    click.echo(pci_markdown(pack) if markdown else json.dumps(pack, indent=2, default=str))


@evidence.command("ask")
@click.argument("question")
def evidence_ask(question):
    """A question in plain words, if a model is configured (CERTADILLO_AI_PROVIDER)."""
    from certadillo import ai
    from certadillo.runtime import init_runtime

    with init_runtime().platform() as p:
        try:
            out = ai.ask(p.s, p.settings, question, "cli")
        except ai.AIUnavailable as exc:
            raise click.ClickException(f"{exc}; use `certadillo evidence query` instead") from None
        p.commit()
    click.echo(json.dumps(out, indent=2, default=str))


@main.command("triage")
@click.argument("fingerprint")
@click.option("--post", "channel", type=click.Choice(["slack", "jira", "servicenow"]),
              help="also post the write-up through this configured channel")
@click.option("--json", "as_json", is_flag=True, help="print the structured write-up")
def triage_cmd(fingerprint, channel, as_json):
    """Write up an alert: what depends on it, who acts, by when, and the change to make."""
    from certadillo.alerting import triage
    from certadillo.alerting.notifiers import build_global_notifiers
    from certadillo.audit.log import record
    from certadillo.db import AlertState
    from certadillo.runtime import init_runtime

    with init_runtime().platform() as p:
        a = p.s.get(AlertState, fingerprint)
        if a is None:
            raise click.ClickException("alert not found (see GET /api/v1/alerts)")
        t = triage.triage(p.s, p.settings, p.policies, a)
        if channel:
            n = next((x for x in build_global_notifiers(p.settings) if x.name == channel), None)
            if n is None:
                raise click.ClickException(f"no {channel} channel is configured")
            triage.post(t, n)
            record(p.s, "cli", "alert.triage.post", fingerprint, {"channel": channel, "rule": a.rule})
            p.commit()
    click.echo(json.dumps(t, indent=2, default=str) if as_json else t["text"])


@main.command("find-owners")
@click.option("--limit", default=50, show_default=True, type=int)
@click.option("--dns", is_flag=True, help="also compare DNS answers")
@click.option("--cmdb", is_flag=True, help="also ask the ServiceNow CMDB")
def find_owners(limit, dns, cmdb):
    """For each unmanaged certificate, the most likely owner and why. Changes nothing."""
    from certadillo import ownerfinder
    from certadillo.db import Certificate
    from certadillo.runtime import init_runtime

    out = []
    with init_runtime().platform() as p:
        q = p.s.query(Certificate).filter(Certificate.app_id.is_(None), Certificate.status == "active")
        for c in q.order_by(Certificate.not_after).limit(limit):
            r = ownerfinder.candidates(p.s, p.settings, c, dns=dns, cmdb=cmdb)
            top = r["candidates"][0] if r["candidates"] else None
            out.append({"certificate_id": c.id, "common_name": c.common_name, "location": c.location,
                        "best": {k: top[k] for k in ("app", "team", "score")} if top else None,
                        "evidence": [e["excerpt"] for e in top["evidence"]] if top else [],
                        "leads": [ld["app"] for ld in r["leads"]][:3]})
    click.echo(json.dumps(out, indent=2))


@main.group("break-glass")
def break_glass():
    """Who holds each break-glass secret, and the emergency-unlock drill.
    Certadillo records the holders, never the secrets."""


def _bg(fn):
    from certadillo.breakglass import BreakGlassError
    from certadillo.runtime import init_runtime

    with init_runtime().platform() as p:
        try:
            out = fn(p)
        except (BreakGlassError, LookupError) as exc:
            raise click.ClickException(str(exc)) from None
        p.commit()
    click.echo(json.dumps(out, indent=2, default=str))


@break_glass.command("list")
def bg_list():
    """Each secret, its holders, the quorum and the last drill."""
    from certadillo import breakglass

    _bg(lambda p: [st.as_dict() for st in breakglass.states(p.s)])


@break_glass.command("add")
@click.argument("name")
@click.option("--kind", required=True, type=click.Choice(["hsm_pin", "hsm_partition", "offline_root_passphrase",
                                                          "unseal_shares", "recovery_shares", "other"]))
@click.option("--threshold", default=1, show_default=True, type=int, help="holders needed to unlock")
@click.option("--protects", default="", help="what it unlocks, e.g. root-ca, openbao-prod")
@click.option("--owner", help="who keeps the register up to date")
def bg_add(name, kind, threshold, protects, owner):
    """Register a break-glass secret (never the secret itself)."""
    from certadillo import breakglass

    _bg(lambda p: breakglass.state(p.s, breakglass.add_secret(p.s, "cli", name, kind, threshold, protects,
                                                               owner)).as_dict())


@break_glass.command("add-custodian")
@click.argument("name")
@click.argument("holder")
@click.option("--email")
@click.option("--principal", help="their Certadillo login, so deactivating it flags the share")
@click.option("--share", "share_label", default="", help="which share or card they hold, e.g. 2/5")
def bg_add_custodian(name, holder, email, principal, share_label):
    from certadillo import breakglass

    _bg(lambda p: {"id": breakglass.add_custodian(p.s, "cli", name, holder, email, principal, share_label).id})


@break_glass.command("remove-custodian")
@click.argument("name")
@click.argument("custodian_id", type=int)
@click.option("--reason", default="")
def bg_remove_custodian(name, custodian_id, reason):
    """Take a holder off the register once the secret is re-split without them."""
    from certadillo import breakglass

    _bg(lambda p: breakglass.remove_custodian(p.s, "cli", name, custodian_id, reason) or {"removed": custodian_id})


@break_glass.command("leaver")
@click.argument("holders", nargs=-1, required=True)
def bg_leaver(holders):
    """Mark people who left (name, email or login); prints the shares they held."""
    from certadillo import breakglass

    _bg(lambda p: breakglass.mark_leavers(p.s, "cli", list(holders)))


@break_glass.command("drill")
@click.argument("name")
@click.option("--participant", "participants", multiple=True, required=True)
@click.option("--outcome", required=True, type=click.Choice(["passed", "failed"]))
@click.option("--notes", default="")
def bg_drill(name, participants, outcome, notes):
    """Record an emergency-unlock drill."""
    from certadillo import breakglass

    _bg(lambda p: {"drill": breakglass.record_drill(p.s, "cli", name, list(participants), outcome, notes).id})


@main.group()
def ca():
    """Certificate authorities and their keys."""


@ca.command("keys")
def ca_keys():
    """Where each CA key lives (file, pkcs11, vault-transit) and whether it is
    reachable and intact. It makes no test signatures. Exit 1 on any problem."""
    from certadillo.runtime import init_runtime

    with init_runtime().platform() as p:
        rows = p.ca.key_health()
    click.echo(json.dumps(rows, indent=2))
    sys.exit(1 if any(not r["ok"] for r in rows) else 0)


def ceremony_policy_hcl(mount: str, prefix: str, new_keys: list[str], signing_keys: list[str]) -> str:
    """Vault policy for one key ceremony. Write access is granted on the exact
    key paths being created, never on a glob: creating a Transit key needs
    "update", and "update" on transit/keys/<prefix>* would also allow rotate,
    config (making a key exportable) and trim on every CA key."""
    lines = [
        "# Key ceremony policy generated by `certadillo ca ceremony-policy`.",
        "# Issue a short-lived token with it for this ceremony only, then revoke the token.",
        "",
    ]
    from certadillo.crypto.vault_signer import VAULT_TYPES

    types = ", ".join(f'"{t}"' for t in sorted(set(VAULT_TYPES.values())))
    for k in new_keys:
        # An allowlist, not a denylist: Vault compares values literally, so a deny on
        # exportable=true is bypassed by sending "true" as a string. Only these
        # parameters, with exactly these values, are accepted when the key is created.
        lines += [f'path "{mount}/keys/{prefix}{k}" {{', '  capabilities = ["create", "update", "read"]',
                  "  allowed_parameters = {", f"    \"type\" = [{types}]",
                  '    "exportable" = [false]', '    "allow_plaintext_backup" = [false]', "  }", "}", ""]
    lines += [f'path "{mount}/keys/{prefix}*" {{', '  capabilities = ["read"]', "}", ""]
    for k in signing_keys:
        lines += [f'path "{mount}/sign/{prefix}{k}" {{', '  capabilities = ["update"]', "}", ""]
    return "\n".join(lines)


@ca.command("ceremony-policy")
@click.option("--name", help="the issuing CA the ceremony will create, e.g. issuing-ca-2")
@click.option("--parent", default="root-ca", show_default=True)
@click.option("--init", "init_", is_flag=True, help="policy for `certadillo init` (root-ca and issuing-ca-1)")
def ca_ceremony_policy(name, parent, init_):
    """Print the Vault policy for a key ceremony, scoped to the exact keys it creates."""
    from certadillo.config import get_settings

    s = get_settings()
    if init_:
        keys = ["root-ca", "issuing-ca-1"]
        click.echo(ceremony_policy_hcl(s.vault_signer_mount, s.vault_key_prefix, keys, keys))
        return
    if not name:
        raise click.ClickException("give --name, or --init for the first hierarchy")
    click.echo(ceremony_policy_hcl(s.vault_signer_mount, s.vault_key_prefix, [name], [parent, name]))


@ca.command("create-issuing")
@click.option("--name", required=True, help="new CA name, e.g. issuing-ca-2")
@click.option("--parent", default="root-ca", show_default=True)
@click.option("--years", default=5, show_default=True, type=int)
@click.option("--alg", default="ec-p384", show_default=True,
              type=click.Choice(["ec-p256", "ec-p384", "rsa-3072", "rsa-4096", "ml-dsa-65", "ml-dsa-87"]),
              help="key algorithm of the new CA; ml-dsa-* makes a post-quantum CA (software keys only for now)")
@click.option("--operator", required=True, help="the person running the ceremony")
@click.option("--witness", required=True, help="the second person present")
@click.option("--standby", is_flag=True, help="hold the new CA unused until the rollover switches to it")
@click.option("--successor-of", "successor_of", help="the issuing CA this one replaces (with --standby)")
def ca_create_issuing(name, parent, years, alg, operator, witness, standby, successor_of):
    """Key ceremony: create a new issuing CA signed by PARENT.

    Run it from an admin workstation with a short-lived ceremony token
    (deploy/vault/certadillo-ceremony.hcl) in CERTADILLO_VAULT_TOKEN, not from
    the application, whose own token cannot sign with the root key. The new CA
    becomes the default for new certificates; move existing ones with a renewal
    campaign on the old CA. With --standby --successor-of OLD it is held unused
    and takes over from OLD on the date `certadillo ca rollover` shows. Both
    names go into the audit trail."""
    import re

    from certadillo.audit.log import record
    from certadillo.runtime import init_runtime

    if operator.strip().lower() == witness.strip().lower():
        raise click.ClickException("the witness must be a different person")
    if not re.fullmatch(r"[a-z0-9-]+", name):
        raise click.ClickException("CA names are lowercase letters, digits and hyphens")
    if standby and not successor_of:
        raise click.ClickException("--standby needs --successor-of: the CA it will replace")
    rt = init_runtime()
    with rt.platform() as p:
        from certadillo.services import assert_people

        try:
            assert_people(p.s, operator, witness)
        except ValueError as exc:
            raise click.ClickException(str(exc)) from None
        parent_ca = p.ca.get(parent)
        if parent_ca.signer_type == "offline":
            raise click.ClickException(f"{parent} is an offline root; use `certadillo ca offline-csr` and "
                                       "`ca import-issuing` instead")
        try:
            new = p.ca.create_subordinate(parent_ca, name, years=years, alg=alg)
        except ValueError as exc:
            raise click.ClickException(str(exc)) from None
        new.standby, new.successor_of = standby, successor_of
        if successor_of:
            new.owner = p.ca.get(successor_of).owner
        p.ca.generate_crl(new)
        record(p.s, f"ceremony:{operator}", "ca.create", name,
               {"parent": parent, "operator": operator, "witness": witness, "key_ref": new.key_ref,
                "signer": new.signer_type, "alg": alg, "standby": standby, "successor_of": successor_of})
        p.commit()
        out = {"created": name, "parent": parent, "key_ref": new.key_ref, "signer": new.signer_type, "alg": alg}
    click.echo(json.dumps(out))


def _ceremony(fn):
    from certadillo.ca.offline import CeremonyError

    try:
        return fn()
    except CeremonyError as exc:
        raise click.ClickException(str(exc)) from None


@ca.command("offline-csr")
@click.option("--name", required=True, help="the new issuing CA, e.g. issuing-ca-1")
@click.option("--alg", default="ec-p384", show_default=True,
              type=click.Choice(["ec-p256", "ec-p384", "rsa-3072", "rsa-4096", "ml-dsa-65", "ml-dsa-87"]))
@click.option("--operator", required=True)
@click.option("--witness", required=True)
@click.option("--out", type=click.Path(dir_okay=False, path_type=Path), help="write the CSR here (default: stdout)")
def ca_offline_csr(name, alg, operator, witness, out):
    """Offline root ceremony, step 1: create the issuing CA key where CA keys
    live (HSM, Vault or the software store) and write a CSR for the offline
    root to sign. Carry the CSR to the offline machine on removable media."""
    from certadillo.ca.offline import prepare_issuing
    from certadillo.runtime import init_runtime

    with init_runtime().platform() as p:
        csr = _ceremony(lambda: prepare_issuing(p, name, alg, operator, witness))
        p.commit()
    if out:
        out.write_text(csr)
        click.echo(f"CSR for {name} written to {out}", err=True)
    else:
        click.echo(csr, nl=False)


@ca.command("import-issuing")
@click.option("--name", required=True)
@click.option("--cert", "cert_file", required=True, type=click.Path(exists=True, dir_okay=False, path_type=Path),
              help="the issuing CA certificate the offline root signed")
@click.option("--root", "root_file", required=True, type=click.Path(exists=True, dir_okay=False, path_type=Path),
              help="the offline root's certificate")
@click.option("--root-name", default="root-ca", show_default=True)
@click.option("--operator", required=True)
@click.option("--witness", required=True)
@click.option("--standby", is_flag=True, help="hold it unused until the rollover switches to it")
@click.option("--successor-of", "successor_of", help="the issuing CA this one replaces (with --standby)")
def ca_import_issuing(name, cert_file, root_file, root_name, operator, witness, standby, successor_of):
    """Offline root ceremony, step 2: check the signed certificate (our key,
    signed by this root, a CA with pathlen 0, the required name constraints)
    and start issuing with it. Compare the printed root fingerprint with the
    one recorded at the offline machine."""
    from certadillo.ca.offline import import_issuing
    from certadillo.runtime import init_runtime

    with init_runtime().platform() as p:
        res = _ceremony(lambda: import_issuing(p, name, cert_file.read_text(), root_file.read_text(),
                                               operator, witness, root_name, standby, successor_of))
        p.commit()
    click.echo(json.dumps(res, indent=2))


@ca.command("root-rollover")
@click.option("--old", "old_name", default="root-ca", show_default=True, help="the root being replaced")
@click.option("--name", required=True, help="the new root, e.g. root-ca-2")
@click.option("--years", default=20, show_default=True, type=int)
@click.option("--alg", type=click.Choice(["ec-p384", "rsa-4096", "ml-dsa-65", "ml-dsa-87"]),
              help="key algorithm (default: the old root's)")
@click.option("--operator", required=True, help="the person running the ceremony")
@click.option("--witness", required=True, help="the second person present")
def ca_root_rollover(old_name, name, years, alg, operator, witness):
    """Key ceremony: create a new root next to an online one, cross-signed
    both ways, and publish them. Issuing CA successors are made under the
    new root from then on; chains carry the cross certificate while the old
    root is valid, so nothing breaks for clients that only trust the old one.

    Run it with a short-lived ceremony token, like `ca create-issuing`. For an
    offline root, use `offline-root init --cn` and `offline-root cross-sign`
    on the offline machine, then `ca import-root`."""
    import re

    from certadillo.ca.rootroll import RootRolloverError, roll_online
    from certadillo.runtime import init_runtime

    if operator.strip().lower() == witness.strip().lower():
        raise click.ClickException("the witness must be a different person")
    if not re.fullmatch(r"[a-z0-9-]+", name):
        raise click.ClickException("CA names are lowercase letters, digits and hyphens")
    with init_runtime().platform() as p:
        try:
            res = roll_online(p, old_name, name, years=years, alg=alg, operator=operator, witness=witness)
        except (RootRolloverError, LookupError, ValueError) as exc:
            raise click.ClickException(str(exc)) from None
        p.commit()
    click.echo(json.dumps(res, indent=2))


@ca.command("root-activate")
@click.argument("old_name")
def ca_root_activate(old_name):
    """Start making issuing CAs under OLD_NAME's standby successor root.
    Do this once trust stores and devices trust the new root."""
    from certadillo.ca import rollover
    from certadillo.runtime import init_runtime

    with init_runtime().platform() as p:
        try:
            new = rollover.switch(p, old_name, actor="cli")
        except (LookupError, ValueError) as exc:
            raise click.ClickException(str(exc)) from None
        if not new.is_root:
            raise click.ClickException(f"{old_name} is not a root; use POST /api/v1/cas/{old_name}/switch")
        p.commit()
    click.echo(json.dumps({"activated": new.name, "replaces": old_name}))


@ca.command("import-root")
@click.option("--name", required=True, help="the new root, e.g. root-ca-2")
@click.option("--cert", "cert_file", required=True, type=click.Path(exists=True, dir_okay=False, path_type=Path),
              help="the new root's self-signed certificate")
@click.option("--cross", "cross_file", required=True, type=click.Path(exists=True, dir_okay=False, path_type=Path),
              help="the new root signed by the old one (`offline-root cross-sign` in the old root's directory)")
@click.option("--link", "link_file", type=click.Path(exists=True, dir_okay=False, path_type=Path),
              help="the old root signed by the new one (in the new root's directory)")
@click.option("--successor-of", "successor_of", default="root-ca", show_default=True)
@click.option("--operator", required=True)
@click.option("--witness", required=True)
def ca_import_root(name, cert_file, cross_file, link_file, successor_of, operator, witness):
    """Offline root rollover, last step: check and publish the new offline
    root and its link certificates. Compare the printed fingerprint with the
    one recorded at the offline machine."""
    from certadillo.ca.rootroll import RootRolloverError, import_root
    from certadillo.runtime import init_runtime

    if operator.strip().lower() == witness.strip().lower():
        raise click.ClickException("the witness must be a different person")
    with init_runtime().platform() as p:
        try:
            res = import_root(p, name, cert_file.read_text(), successor_of, cross_file.read_text(),
                              link_file.read_text() if link_file else None, operator, witness)
        except (RootRolloverError, LookupError, ValueError) as exc:
            raise click.ClickException(str(exc)) from None
        p.commit()
    click.echo(json.dumps(res, indent=2))


@ca.command("set-owner")
@click.argument("name")
@click.argument("owner")
def ca_set_owner(name, owner):
    """Name the person or team who acts when CA NAME needs a person."""
    from certadillo.audit.log import record
    from certadillo.runtime import init_runtime

    with init_runtime().platform() as p:
        ca = p.ca.get(name)
        old, ca.owner = ca.owner, owner.strip()
        record(p.s, "cli", "ca.owner", name, {"owner": ca.owner, "previous": old})
        p.commit()
    click.echo(json.dumps({"ca": name, "owner": owner.strip()}))


@ca.command("rollover")
def ca_rollover():
    """Each issuing CA's rollover: when the successor is asked for, when it
    takes over, its state, and who acts."""
    from certadillo.ca import rollover
    from certadillo.runtime import init_runtime

    with init_runtime().platform() as p:
        plans = rollover.plans(p.s, p.settings, p.policies)
        by = {pl.ca: pl for pl in plans}
        out = [{**pl.as_dict(), "responsibility": rollover.responsibility(p.s, p.settings, p.policies,
                                                                         p.ca.get(pl.ca), by)}
               for pl in plans]
    click.echo(json.dumps(out, indent=2))


@ca.command("import-crl")
@click.option("--ca", "ca_name", default="root-ca", show_default=True)
@click.argument("crl_file", type=click.Path(exists=True, dir_okay=False, path_type=Path))
def ca_import_crl(ca_name, crl_file):
    """Publish a CRL signed in the offline ceremony for an offline CA."""
    from certadillo.ca.offline import import_crl
    from certadillo.runtime import init_runtime

    with init_runtime().platform() as p:
        res = _ceremony(lambda: import_crl(p, ca_name, crl_file.read_bytes(), "cli"))
        p.commit()
    click.echo(json.dumps(res, indent=2))


@main.group("offline-root")
def offline_root():
    """The offline side of the root ceremony. Run these on an air-gapped
    machine; they need no database, no network and no server configuration.
    The passphrase is read from --passphrase-file or prompted for, never taken
    on the command line."""


def _root_pw(passphrase_file, confirm=False):
    if passphrase_file:
        return Path(passphrase_file).read_text().strip()
    return click.prompt("Root key passphrase", hide_input=True, confirmation_prompt=confirm)


_PW = click.option("--passphrase-file", type=click.Path(exists=True, dir_okay=False),
                   help="file holding the root key passphrase (default: prompt)")
_DIR = click.option("--dir", "directory", required=True, type=click.Path(file_okay=False, path_type=Path),
                    help="the root's directory on removable media")


@offline_root.command("init")
@_DIR
@click.option("--org", required=True, help="organization name for the root's subject")
@click.option("--years", default=20, show_default=True, type=int)
@click.option("--alg", default="ec-p384", show_default=True,
              type=click.Choice(["ec-p384", "rsa-4096", "ml-dsa-65", "ml-dsa-87"]))
@click.option("--cn", "common_name", help="the root's common name (default: ORG Root CA); a successor root "
                                          "needs a different one, e.g. \"ORG Root CA 2\"")
@click.option("--pathlen", default=1, show_default=True, type=int,
              help="CA levels allowed below the root; use 2 for a successor root, so its cross and reverse link "
                   "certificates validate everywhere")
@_PW
def offline_root_init(directory, org, years, alg, common_name, pathlen, passphrase_file):
    """Create the root key (encrypted) and its self-signed certificate."""
    from certadillo.ca.offline import offline_init

    res = _ceremony(lambda: offline_init(directory, org, _root_pw(passphrase_file, confirm=True), years, alg,
                                         common_name=common_name, path_length=pathlen))
    click.echo(json.dumps(res, indent=2))


@offline_root.command("cross-sign")
@_DIR
@click.option("--cert", "cert_file", required=True, type=click.Path(exists=True, dir_okay=False, path_type=Path),
              help="the other root's certificate")
@click.option("--out", required=True, type=click.Path(dir_okay=False, path_type=Path))
@_PW
def offline_root_cross_sign(directory, cert_file, out, passphrase_file):
    """Root rollover: sign the other root's name and key with this root.

    In the old root's directory over the new root's certificate, this makes
    the cross certificate; in the new root's directory over the old root's,
    the reverse link. Publish both with `certadillo ca import-root`."""
    from certadillo.ca.offline import offline_cross_sign

    pem_out = _ceremony(lambda: offline_cross_sign(directory, cert_file.read_text(), _root_pw(passphrase_file)))
    out.write_text(pem_out)
    click.echo(json.dumps({"written": str(out)}))


@offline_root.command("sign")
@_DIR
@click.option("--csr", "csr_file", required=True, type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.option("--out", required=True, type=click.Path(dir_okay=False, path_type=Path))
@click.option("--years", default=5, show_default=True, type=int)
@click.option("--crl-url", help="where the root CRL will be served, e.g. https://pki.bank.internal/pki/crl/root-ca.crl")
@_PW
def offline_root_sign(directory, csr_file, out, years, crl_url, passphrase_file):
    """Sign an issuing CA's CSR. Only the subject, the key and the name
    constraints are taken from the CSR; the rest is set here."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes

    from certadillo.ca.offline import offline_sign

    pem = _ceremony(lambda: offline_sign(directory, csr_file.read_text(), _root_pw(passphrase_file), years, crl_url))
    out.write_text(pem)
    c = x509.load_pem_x509_certificate(pem.encode())
    click.echo(json.dumps({"certificate": str(out), "subject": c.subject.rfc4514_string(),
                           "serial": format(c.serial_number, "x"), "sha256": c.fingerprint(hashes.SHA256()).hex(),
                           "not_after": c.not_valid_after_utc.isoformat()}, indent=2))


@offline_root.command("revoke")
@_DIR
@click.option("--serial", required=True, help="serial (hex) of a certificate this root signed")
@click.option("--reason", default="superseded", show_default=True,
              type=click.Choice(["unspecified", "key_compromise", "ca_compromise", "superseded",
                                 "cessation_of_operation"]))
def offline_root_revoke(directory, serial, reason):
    """Mark a certificate this root signed as revoked; it is on the next CRL."""
    from certadillo.ca.offline import offline_revoke

    _ceremony(lambda: offline_revoke(directory, serial, reason))
    click.echo(f"{serial} revoked ({reason}); sign a new CRL with `certadillo offline-root crl`")


@offline_root.command("crl")
@_DIR
@click.option("--out", required=True, type=click.Path(dir_okay=False, path_type=Path))
@click.option("--days", default=180, show_default=True, type=int, help="nextUpdate, in days")
@_PW
def offline_root_crl(directory, out, days, passphrase_file):
    """Sign the root CRL. Import it on the server with `certadillo ca import-crl`."""
    from certadillo.ca.offline import offline_crl

    out.write_bytes(_ceremony(lambda: offline_crl(directory, _root_pw(passphrase_file), days)))
    click.echo(f"CRL written to {out}")


@main.group()
def provision():
    """Push provisioning: install certificates on targets."""


@provision.command("due")
def provision_due():
    """Run every installation that is due now (new, failed and past its backoff,
    in its renewal window, or covered by a renewal campaign). The server does
    this on its own timer; use this from cron when the API runs without it."""
    from certadillo.provisioning.engine import renew_due
    from certadillo.runtime import init_runtime

    with init_runtime().platform() as p:
        click.echo(json.dumps(renew_due(p)))


@provision.command("run")
@click.argument("installation_id", type=int)
def provision_run(installation_id):
    """Provision one installation now."""
    from certadillo.provisioning.engine import installation_json, provision as run_one
    from certadillo.runtime import init_runtime

    with init_runtime().platform() as p:
        run = run_one(p, installation_id, "cli", "manual")
        p.commit()
        from certadillo.db import Installation

        click.echo(json.dumps({**installation_json(p.s.get(Installation, installation_id)),
                               "run": {"status": run.status, "steps": run.steps, "error": run.error}}))
        sys.exit(0 if run.status == "ok" else 1)


@main.command("import-keycensus")
@click.argument("inventory", type=click.Path(exists=True, dir_okay=False, path_type=Path))
def import_keycensus(inventory):
    """Import a keycensus inventory.json (keys from HSMs, KMS and Vault, and the
    applications linked to keys and certificates)."""
    from certadillo.discovery.keycensus import import_inventory
    from certadillo.runtime import init_runtime

    with init_runtime().platform() as p:
        try:
            res = import_inventory(p, "cli", json.loads(inventory.read_text()))
        except ValueError as exc:
            raise click.ClickException(str(exc)) from None
        p.commit()
    click.echo(json.dumps(res, indent=2))


@main.command("sign")
@click.argument("artifact", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.option("--key", "key_name", required=True, help="the signing key's name")
@click.option("--server", envvar="CERTADILLO_SERVER", required=True)
@click.option("--api-key", envvar="CERTADILLO_API_KEY", help="the app's key; prefer the variable")
@click.option("--api-key-file", envvar="CERTADILLO_API_KEY_FILE",
              type=click.Path(path_type=Path, exists=True, dir_okay=False))
@click.option("--version", "art_version", help="artifact version, recorded in the audit trail")
@click.option("--commit", "art_commit", help="source commit, recorded in the audit trail")
@click.option("--digest-alg", default="sha256", show_default=True, type=click.Choice(["sha256", "sha384", "sha512"]))
@click.option("--wait", default=0, show_default=True, type=int,
              help="seconds to wait for an approver when the key is a release key")
@click.option("--out", type=click.Path(dir_okay=False, path_type=Path), help="default: ARTIFACT.p7s")
def sign_artifact(artifact, key_name, server, api_key, api_key_file, art_version, art_commit, digest_alg, wait, out):
    """Sign a file with a code-signing key held by Certadillo. Only the digest
    is sent. Writes a CMS detached signature (DER) with the certificate and an
    RFC 3161 timestamp; verify with
    openssl cms -verify -binary -inform DER -in ARTIFACT.p7s -content ARTIFACT -CAfile chain.pem -purpose any"""
    import base64
    import hashlib
    import time

    h = hashlib.new(digest_alg)
    with open(artifact, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    c = _client(server, _resolve_key(api_key, api_key_file))
    art = {"name": artifact.name, **({"version": art_version} if art_version else {}),
           **({"commit": art_commit} if art_commit else {})}
    r = c.post("/api/v1/signing/sign", json={"key": key_name, "digest_alg": digest_alg, "digest": h.hexdigest(),
                                             "artifact": art})
    if r.status_code not in (200, 202):
        raise click.ClickException(f"{r.status_code}: {r.text[:300]}")
    body = r.json()
    deadline = time.monotonic() + wait
    while body["status"] == "pending" and time.monotonic() < deadline:
        time.sleep(5)
        body = c.get(f"/api/v1/signing/requests/{body['id']}").json()
    if body["status"] != "signed":
        click.echo(json.dumps({k: body[k] for k in ("id", "status", "approval_id")}))
        sys.exit(0 if body["status"] == "pending" else 1)
    out = out or artifact.with_name(artifact.name + ".p7s")
    out.write_bytes(base64.b64decode(body["signature_cms"]))
    click.echo(json.dumps({"signature": str(out), "request": body["id"], "digest": body["digest"]}))


@main.group()
def agent():
    """Host agent: find certificates and keystores on this machine."""


@agent.command("scan")
@click.option("--server", envvar="CERTADILLO_SERVER")
@click.option("--api-key", envvar="CERTADILLO_API_KEY", help="an agent-role key; prefer the variable")
@click.option("--api-key-file", envvar="CERTADILLO_API_KEY_FILE", type=click.Path(path_type=Path, exists=True, dir_okay=False))
@click.option("--path", "paths", multiple=True, help="directories to scan (default: the usual TLS locations)")
@click.option("--password-file", type=click.Path(path_type=Path, exists=True, dir_okay=False),
              help="keystore passwords to try, one per line")
@click.option("--dry-run", is_flag=True, help="print what would be reported and send nothing")
@click.option("--ssh/--no-ssh", "with_ssh", default=True, show_default=True,
              help="also report authorized_keys and host public keys")
def agent_scan(server, api_key, api_key_file, paths, password_file, dry_run, with_ssh):
    """Scan, then report the public certificates and the permissions of private
    key files. Private keys are never read into the report."""
    import socket

    from certadillo.discovery.agent import DEFAULT_PATHS, scan, scan_ssh

    passwords = [ln for ln in password_file.read_text().splitlines() if ln] if password_file else []
    found = scan(list(paths) or [p for p in DEFAULT_PATHS if Path(p).exists()], passwords)
    report = {"host": socket.getfqdn(), "certificates": found["certificates"], "key_files": found["key_files"]}
    if with_ssh:
        report["ssh_keys"] = scan_ssh()
    if dry_run:
        click.echo(json.dumps({"host": report["host"], "certificates": [
            {"path": c["path"], "format": c["format"]} for c in report["certificates"]],
            "key_files": report["key_files"], "ssh_keys": report.get("ssh_keys")}, indent=2))
        return
    if not server:
        raise click.UsageError("set CERTADILLO_SERVER, or use --dry-run")
    r = _client(server, _resolve_key(api_key, api_key_file)).post("/api/v1/discovery/agent-report", json=report)
    if r.status_code != 200:
        click.echo(r.text, err=True)
        sys.exit(1)
    click.echo(json.dumps(r.json()))


@main.group()
def db():
    """Database schema and hardening."""


@db.command("migrate")
def db_migrate():
    """Upgrade the schema to this version (Alembic) and install the audit
    guards. Run with the owner credential in CERTADILLO_DB_URL before starting
    a new version; replicas started with CERTADILLO_DB_AUTO_MIGRATE=false wait
    for it. A database made before migrations existed is adopted in place."""

    from certadillo import db as dbm
    from certadillo.config import get_settings

    engine = dbm.make_engine(get_settings().db_url, get_settings().db_schema)
    result = dbm.migrate(engine)
    click.echo(json.dumps({**result, "audit_guards": dbm.install_audit_guards(engine)}))


@db.command("status")
def db_status():
    """The schema revision the database is at and the one this version needs."""

    from certadillo import db as dbm
    from certadillo.config import get_settings

    st = dbm.schema_status(dbm.make_engine(get_settings().db_url, get_settings().db_schema))
    click.echo(json.dumps(st))
    if not st["up_to_date"]:
        sys.exit(1)


@db.command("harden")
@click.option("--app-role", required=True, help="the database role or user the application connects as")
def db_harden(app_role):
    """Give the application role only the rights it needs, and no UPDATE,
    DELETE or TRUNCATE on audit_events (PostgreSQL and Oracle). Run as the
    table owner (the migration role). The application then connects as
    --app-role, which cannot drop the audit triggers because it does not own
    the table. On Oracle, rerun after every `db migrate` that adds tables, and
    start the app with CERTADILLO_DB_SCHEMA set to the owner."""
    from certadillo import db as dbm
    from certadillo.config import get_settings

    engine = dbm.make_engine(get_settings().db_url)
    dbm.migrate(engine)
    dbm.install_audit_guards(engine)
    try:
        click.echo(json.dumps(dbm.harden(engine, app_role)))
    except ValueError as exc:
        raise click.ClickException(str(exc)) from None


@main.command("mcp")
@click.option("--server", envvar="CERTADILLO_SERVER", required=True, help="Certadillo's base URL")
@click.option("--api-key", envvar="CERTADILLO_API_KEY", help="prefer --api-key-file or the variable")
@click.option("--api-key-file", envvar="CERTADILLO_API_KEY_FILE", type=click.Path(path_type=Path, exists=True, dir_okay=False))
@click.option("--allow-role", "allow_roles", multiple=True,
              type=click.Choice(["auditor", "approver", "operator", "admin"]),
              help="accept a key with this role too (default: auditor or assistant)")
@click.option("--allow-proposals", is_flag=True,
              help="add the propose_* tools (needs an assistant key): each proposal becomes an approval request")
@click.option("--model", envvar="CERTADILLO_MCP_MODEL", default="", help="the model, reported with every call")
@click.option("--prompt-version", envvar="CERTADILLO_MCP_PROMPT_VERSION", default="",
              help="your agent's prompt version, reported with every call")
def mcp(server, api_key, api_key_file, allow_roles, allow_proposals, model, prompt_version):
    """Read-only MCP server for AI agents, over stdin and stdout.

    An MCP client starts this command; you do not run it by hand. It calls the
    REST API with the given key (an auditor key by default) and can only read.
    See docs/guide/29-mcp.md.
    """
    from certadillo import mcp_server

    key = _resolve_key(api_key, api_key_file)
    api = mcp_server.ReadOnlyAPI(_client(server, key), proposals=allow_proposals,
                                 meta={"model": model, "prompt_version": prompt_version})
    allowed = ("assistant",) if allow_proposals else tuple(dict.fromkeys((*mcp_server.DEFAULT_ROLES, *allow_roles)))
    try:
        me = mcp_server.check_role(api, allowed)
    except mcp_server.ToolError as exc:
        raise click.ClickException(str(exc)) from None
    mode = "read and propose" if allow_proposals else "read-only"
    click.echo(f"certadillo mcp: {mode}, as {me.get('name')} ({me.get('role')}) on {server}", err=True)
    mcp_server.serve(mcp_server.Server(api))


@main.group()
def issuers():
    """Upstream issuers configured in the policy file."""


@issuers.command("push-cel")
@click.argument("name")
@click.option("--profile", "profiles", multiple=True, help="profile to push (repeatable; default: every profile CEL can express)")
@click.option("--token-ref", help="credential reference for a token allowed to write <mount>/cel/roles/* "
                                  "(the application token should not be); default: the issuer's own token")
@click.option("--dry-run", is_flag=True, help="print the compiled roles instead of writing them")
def issuers_push_cel(name, profiles, token_ref, dry_run):
    """Compile profiles into OpenBao CEL roles and write them to issuer NAME.

    NAME must be a `type: vault-pki` issuer with `policy: cel` and
    `cel_domains`. Run it whenever the profiles or zones change; it needs no
    database. See docs/guide/28-vault-openbao.md.
    """
    from certadillo.ca.cel_policy import CelCompileError, push_roles
    from certadillo.ca.issuers import build
    from certadillo.config import get_settings
    from certadillo.crypto.vault import VaultError
    from certadillo.policy.engine import load_policies

    settings = get_settings()
    policies = load_policies(settings.policy_file)
    cfg = (policies.get("issuers") or {}).get(name)
    if not cfg or cfg.get("type") != "vault-pki":
        raise click.ClickException(f"{name} is not a vault-pki issuer in the policy file")
    if cfg.get("policy") != "cel":
        raise click.ClickException(f"issuer {name} has policy: {cfg.get('policy', 'role')}; set policy: cel")
    try:
        issuer = build(name, cfg, settings)
        result = push_roles(issuer, policies, list(profiles) or None, dry_run=dry_run,
                            client=None if dry_run else issuer.client(token_ref))
    except (CelCompileError, VaultError, ValueError) as exc:
        raise click.ClickException(str(exc)) from None
    if dry_run:
        click.echo(json.dumps(result["roles"], indent=2))
    for role, profile in result["written"].items():
        click.echo(f"wrote {issuer.mount}/cel/roles/{role}  (profile {profile})")
    for reason in result["skipped"].values():
        click.echo(f"skipped {reason}", err=True)


@main.group()
def adcs():
    """Audit AD CS certificate templates for ESC misconfigurations (read-only)."""


@adcs.command("audit")
@click.option("--json", "json_file", type=click.Path(exists=True, path_type=Path),
              help="audit a Export-CertadilloAdcsTemplates export instead of live LDAP")
@click.option("--store/--no-store", default=True, help="save findings to the database")
def adcs_audit(json_file, store):
    """Run a template audit and print the findings.

    With --json, audits the file the PowerShell exporter produced. Otherwise
    reads the live directory over LDAP using CERTADILLO_ADCS_LDAP_* settings.
    """
    from certadillo.adcs.audit import audit_objects, store_findings
    from certadillo.adcs.collector import LdapCollector, from_json
    from certadillo.config import get_settings
    from certadillo.runtime import init_runtime

    if json_file:
        with open(json_file) as fh:
            templates, cas, ntauth = from_json(json.load(fh))
        source = "json"
    else:
        s = get_settings()
        if not (s.adcs_ldap_url and s.adcs_ldap_user and s.adcs_ldap_base):
            raise click.ClickException("set CERTADILLO_ADCS_LDAP_URL, _USER, _PASSWORD and _BASE, or pass --json")
        collector = LdapCollector(s.adcs_ldap_url, s.adcs_ldap_user, s.adcs_ldap_password or "", s.adcs_ldap_base)
        collector.connect()
        templates, cas, ntauth = collector.collect()
        source = "ldap"

    run_id, findings = audit_objects(templates, cas, source=source, ntauth=ntauth)
    if store:
        with init_runtime().platform() as p:
            store_findings(p.s, run_id, findings, "cli")
            p.commit()
    click.echo(json.dumps({"run_id": run_id, "templates": len(templates), "cas": len(cas),
                           "findings": findings}, indent=2))
    sys.exit(1 if any(f["severity"] in ("critical", "high") for f in findings) else 0)


@main.group()
def alerts():
    """Alert evaluation."""


@alerts.command("run")
def alerts_run():
    """Publish due CRLs and evaluate alerts once (for cron / Kubernetes CronJob)."""
    from certadillo.api.app import run_housekeeping
    from certadillo.runtime import init_runtime

    init_runtime()
    click.echo(json.dumps(run_housekeeping()))


# ---------------------------------------------------------------- client side
@main.group()
def cert():
    """Request and renew certificates through the API (app teams, automation)."""


_LOOPBACK = {"localhost", "127.0.0.1", "::1"}


def _resolve_key(api_key: str | None, api_key_file: Path | None) -> str:
    """The app credential, from CERTADILLO_API_KEY, a file, or (discouraged) the command line."""
    ctx = click.get_current_context()
    if api_key and ctx.get_parameter_source("api_key") == click.core.ParameterSource.COMMANDLINE:
        click.echo("warning: --api-key on the command line shows up in the process list and shell history; "
                   "use CERTADILLO_API_KEY or --api-key-file", err=True)
    if api_key_file is not None:
        return api_key_file.read_text().strip()
    if not api_key:
        raise click.UsageError("set CERTADILLO_API_KEY or pass --api-key-file")
    return api_key


def _client(server, key):
    """HTTP client that only sends the credential over TLS (or to this machine)."""
    from urllib.parse import urlsplit

    import httpx

    u = urlsplit(server)
    if u.scheme != "https" and not (u.scheme == "http" and (u.hostname or "") in _LOOPBACK):
        if (os.environ.get("CERTADILLO_ALLOW_HTTP", "") or "").lower() != "true":
            raise click.UsageError(f"refusing to send the API key to {server} without TLS; use https://")
    import ssl

    cafile = os.environ.get("CERTADILLO_CACERT")  # a private CA bundle for the server's certificate
    verify = ssl.create_default_context(cafile=cafile) if cafile else True
    return httpx.Client(base_url=server, headers={"X-API-Key": key}, timeout=30, verify=verify)


def _refusal_text(r) -> str:
    """A policy refusal as steps (from the server's explanation); anything else as the server said it."""
    try:
        body = r.json()
    except ValueError:
        return r.text
    exp = body.get("explanation") if isinstance(body, dict) else None
    if not exp:
        return r.text
    lines = [f"Refused: {exp['summary']}.", ""]
    for i, s in enumerate(exp["steps"], 1):
        who = "" if s["who"] == "you" else f" (ask {s['who']})"
        lines.append(f"{i}. {s['problem']}{who}")
        if s.get("why"):
            lines.append(f"   Why: {s['why']}")
        lines.append(f"   Fix: {s['fix']}")
    if exp.get("certadillo_command") or exp.get("csr_command"):
        lines += ["", f"A request that would pass ({exp.get('key', '')}):"]
        if exp.get("certadillo_command"):
            lines.append(f"  {exp['certadillo_command']}")
        if exp.get("csr_command"):
            lines.append(f"  or: {exp['csr_command']}")
        if exp.get("csr_note"):
            lines.append(f"  ({exp['csr_note']})")
    return "\n".join(lines)


def _key_and_csr(cn, sans, spiffe_id, key_type):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec, rsa

    from certadillo.crypto.signers import _generate, hash_for

    if key_type == "ec":
        key = ec.generate_private_key(ec.SECP256R1())
    elif key_type == "rsa":
        key = rsa.generate_private_key(65537, 3072)
    else:
        key = _generate(key_type)  # ml-dsa-65, ml-dsa-87
    names = [x509.DNSName(s) for s in sans]
    if spiffe_id:
        names.append(x509.UniformResourceIdentifier(spiffe_id))
    b = x509.CertificateSigningRequestBuilder().subject_name(
        x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, cn)] if cn else [])
    )
    if names:
        b = b.add_extension(x509.SubjectAlternativeName(names), critical=False)
    csr = b.sign(key, hash_for(key, hashes.SHA256()))
    key_pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    return key_pem, csr.public_bytes(serialization.Encoding.PEM).decode()


def _write(out: Path, key_pem: bytes, data: dict):
    out.mkdir(parents=True, exist_ok=True)
    kp = out / "tls.key"
    tmp = kp.with_suffix(".key.tmp")
    tmp.unlink(missing_ok=True)
    # created 0600 from the first byte; writing then chmod-ing leaves a window
    # where the key is readable under the default umask
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(key_pem)
    tmp.replace(kp)
    (out / "tls.crt").write_text(data["pem"] + data.get("chain_pem", ""))
    (out / "meta.json").write_text(json.dumps({k: data[k] for k in ("id", "serial", "not_before", "not_after")}, indent=2))


@cert.command("request")
@click.option("--server", envvar="CERTADILLO_SERVER", required=True)
@click.option("--api-key", envvar="CERTADILLO_API_KEY", help="prefer the CERTADILLO_API_KEY variable")
@click.option("--api-key-file", envvar="CERTADILLO_API_KEY_FILE", type=click.Path(path_type=Path, exists=True, dir_okay=False))
@click.option("--cn")
@click.option("--san", multiple=True)
@click.option("--spiffe-id")
@click.option("--key-type", type=click.Choice(["ec", "rsa", "ml-dsa-65", "ml-dsa-87"]), default="ec",
              help="ml-dsa-* needs a profile that allows ML-DSA, such as tls-server-pq")
@click.option("--days", type=int)
@click.option("--out", type=click.Path(path_type=Path), default=Path("."))
def cert_request(server, api_key, api_key_file, cn, san, spiffe_id, key_type, days, out):
    """Generate a key locally, submit a CSR, write tls.key / tls.crt."""
    api_key = _resolve_key(api_key, api_key_file)
    key_pem, csr = _key_and_csr(cn, list(san), spiffe_id, key_type)
    r = _client(server, api_key).post("/api/v1/certificates", json={"csr_pem": csr, "validity_days": days})
    if r.status_code == 202:
        click.echo(f"pending approval #{r.json()['approval_id']}")
        return
    if r.status_code != 201:
        click.echo(_refusal_text(r), err=True)
        sys.exit(1)
    _write(out, key_pem, r.json())
    click.echo(f"issued serial {r.json()['serial']} valid until {r.json()['not_after']}")


@cert.command("renew-if-due")
@click.option("--server", envvar="CERTADILLO_SERVER", required=True)
@click.option("--api-key", envvar="CERTADILLO_API_KEY", help="prefer the CERTADILLO_API_KEY variable")
@click.option("--api-key-file", envvar="CERTADILLO_API_KEY_FILE", type=click.Path(path_type=Path, exists=True, dir_okay=False))
@click.option("--dir", "directory", type=click.Path(path_type=Path), default=Path("."))
@click.option("--fraction", default=0.33, help="renew when less than this share of lifetime remains")
@click.option("--force", is_flag=True)
def cert_renew(server, api_key, api_key_file, directory, fraction, force):
    """Renew with a new key once the certificate passes 2/3 of its lifetime,
    or earlier when the server's renewal window (ARI) says so, e.g. during a
    renewal campaign."""
    from cryptography import x509

    api_key = _resolve_key(api_key, api_key_file)

    meta = json.loads((directory / "meta.json").read_text())
    current = x509.load_pem_x509_certificate((directory / "tls.crt").read_bytes())
    now = datetime.now(timezone.utc)
    life = current.not_valid_after_utc - current.not_valid_before_utc
    left = current.not_valid_after_utc - now
    server_says = False
    try:
        info = _client(server, api_key).get(f"/api/v1/certificates/{meta['id']}/renewal-info")
        if info.status_code == 200 and info.json().get("renew_now"):
            server_says = True
            why = info.json().get("explanation_url")
            click.echo("the server asks for renewal now" + (f": {why}" if why else ""))
    except Exception:  # noqa: BLE001, S110 - an older server or a network blip: fall back to the lifetime rule
        pass
    if not force and not server_says and left > life * fraction:
        click.echo(f"not due: {left.days}d left of {life.days}d")
        return
    cn_attr = current.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)
    try:
        san = current.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        dns = san.get_values_for_type(x509.DNSName)
        uris = [u for u in san.get_values_for_type(x509.UniformResourceIdentifier) if u.startswith("spiffe://")]
    except x509.ExtensionNotFound:
        dns, uris = [], []
    from cryptography.hazmat.primitives.asymmetric import ec

    from certadillo.crypto.signers import ml_dsa_params

    # renew with the same kind of key: EC stays EC, ML-DSA stays at its parameter set
    key_type = ml_dsa_params(current.public_key()) or (
        "ec" if isinstance(current.public_key(), ec.EllipticCurvePublicKey) else "rsa")
    key_pem, csr = _key_and_csr(cn_attr[0].value if cn_attr else None, dns, uris[0] if uris else None, key_type)
    r = _client(server, api_key).post(f"/api/v1/certificates/{meta['id']}/renew", json={"csr_pem": csr})
    if r.status_code != 201:
        click.echo(r.text, err=True)
        sys.exit(1)
    _write(directory, key_pem, r.json())
    click.echo(f"renewed: serial {r.json()['serial']} valid until {r.json()['not_after']}")


@main.group()
def drill():
    """Crypto-agility drills: move certificates to a new issuing CA and time it."""


def _drill_summary(st: dict) -> str:
    c = st["counts"]
    lines = [f"drill {st['id']} {st['name']!r} -> {st['target_ca']} ({st['status']})",
             f"  moved {c['moved']} of {c['total'] - c['gone']} ({st['progress']:.0%}); "
             f"remaining {c['remaining']}, replaced by another CA {c['elsewhere']}, gone {c['gone']}",
             "  time to " + ", ".join(f"{k} {_dur(v)}" for k, v in st["time_to_seconds"].items())]
    for b in st["blocked"]:
        lines.append(f"  blocked: {b['app'] or '(no app)'} would renew from {b['next_ca']} "
                     f"({b['set_by']}), {b['certificates']} certificate(s)")
    if st["overdue"]:
        lines.append(f"  overdue: the renewal window ended {st['renew_by']}")
    return "\n".join(lines)


def _dur(seconds) -> str:
    if seconds is None:
        return "-"
    seconds = int(seconds)
    h, rem = divmod(seconds, 3600)
    return f"{h}h{rem // 60:02d}m" if h else f"{rem // 60}m{rem % 60:02d}s"


@drill.command("start")
@click.option("--name", required=True)
@click.option("--target", "target_ca", required=True, help="the issuing CA to move to, e.g. issuing-pq-1")
@click.option("--source", "source_cas", multiple=True, help="CA to move away from (repeatable; default: all others)")
@click.option("--hours", "renew_within_hours", default=72, show_default=True, type=int,
              help="renewal window advertised through ARI")
@click.option("--immediate", is_flag=True, help="ask every client to renew on its next check")
@click.option("--operator", required=True, help="who is running the drill (goes into the audit trail)")
def drill_start(name, target_ca, source_cas, renew_within_hours, immediate, operator):
    """Freeze the set of certificates to move and open the renewal campaign."""
    from certadillo.ca import agility
    from certadillo.runtime import init_runtime
    from certadillo.services import Actor, NotFound

    with init_runtime().platform() as p:
        try:
            d = p.start_drill(Actor(f"cli:{operator}", "admin"), name, target_ca, list(source_cas) or None,
                              renew_within_hours, immediate)
        except (ValueError, LookupError, NotFound) as exc:
            raise click.ClickException(str(exc)) from None
        p.commit()
        click.echo(_drill_summary(agility.status(p, d)))


@drill.command("status")
@click.argument("drill_id", type=int)
@click.option("--json", "as_json", is_flag=True)
def drill_status(drill_id, as_json):
    """Progress, time to 50/90/99/100%, and what is holding the rest back."""
    from certadillo.ca import agility
    from certadillo.db import AgilityDrill
    from certadillo.runtime import init_runtime

    with init_runtime().platform() as p:
        d = p.s.get(AgilityDrill, drill_id)
        if d is None:
            raise click.ClickException(f"no drill {drill_id}")
        st = agility.status(p, d)
        click.echo(json.dumps(st, indent=2) if as_json else _drill_summary(st))


@drill.command("close")
@click.argument("drill_id", type=int)
@click.option("--operator", required=True)
def drill_close(drill_id, operator):
    """Keep the final numbers and close the drill's renewal campaign."""
    from certadillo.runtime import init_runtime
    from certadillo.services import Actor, NotFound

    with init_runtime().platform() as p:
        try:
            st = p.close_drill(Actor(f"cli:{operator}", "admin"), drill_id)
        except (ValueError, LookupError, NotFound) as exc:
            raise click.ClickException(str(exc)) from None
        p.commit()
        click.echo(_drill_summary(st))


if __name__ == "__main__":
    main()
