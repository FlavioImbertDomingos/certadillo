"""HTTP API: REST v1, PKI repository (CA certs, CRL, OCSP, SPIFFE bundle),
EST, ACME, Prometheus metrics and the web console."""
from __future__ import annotations

import asyncio
import contextlib
import base64
import json
import logging
import time
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from importlib import resources

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from fastapi import Depends, FastAPI, Query, Request, Response
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse, RedirectResponse
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.staticfiles import StaticFiles
from prometheus_client import CONTENT_TYPE_LATEST, generate_latest
from pydantic import BaseModel, Field

from certadillo import __version__
from certadillo.alerting.evaluator import reconcile
from certadillo.alerting.notifiers import build_global_notifiers
from certadillo.api.deps import actor, platform
from certadillo.api import headers as security_headers
from certadillo.audit.log import record, verify_chain
from certadillo.config import Settings
from certadillo.db import (
    AdcsJob,
    AlertState,
    App,
    ApprovalRequest,
    AuditEvent,
    Certificate,
    CertificateAuthority,
    DiscoveryFinding,
    DiscoveryRun,
    Installation,
    PolicyFolder,
    ProvisioningRun,
    ProvisioningTarget,
    Team,
    as_utc,
)
from certadillo.discovery.connectors import parse_pem_bundle
from certadillo.discovery.scanner import scan
from certadillo.enrollment import acme, cmp, est, scep
from certadillo.observability.logging import configure_logging, request_id
from certadillo.observability.metrics import HTTP_SECONDS
from certadillo.policy.engine import PolicyError
from certadillo.reporting import reports
from certadillo.revocation import ocsp
from certadillo.runtime import get_runtime, init_runtime
from certadillo.services import Actor, Forbidden, NotFound, Platform

log = logging.getLogger("certadillo.api")


# ------------------------------------------------------------------ schemas
class AgentReportIn(BaseModel):
    host: str = Field(min_length=1, max_length=200)
    certificates: list[dict] = Field(default_factory=list, max_length=5000)
    key_files: list[dict] = Field(default_factory=list, max_length=5000)
    # None from an agent that does not scan SSH keys: leave that host's SSH inventory alone
    ssh_keys: list[dict] | None = Field(default=None, max_length=20000)


class SshOwnerIn(BaseModel):
    owner: str = Field(min_length=2, max_length=120)
    note: str | None = Field(default=None, max_length=500)


class AckIn(BaseModel):
    comment: str = Field(min_length=3, max_length=500)


class FolderIn(BaseModel):
    name: str
    parent_id: int | None = None
    settings: dict = Field(default_factory=dict)


class FolderSettingsIn(BaseModel):
    settings: dict


class MoveIn(BaseModel):
    folder_id: int | None = None


class TargetIn(BaseModel):
    name: str = Field(min_length=2, max_length=120)
    kind: str
    team_id: int
    config: dict = Field(default_factory=dict)
    credential_ref: str | None = None


class InstallationIn(BaseModel):
    app_id: int | None = None
    target_id: int
    common_name: str = Field(min_length=1, max_length=255)
    sans: list[str] = Field(default_factory=list)
    key_type: str = "ec-p256"
    key_location: str = "central"
    params: dict = Field(default_factory=dict)
    validate_endpoint: str | None = None
    auto_renew: bool = True


class TeamIn(BaseModel):
    name: str = Field(min_length=2, max_length=120)
    contact_email: str
    chat_channel: str | None = None
    webhook_url: str | None = None
    cost_center: str | None = None


class AppIn(BaseModel):
    team_id: int
    name: str = Field(min_length=2, max_length=120, pattern=r"^[a-z0-9][a-z0-9-]+$")
    environment: str
    profile: str
    allowed_domains: list[str]
    data_classification: str = "internal"
    folder_id: int | None = None


class ServiceNowApprovalIn(BaseModel):
    state: str
    approved_by: str = Field(min_length=1, max_length=255)
    approved_at: str | None = None


class ServiceNowOnboardingIn(BaseModel):
    """The catalog item's answers, sent by the ServiceNow flow once the RITM is approved there."""

    ritm: str = Field(pattern=r"^RITM\d{4,20}$")
    sys_id: str = Field(pattern=r"^[0-9a-f]{32}$")
    requested_for: str = Field(min_length=1, max_length=255)
    team: str
    app_name: str = Field(min_length=2, max_length=120, pattern=r"^[a-z0-9][a-z0-9-]+$")
    environment: str
    profile: str
    allowed_domains: list[str]
    data_classification: str = "internal"
    folder_id: int | None = None
    snow_approval: ServiceNowApprovalIn


class PolicyCheckIn(BaseModel):
    app_id: int
    csr_pem: str = Field(max_length=65536)
    profile: str | None = None
    days: int | None = Field(None, ge=1, le=3650)
    hours: int | None = Field(None, ge=1, le=87600)


class PrincipalIn(BaseModel):
    name: str
    role: str


class CertRequestIn(BaseModel):
    app_id: int | None = None
    csr_pem: str
    profile: str | None = None
    validity_days: int | None = Field(default=None, ge=1)
    validity_hours: int | None = Field(default=None, ge=1)


class RenewIn(BaseModel):
    csr_pem: str


class RevokeIn(BaseModel):
    reason: str = "unspecified"
    change_ref: str | None = None


class AssignIn(BaseModel):
    app_id: int


class DecisionIn(BaseModel):
    comment: str | None = None


class SSHIn(BaseModel):
    public_key: str
    cert_type: str = "user"
    principals: list[str]
    key_id: str
    validity_hours: int | None = None
    validity_days: int | None = None
    source_address: str | None = None


class ScanIn(BaseModel):
    targets: list[str]
    timeout: float = 4.0


class ImportIn(BaseModel):
    pem: str
    location: str | None = Field(None, max_length=255)  # the column's size: a clear 422, not a database error
    app_id: int | None = None


class CampaignIn(BaseModel):
    name: str = Field(min_length=3, max_length=120)
    reason: str = Field(min_length=3)
    criteria: dict
    renew_within_hours: int = Field(default=24, ge=1, le=720)
    explanation_url: str | None = None
    revocation_reason: str = "superseded"
    immediate: bool = False


class DrillIn(BaseModel):
    name: str = Field(min_length=3, max_length=120)
    target_ca: str = Field(pattern=r"^[a-z0-9-]+$")
    source_cas: list[str] | None = None
    renew_within_hours: int = Field(default=72, ge=1, le=720)
    immediate: bool = False


class ChangeRefIn(BaseModel):
    change_ref: str | None = None


class AppOptionsIn(BaseModel):
    scep_validation: str | None = Field(default=None, pattern=r"^(challenge|webhook)$")


class TrustAnchorIn(BaseModel):
    name: str = Field(min_length=2, max_length=120)
    cert_pem: str


class SigningKeyIn(BaseModel):
    name: str = Field(min_length=3, max_length=61)
    app_id: int
    purpose: str = "release"
    alg: str = "ec-p384"


class SignIn(BaseModel):
    key: str = Field(min_length=3, max_length=61)
    digest_alg: str = "sha256"
    digest: str = Field(min_length=64, max_length=128)
    artifact: dict = Field(default_factory=dict)


class CrlImportIn(BaseModel):
    crl_pem: str = Field(min_length=50, max_length=5_000_000)


class SubCAIn(BaseModel):
    name: str = Field(pattern=r"^[a-z0-9-]+$")
    parent: str = "root-ca"
    years: int = 5
    alg: str = Field("ec-p384", pattern=r"^(ec-p256|ec-p384|rsa-3072|rsa-4096|ml-dsa-65|ml-dsa-87)$")


class BreakGlassIn(BaseModel):
    name: str = Field(pattern=r"^[a-z0-9-]+$", max_length=120)
    kind: str
    threshold: int = Field(1, ge=1, le=50)
    protects: str = Field("", max_length=255)
    owner: str | None = Field(None, max_length=120)
    description: str = Field("", max_length=2000)


class CustodianIn(BaseModel):
    holder: str = Field(min_length=1, max_length=120)
    email: str | None = Field(None, max_length=255)
    principal: str | None = Field(None, max_length=120)
    share_label: str = Field("", max_length=64)


class LeaversIn(BaseModel):
    holders: list[str] = Field(min_length=1, max_length=500)


class UnlockDrillIn(BaseModel):
    participants: list[str] = Field(min_length=1, max_length=50)
    outcome: str = Field(pattern=r"^(passed|failed)$")
    notes: str = Field("", max_length=4000)


class ProposalItem(BaseModel):
    kind: str
    params: dict
    reasoning: str = Field(min_length=1, max_length=4000)
    evidence: list[dict] = Field(min_length=1, max_length=20)


class ProposalsIn(BaseModel):
    proposals: list[ProposalItem] = Field(min_length=1, max_length=5)


class TriagePostIn(BaseModel):
    channel: str = Field(pattern=r"^(slack|jira|servicenow)$")


class EvidenceQueryIn(BaseModel):
    source: str
    filters: dict = Field(default_factory=dict)
    limit: int = Field(200, ge=1, le=1000)


class AskIn(BaseModel):
    question: str = Field(min_length=3, max_length=1000)


class CAOwnerIn(BaseModel):
    owner: str = Field(min_length=1, max_length=120)


class AdcsImportIn(BaseModel):
    """The document produced by Export-CertadilloAdcsTemplates."""

    document: dict


class AdcsJobCompleteIn(BaseModel):
    certificate_pem: str | None = None
    chain_pem: str | None = None
    error: str | None = None
    certificates: list[dict] | None = None  # inventory results


class AdcsInventoryIn(BaseModel):
    ca: str


# ------------------------------------------------------------------ serializers
def cert_json(c: Certificate, include_pem: bool = False) -> dict:
    now = datetime.now(timezone.utc)
    d = {
        "id": c.id,
        "serial": c.serial_hex,
        "common_name": c.common_name,
        "sans": c.sans,
        "issuer": c.issuer,
        "not_before": as_utc(c.not_before).isoformat(),
        "not_after": as_utc(c.not_after).isoformat(),
        "days_left": (as_utc(c.not_after) - now).days,
        "hours_left": int((as_utc(c.not_after) - now).total_seconds() // 3600),
        "key": f"{c.key_type}-{c.key_size}",
        "signature": c.sig_alg,
        "profile": c.profile,
        "status": c.status,
        "source": c.source,
        "protocol": c.protocol,
        "backend": c.backend,
        "location": c.location,
        "app_id": c.app_id,
        "fingerprint_sha256": c.fingerprint_sha256,
        "revocation_reason": c.revocation_reason,
        "replaced_by": c.replaced_by,
    }
    if include_pem:
        d["pem"] = c.pem
    return d


def issued_json(p: Platform, c: Certificate) -> dict:
    """Leaf plus intermediates (root excluded; clients get it out of band)."""
    out = cert_json(c, include_pem=True)
    if c.ca_id:
        chain = p.ca.served_chain(p.s.get(CertificateAuthority, c.ca_id))
        out["chain_pem"] = "".join(x.public_bytes(serialization.Encoding.PEM).decode() for x in chain)
    else:
        out["chain_pem"] = c.chain_pem or ""  # from the upstream CA
    return out


def gateway_job_json(j: AdcsJob) -> dict:
    return {
        "id": j.id, "type": j.job_type, "status": j.status,
        "app_id": j.app_id, "profile": j.profile,
        "adcs_ca": j.adcs_ca, "adcs_template": j.adcs_template,
        "csr_pem": j.csr_pem, "serial": j.serial_hex, "reason": j.reason,
        "certificate_id": j.certificate_id, "error": j.error,
        "created_at": as_utc(j.created_at).isoformat() if j.created_at else None,
        "claimed_by": j.claimed_by,
    }


def app_json(a: App) -> dict:
    return {
        "id": a.id, "name": a.name, "team_id": a.team_id, "environment": a.environment, "profile": a.profile,
        "allowed_domains": a.allowed_domains, "data_classification": a.data_classification, "status": a.status,
        "created_by": a.created_by, "created_at": as_utc(a.created_at).isoformat(), "options": a.options or {},
        "folder_id": a.folder_id,
    }


def approval_json(r: ApprovalRequest) -> dict:
    payload = {k: v for k, v in r.payload.items() if not k.endswith("_pem")}
    return {
        "id": r.id, "action": r.action, "payload": payload, "requested_by": r.requested_by, "status": r.status,
        "decided_by": r.decided_by, "comment": r.comment, "created_at": as_utc(r.created_at).isoformat(),
    }


# ------------------------------------------------------------------ background jobs
def run_housekeeping() -> dict:
    """Publish CRLs that are due, clean up protocol state, then evaluate alerts."""
    from certadillo.observability import tracing

    with tracing.span("certadillo.housekeeping"):
        return _run_housekeeping()


def _run_housekeeping() -> dict:
    rt = get_runtime()
    with rt.platform() as p:
        acme.housekeeping(p.s)
        cmp.housekeeping(p.s)
        now = datetime.now(timezone.utc)
        for ca in p.s.query(CertificateAuthority).filter_by(is_root=False).all():
            last = as_utc(ca.crl_last_generated)
            if last is None or now - last >= timedelta(hours=rt.settings.crl_interval_hours):
                p.ca.generate_crl(ca)
            if ca.ocsp_cert_pem:
                ocsp_cert = x509.load_pem_x509_certificate(ca.ocsp_cert_pem.encode())
                if ocsp_cert.not_valid_after_utc - now < timedelta(days=7):
                    p.ca.rotate_ocsp_signer(ca)
        try:
            from certadillo.ca import rollover

            rollover.tick(p)
            p.commit()
        except Exception:  # noqa: BLE001 - CRLs and alerts still run; the alert names the stuck CA
            log.exception("CA rollover step failed")
            p.s.rollback()
        try:
            from certadillo import selfdeps

            selfdeps.refresh_probes(p.s, rt.settings)
        except Exception:  # noqa: BLE001
            log.exception("self-dependency probes failed")
        from certadillo.audit.log import maybe_anchor

        maybe_anchor(p.s, rt.settings)
        from certadillo.discovery.sources import run_due
        from certadillo.provisioning.engine import renew_due

        try:
            run_due(p, rt.discovery_sources)
        except Exception:  # noqa: BLE001
            log.exception("discovery sources cycle failed")
            p.s.rollback()

        try:
            renew_due(p)
        except Exception:  # noqa: BLE001 - one bad target must not stop CRLs and alerts
            log.exception("push provisioning cycle failed")
            p.s.rollback()
        try:
            from certadillo.integrations import servicenow

            servicenow.flush_notes(p.s, rt.settings)
            p.commit()
        except Exception:  # noqa: BLE001
            log.exception("servicenow work notes failed")
            p.s.rollback()
        return reconcile(p.s, rt.settings, rt.policies, build_global_notifiers(rt.settings))


def run_audit_shipping() -> dict:
    rt = get_runtime()
    if not rt.settings.audit_ship:
        return {}
    from certadillo.audit.shipping import ship

    with rt.platform() as p:
        return ship(p.s, rt.settings)


def run_if_leader(task: str, interval: int, fn) -> bool:
    """Run fn only on the replica holding the lease for task (see leader.py).
    The lease lasts three intervals, so a crashed leader is replaced within
    three cycles. Returns whether this replica ran it."""
    from certadillo import leader
    from certadillo.observability.metrics import LEADER

    settings = get_runtime().settings
    held = leader.acquire(task, max(30, settings.leader_lease_cycles * interval))
    LEADER.labels(task=task).set(1 if held else 0)
    if held:
        fn()
    return held


async def _ship_loop(interval: int):
    while True:
        try:
            await asyncio.to_thread(run_if_leader, "audit-shipping", interval, run_audit_shipping)
        except Exception:  # noqa: BLE001
            log.exception("audit shipping failed")
        await asyncio.sleep(interval)


async def _loop(interval: int):
    while True:
        try:
            await asyncio.to_thread(run_if_leader, "housekeeping", interval, run_housekeeping)
        except Exception:  # noqa: BLE001
            log.exception("housekeeping failed")
        await asyncio.sleep(interval)


# ------------------------------------------------------------------ app factory
def create_app(settings: Settings | None = None, background: bool = True) -> FastAPI:
    from certadillo.ratelimit import LIMITER, parse

    configure_logging()
    rt = init_runtime(settings)
    LIMITER.reset()  # rate-limit buckets belong to this app instance
    from certadillo.observability import tracing

    log.info("tracing", extra={"tracing": tracing.configure(rt.settings)})
    for spec in [*rt.settings.rate_limits.values(), rt.settings.issuance_limit]:
        parse(spec)  # a malformed limit fails at start-up, not on the first request

    @asynccontextmanager
    async def lifespan(_app):
        settings = get_runtime().settings
        tasks = [asyncio.create_task(_loop(settings.alert_interval_seconds))] if background else []
        if background and settings.audit_ship:
            tasks.append(asyncio.create_task(_ship_loop(settings.audit_ship_interval)))
        yield
        for task in tasks:
            task.cancel()
        if background:
            from certadillo import leader

            for name in ("housekeeping", "audit-shipping"):
                try:
                    leader.release(name)  # a clean shutdown hands over at once
                except Exception:  # noqa: BLE001, S110 - the database may already be gone
                    pass

    app = FastAPI(title="Certadillo", version=__version__, lifespan=lifespan,
                  description="Open source PKI and certificate lifecycle platform")

    @app.middleware("http")
    async def observe(request: Request, call_next):
        from certadillo.observability import tracing

        if request.url.path in ("/metrics", "/healthz", "/readyz"):
            sp = contextlib.nullcontext()
        else:
            sp = tracing.server_span(request.method, request.url.path, request.headers)
        with sp as server:
            return await _observed(request, call_next, server)

    async def _observed(request: Request, call_next, server):

        rid = request.headers.get("x-request-id") or uuid.uuid4().hex[:16]
        token = request_id.set(rid)
        start = time.perf_counter()
        status = 500
        try:
            response = await call_next(request)
            status = response.status_code
            response.headers["X-Request-ID"] = rid
            if server is not None:
                # W3C Trace Context "traceresponse": the trace to look up for this request
                ctx = server.get_span_context()
                response.headers["traceresponse"] = f"00-{ctx.trace_id:032x}-{ctx.span_id:016x}-01"
            https = request.url.scheme == "https" or request.headers.get("x-forwarded-proto") == "https"
            security_headers.apply(request.url.path, response.headers, https)
            if request.url.path == "/" or request.url.path.startswith(("/static/", "/kb/")):
                # revalidate on every load (cheap with the ETag) so a deploy reaches open browsers
                response.headers.setdefault("Cache-Control", "no-cache")
            return response
        finally:
            route = request.scope.get("route")
            path = getattr(route, "path", "unmatched")
            if server is not None:
                server.update_name(f"{request.method} {path}")
                server.set_attributes({"http.route": path, "http.response.status_code": status,
                                       "certadillo.request_id": rid})
                if status >= 500:
                    from opentelemetry.trace import Status, StatusCode

                    server.set_status(Status(StatusCode.ERROR))
            HTTP_SECONDS.labels(request.method, path, str(status)).observe(time.perf_counter() - start)
            if path not in ("/metrics", "/healthz"):
                extra = {"method": request.method, "path": path, "status": status,
                         "ms": round((time.perf_counter() - start) * 1000, 1)}
                client = request.headers.get("x-certadillo-client")
                if client:  # e.g. "mcp/search_certificates": which tool of which client asked
                    extra["client"] = client[:120]
                log.info("request", extra=extra)
            request_id.reset(token)

    @app.exception_handler(RequestValidationError)
    async def _invalid(_r, e: RequestValidationError):
        """Keep FastAPI's `detail` list for API clients, and add one readable
        `message` for people (the console shows it as is)."""
        def say(err):
            field = ".".join(str(x) for x in err.get("loc", []) if x != "body") or "request"
            if err.get("type") == "string_pattern_mismatch" and field.endswith("name"):
                return f"{field}: use lowercase letters, digits and dashes, starting with a letter or digit (for example card-auth-api)"
            return f"{field}: {err.get('msg', 'invalid')}"
        errors = jsonable_encoder(e.errors())
        return JSONResponse({"error": "invalid_request", "message": "; ".join(say(x) for x in errors),
                             "detail": errors}, 422)

    @app.exception_handler(PolicyError)
    async def _policy(_r, e: PolicyError):
        body = {"error": "policy_violation", "violations": [{"rule": r, "message": m} for r, m in e.violations]}
        if getattr(e, "explanation", None):
            body["explanation"] = e.explanation
        return JSONResponse(body, 422)

    @app.exception_handler(Forbidden)
    async def _forbidden(_r, e):
        return JSONResponse({"error": "forbidden", "message": str(e)}, 403)

    @app.exception_handler(NotFound)
    async def _nf(_r, e):
        return JSONResponse({"error": "not_found", "message": str(e)}, 404)

    @app.exception_handler(LookupError)
    async def _lookup(_r, e):
        return JSONResponse({"error": "not_found", "message": str(e)}, 404)

    from certadillo.ratelimit import RateLimited

    @app.exception_handler(RateLimited)
    async def _limited(_r, e: RateLimited):
        return JSONResponse({"error": "rate_limited", "message": str(e)}, 429,
                            headers={"Retry-After": str(e.retry_after)})

    from certadillo.ca.authority import CAUnusable

    @app.exception_handler(CAUnusable)
    async def _ca_unusable(_r, e: CAUnusable):
        return JSONResponse({"error": "ca_unavailable", "message": str(e)}, 503)

    from certadillo.egress import EgressDenied

    @app.exception_handler(EgressDenied)
    async def _egress(_r, e: EgressDenied):
        return JSONResponse({"error": "egress_denied", "message": str(e)}, 502)

    @app.exception_handler(ValueError)
    async def _value(_r, e):
        return JSONResponse({"error": "bad_request", "message": str(e)}, 400)

    # ---------------------------------------------------------- health, metrics
    @app.get("/healthz", include_in_schema=False)
    def healthz():
        return {"status": "ok", "version": __version__}

    @app.get("/readyz", include_in_schema=False)
    def readyz(p: Platform = Depends(platform)):
        p.ca.default_issuing()
        return {"status": "ready"}

    @app.get("/metrics", include_in_schema=False)
    def metrics():
        return Response(generate_latest(), media_type=CONTENT_TYPE_LATEST)

    # ---------------------------------------------------------- console single sign-on
    from certadillo.auth import sso as sso_mod

    def _cookie_secure() -> bool:
        return get_runtime().settings.base_url.startswith("https://")

    @app.get("/auth/config", include_in_schema=False)
    def sso_config():
        s = get_runtime().settings
        return {"sso": sso_mod.enabled(s), "login_url": "/auth/login" if sso_mod.enabled(s) else None,
                "provider": (s.oidc_provider or "oidc") if sso_mod.enabled(s) else None}

    @app.get("/auth/login", include_in_schema=False)
    def sso_login():
        s = get_runtime().settings
        if not sso_mod.enabled(s):
            raise NotFound("single sign-on is not configured (CERTADILLO_SSO_CLIENT_ID and the OIDC settings)")
        url, tx = sso_mod.login_redirect(s)
        resp = RedirectResponse(url, status_code=302)
        resp.set_cookie(sso_mod.TX_COOKIE, tx, max_age=sso_mod.TX_SECONDS, path="/auth", httponly=True,
                        secure=_cookie_secure(), samesite="lax")  # lax: the IdP sends the browser back cross-site
        return resp

    @app.get("/auth/callback", include_in_schema=False)
    def sso_callback(request: Request, code: str = "", state: str = "", error: str = "",
                     p: Platform = Depends(platform)):
        s = p.settings
        if error:
            return PlainTextResponse(f"Sign-in was not completed: {error[:200]}", 400)
        try:
            subject, role = sso_mod.complete(s, code, state, request.cookies.get(sso_mod.TX_COOKIE))
        except sso_mod.SsoError as exc:
            p.note_auth_failure("sso", str(exc))
            p.commit()
            return PlainTextResponse(f"Sign-in failed: {exc}", 403)
        token = sso_mod.create_session(p.s, s, subject, role)
        record(p.s, f"idp:{subject}", "console.login", f"idp:{subject}", {"role": role, "via": "sso"})
        p.commit()
        resp = RedirectResponse("/", status_code=302)
        resp.delete_cookie(sso_mod.TX_COOKIE, path="/auth")
        resp.set_cookie(sso_mod.SESSION_COOKIE, token, max_age=s.sso_session_hours * 3600, path="/", httponly=True,
                        secure=_cookie_secure(), samesite="strict")
        return resp

    @app.post("/auth/logout", include_in_schema=False)
    def sso_logout(request: Request, p: Platform = Depends(platform)):
        if request.headers.get(sso_mod.CSRF_HEADER) != "1":
            raise Forbidden("logout needs the X-Certadillo-CSRF header")
        row = sso_mod.end_session(p.s, request.cookies.get(sso_mod.SESSION_COOKIE))
        if row is not None:
            record(p.s, f"idp:{row.subject}", "console.logout", f"idp:{row.subject}", {})
        p.commit()
        resp = JSONResponse({"logged_out": row is not None})
        resp.delete_cookie(sso_mod.SESSION_COOKIE, path="/")
        return resp

    # ---------------------------------------------------------- identity
    @app.get("/api/v1/me", tags=["identity"])
    def me(who: Actor = Depends(actor)):
        return {"name": who.name, "role": who.role, "app_id": who.app_id, "via": who.via or "credential"}

    @app.post("/api/v1/principals", status_code=201, tags=["identity"])
    def create_principal(body: PrincipalIn, p: Platform = Depends(platform), who: Actor = Depends(actor)):
        key = p.create_principal(who, body.name, body.role)
        p.commit()
        return {"name": body.name, "role": body.role, "api_key": key, "note": "shown once; store it in your vault"}

    @app.post("/api/v1/principals/{name}/deactivate", tags=["identity"])
    def deactivate_principal(name: str, p: Platform = Depends(platform), who: Actor = Depends(actor)):
        p.deactivate_principal(who, name)
        p.commit()
        return {"name": name, "active": False}

    # ---------------------------------------------------------- onboarding
    @app.get("/api/v1/profiles", tags=["onboarding"])
    def profiles(p: Platform = Depends(platform)):
        return {k: {"description": v.get("description", ""), "max_validity_days": v.get("max_validity_days"),
                    "max_validity_hours": v.get("max_validity_hours"), "dual_control": bool(v.get("dual_control"))}
                for k, v in p.policies["profiles"].items()}

    @app.post("/api/v1/teams", status_code=201, tags=["onboarding"])
    def create_team(body: TeamIn, p: Platform = Depends(platform), who: Actor = Depends(actor)):
        t = p.create_team(who, **body.model_dump())
        p.commit()
        return {"id": t.id, "name": t.name}

    @app.get("/api/v1/teams", tags=["onboarding"])
    def list_teams(p: Platform = Depends(platform), who: Actor = Depends(actor)):
        who.require("admin", "operator", "approver", "auditor")
        return [{"id": t.id, "name": t.name, "contact_email": t.contact_email, "chat_channel": t.chat_channel,
                 "cost_center": t.cost_center, "apps": len(t.apps)} for t in p.s.query(Team).order_by(Team.name)]

    @app.post("/api/v1/apps", status_code=201, tags=["onboarding"])
    def create_app_(body: AppIn, p: Platform = Depends(platform), who: Actor = Depends(actor)):
        a, approval = p.onboard_app(who, **body.model_dump())
        p.commit()
        out = app_json(a)
        if approval:
            out["approval_id"] = approval.id
        return out

    @app.get("/api/v1/apps", tags=["onboarding"])
    def list_apps(p: Platform = Depends(platform), who: Actor = Depends(actor)):
        who.require("admin", "operator", "approver", "auditor")
        return [app_json(a) for a in p.s.query(App).order_by(App.name)]

    @app.get("/api/v1/apps/{app_id}", tags=["onboarding"])
    def get_app(app_id: int, p: Platform = Depends(platform), who: Actor = Depends(actor)):
        a = p.s.get(App, app_id)
        if a is None or (who.role == "app" and who.app_id != app_id):
            raise NotFound("app not found")
        return app_json(a)

    @app.post("/api/v1/apps/{app_id}/credentials", status_code=201, tags=["onboarding"])
    def app_credentials(app_id: int, p: Platform = Depends(platform), who: Actor = Depends(actor)):
        key = p.mint_app_credential(who, app_id)
        p.commit()
        return {"api_key": key, "note": "shown once; use it as X-API-Key, Bearer token, or EST Basic password"}

    @app.post("/api/v1/apps/{app_id}/acme-eab", status_code=201, tags=["onboarding"])
    def app_eab(app_id: int, request: Request, p: Platform = Depends(platform), who: Actor = Depends(actor)):
        cred = p.mint_acme_eab(who, app_id)
        p.commit()
        server = str(request.base_url).rstrip("/") + "/acme/directory"
        cred["example"] = (f"certbot certonly --server {server} --eab-kid={cred['kid']} "
                           f"--eab-hmac-key={cred['hmac_key']} -d <name>")
        return cred

    @app.post("/api/v1/apps/{app_id}/scep-challenge", status_code=201, tags=["onboarding"])
    def app_scep_challenge(app_id: int, request: Request, ttl_minutes: int = Query(60, ge=5, le=1440),
                           p: Platform = Depends(platform), who: Actor = Depends(actor)):
        out = p.mint_scep_challenge(who, app_id, ttl_minutes)
        p.commit()
        out["server_url"] = str(request.base_url).rstrip("/") + "/scep"
        return out

    @app.put("/api/v1/apps/{app_id}/options", tags=["onboarding"])
    def set_app_options(app_id: int, body: AppOptionsIn, p: Platform = Depends(platform), who: Actor = Depends(actor)):
        """Protocol settings per app. scep_validation: "challenge" (one-time challenges
        from this platform) or "webhook" (challenges issued by an MDM such as Intune,
        checked by CERTADILLO_SCEP_VALIDATION_URL)."""
        from certadillo.audit.log import record

        who.require("admin", "operator")
        a = p.s.get(App, app_id)
        if a is None:
            raise NotFound("app not found")
        opts = dict(a.options or {})
        opts.update({k: v for k, v in body.model_dump().items() if v is not None})
        a.options = opts
        record(p.s, who.name, "app.options", a.name, opts)
        p.commit()
        return app_json(a)

    @app.post("/api/v1/apps/{app_id}/est-trust-anchors", status_code=201, tags=["onboarding"])
    def add_trust_anchor(app_id: int, body: TrustAnchorIn, p: Platform = Depends(platform), who: Actor = Depends(actor)):
        """Let devices with a manufacturer (IDevID) certificate from this CA enroll into the app over EST.
        For production apps this needs a second person."""
        out = p.add_est_trust_anchor(who, app_id, body.name, body.cert_pem)
        p.commit()
        if isinstance(out, ApprovalRequest):
            return JSONResponse({"status": "pending_approval", "approval_id": out.id}, 202)
        return out

    @app.get("/api/v1/apps/{app_id}/est-trust-anchors", tags=["onboarding"])
    def list_trust_anchors(app_id: int, p: Platform = Depends(platform), who: Actor = Depends(actor)):
        from certadillo.db import EstTrustAnchor

        who.require("admin", "operator", "approver", "auditor")
        return [{"id": t.id, "name": t.name, "subject": x509.load_pem_x509_certificate(t.cert_pem.encode()).subject.rfc4514_string(),
                 "created_by": t.created_by, "created_at": as_utc(t.created_at).isoformat()}
                for t in p.s.query(EstTrustAnchor).filter_by(app_id=app_id)]

    @app.post("/api/v1/apps/{app_id}/cmp-secret", status_code=201, tags=["onboarding"])
    def app_cmp_secret(app_id: int, request: Request, ttl_minutes: int = Query(60, ge=5, le=1440),
                       p: Platform = Depends(platform), who: Actor = Depends(actor)):
        """One-time reference and shared secret for a device's first CMP enrollment (MAC protection)."""
        out = p.mint_cmp_secret(who, app_id, ttl_minutes)
        p.commit()
        host = request.base_url.netloc
        out["server"] = f"{host}/.well-known/cmp"
        out["example"] = (f"openssl cmp -cmd ir -server {host} -path .well-known/cmp -ref {out['reference']} "
                          f"-secret pass:{out['secret']} -newkey device.key -subject /CN=<name> -sans <name> "
                          "-certout device.crt -cacertsout root.pem -implicit_confirm")
        return out

    @app.get("/api/v1/approvals", tags=["governance"])
    def list_approvals(status: str | None = None, p: Platform = Depends(platform), who: Actor = Depends(actor)):
        who.require("admin", "operator", "approver", "auditor", "app")
        q = p.s.query(ApprovalRequest)
        if status:
            q = q.filter_by(status=status)
        rows = q.order_by(ApprovalRequest.id.desc()).all()
        if who.role == "app":  # an app sees only requests about itself
            rows = [r for r in rows if r.payload.get("app_id") == who.app_id]
        return [approval_json(r) for r in rows]

    @app.post("/api/v1/approvals/{approval_id}/approve", tags=["governance"])
    def approve(approval_id: int, body: DecisionIn | None = None, p: Platform = Depends(platform),
                who: Actor = Depends(actor)):
        r = p.decide(who, approval_id, True, body.comment if body else None)
        p.commit()
        _flush_servicenow(p)
        return approval_json(r)

    @app.post("/api/v1/approvals/{approval_id}/reject", tags=["governance"])
    def reject(approval_id: int, body: DecisionIn | None = None, p: Platform = Depends(platform),
               who: Actor = Depends(actor)):
        r = p.decide(who, approval_id, False, body.comment if body else None)
        p.commit()
        _flush_servicenow(p)
        return approval_json(r)

    # ---------------------------------------------------------- ServiceNow catalog item
    def _flush_servicenow(p: Platform) -> None:
        """Send queued RITM work notes now; housekeeping retries whatever fails."""
        from certadillo.integrations import servicenow

        try:
            servicenow.flush_notes(p.s, p.settings)
            p.commit()
        except Exception:  # noqa: BLE001 - never fail the caller's request over a work note
            log.exception("servicenow work notes")
            p.s.rollback()

    @app.post("/api/v1/integrations/servicenow/onboarding", tags=["onboarding"])
    def servicenow_onboarding(body: ServiceNowOnboardingIn, p: Platform = Depends(platform),
                              who: Actor = Depends(actor)):
        """Called by the ServiceNow flow when a catalog request is approved there."""
        from certadillo.integrations import servicenow

        row, app_row, _ = servicenow.submit(p, who, body.model_dump())
        p.commit()
        _flush_servicenow(p)
        return {**servicenow.request_json(row), "app": app_json(app_row)}

    @app.get("/api/v1/integrations/servicenow/requests", tags=["onboarding"])
    def servicenow_requests(p: Platform = Depends(platform), who: Actor = Depends(actor)):
        from certadillo.db import ServiceNowRequest
        from certadillo.integrations import servicenow

        who.require("admin", "operator", "approver", "auditor")
        rows = p.s.query(ServiceNowRequest).order_by(ServiceNowRequest.created_at.desc()).all()
        return [servicenow.request_json(r) for r in rows]

    # ---------------------------------------------------------- certificates
    @app.post("/api/v1/certificates", tags=["certificates"])
    def request_cert(body: CertRequestIn, p: Platform = Depends(platform), who: Actor = Depends(actor)):
        app_id = body.app_id or who.app_id
        if app_id is None:
            raise ValueError("app_id is required")
        result = p.request_certificate(who, app_id, body.csr_pem, body.profile, body.validity_days,
                                       body.validity_hours, protocol="rest")
        p.commit()
        if isinstance(result, ApprovalRequest):
            return JSONResponse({"status": "pending_approval", "approval_id": result.id}, 202)
        if isinstance(result, AdcsJob):
            return JSONResponse({"status": "gateway_queued", "job_id": result.id,
                                 "poll": f"/api/v1/adcs/gateway/jobs/{result.id}"}, 202)
        return JSONResponse(issued_json(p, result), 201)

    @app.get("/api/v1/certificates", tags=["certificates"])
    def list_certs(status: str | None = None, source: str | None = None, app_id: int | None = None,
                   expiring_within_days: int | None = None, renewal_due: bool = False,
                   limit: int = Query(500, le=5000),
                   p: Platform = Depends(platform), who: Actor = Depends(actor)):
        who.require("admin", "operator", "approver", "auditor", "app")
        q = p.s.query(Certificate)
        if who.role == "app":
            q = q.filter_by(app_id=who.app_id)
        if status:
            q = q.filter_by(status=status)
        if source:
            q = q.filter_by(source=source)
        if app_id:
            q = q.filter_by(app_id=app_id)
        if expiring_within_days is not None:
            q = q.filter(Certificate.not_after <= datetime.now(timezone.utc) + timedelta(days=expiring_within_days))
        rows = q.order_by(Certificate.not_after).limit(limit).all()
        if renewal_due:
            from certadillo.alerting.evaluator import expiry_state

            rows = [c for c in rows if expiry_state(c.not_before, c.not_after, p.settings)]
        return [cert_json(c) for c in rows]

    @app.get("/api/v1/certificates/{cert_id}", tags=["certificates"])
    def get_cert(cert_id: int, p: Platform = Depends(platform), who: Actor = Depends(actor)):
        who.require("admin", "operator", "approver", "auditor", "app")
        c = p.s.get(Certificate, cert_id)
        if c is None or (who.role == "app" and c.app_id != who.app_id):
            raise NotFound("certificate not found")
        return issued_json(p, c)  # with chain_pem: Certadillo's intermediates, or the upstream CA's chain

    @app.post("/api/v1/policy/check", tags=["policy"])
    def policy_check(body: PolicyCheckIn, p: Platform = Depends(platform), who: Actor = Depends(actor)):
        """Run the policy on a CSR for an app without issuing anything: allowed or
        not, every violation, and what would be issued. Records nothing."""
        return p.check_request(who, body.app_id, body.csr_pem, body.profile, body.days, body.hours)

    @app.post("/api/v1/certificates/{cert_id}/renew", tags=["certificates"])
    def renew(cert_id: int, body: RenewIn, p: Platform = Depends(platform), who: Actor = Depends(actor)):
        result = p.renew(who, cert_id, body.csr_pem)
        p.commit()
        if isinstance(result, ApprovalRequest):
            return JSONResponse({"status": "pending_approval", "approval_id": result.id}, 202)
        if isinstance(result, AdcsJob):
            return JSONResponse({"status": "gateway_queued", "job_id": result.id,
                                 "poll": f"/api/v1/adcs/gateway/jobs/{result.id}"}, 202)
        return JSONResponse(issued_json(p, result), 201)

    @app.post("/api/v1/certificates/{cert_id}/revoke", tags=["certificates"])
    def revoke(cert_id: int, body: RevokeIn, p: Platform = Depends(platform), who: Actor = Depends(actor)):
        row = p.revoke(who, cert_id, body.reason, body.change_ref)
        p.commit()
        return cert_json(row)

    @app.post("/api/v1/certificates/{cert_id}/assign", tags=["inventory"])
    def assign(cert_id: int, body: AssignIn, p: Platform = Depends(platform), who: Actor = Depends(actor)):
        from certadillo.audit.log import record

        who.require("admin", "operator")
        c = p.s.get(Certificate, cert_id)
        if c is None or p.s.get(App, body.app_id) is None:
            raise NotFound("certificate or app not found")
        c.app_id = body.app_id
        record(p.s, who.name, "certificate.assign", c.serial_hex, {"app_id": body.app_id})
        p.commit()
        return cert_json(c)

    @app.get("/api/v1/certificates/{cert_id}/renewal-info", tags=["certificates"])
    def cert_renewal_info(cert_id: int, p: Platform = Depends(platform), who: Actor = Depends(actor)):
        """The ARI window for any certificate issued here, for clients that do not speak ACME."""
        from certadillo.enrollment import ari

        c = p.s.get(Certificate, cert_id)
        if c is None or c.source != "issued" or (who.role == "app" and c.app_id != who.app_id):
            raise NotFound("certificate not found")
        start, end, why = ari.suggested_window(p.s, c)
        return {"cert_id": ari.cert_id(x509.load_pem_x509_certificate(c.pem.encode())),
                "suggested_window": {"start": start.isoformat(), "end": end.isoformat()},
                "explanation_url": why, "renew_now": datetime.now(timezone.utc) >= start}

    # ---------------------------------------------------------- renewal campaigns (ARI)
    @app.post("/api/v1/renewal-campaigns", status_code=201, tags=["renewal campaigns"])
    def create_campaign(body: CampaignIn, p: Platform = Depends(platform), who: Actor = Depends(actor)):
        from certadillo.enrollment import ari

        camp = p.create_campaign(who, **body.model_dump())
        p.commit()
        out = ari.campaign_status(p.s, camp)
        out["warnings"] = ari.campaign_warnings(body.renew_within_hours, p.settings.ari_retry_after_seconds)
        return out

    @app.get("/api/v1/renewal-campaigns", tags=["renewal campaigns"])
    def list_campaigns(p: Platform = Depends(platform), who: Actor = Depends(actor)):
        from certadillo.db import RenewalCampaign
        from certadillo.enrollment import ari

        who.require("admin", "operator", "approver", "auditor")
        out = []
        for camp in p.s.query(RenewalCampaign).order_by(RenewalCampaign.id.desc()).all():
            st = ari.campaign_status(p.s, camp)
            st.pop("certificates")
            out.append(st)
        return out

    @app.get("/api/v1/renewal-campaigns/{campaign_id}", tags=["renewal campaigns"])
    def get_campaign(campaign_id: int, p: Platform = Depends(platform), who: Actor = Depends(actor)):
        from certadillo.db import RenewalCampaign
        from certadillo.enrollment import ari

        who.require("admin", "operator", "approver", "auditor")
        camp = p.s.get(RenewalCampaign, campaign_id)
        if camp is None:
            raise NotFound("campaign not found")
        return ari.campaign_status(p.s, camp)

    @app.post("/api/v1/renewal-campaigns/{campaign_id}/revoke-replaced", tags=["renewal campaigns"])
    def campaign_revoke_replaced(campaign_id: int, body: ChangeRefIn, p: Platform = Depends(platform),
                                 who: Actor = Depends(actor)):
        n = p.campaign_revoke(who, campaign_id, "replaced", body.change_ref)
        p.commit()
        return {"revoked": n}

    @app.post("/api/v1/renewal-campaigns/{campaign_id}/revoke-remaining", status_code=202, tags=["renewal campaigns"])
    def campaign_revoke_remaining(campaign_id: int, body: ChangeRefIn, p: Platform = Depends(platform),
                                  who: Actor = Depends(actor)):
        req = p.campaign_revoke(who, campaign_id, "remaining", body.change_ref)
        p.commit()
        return {"status": "pending_approval", "approval_id": req.id}

    # ---------------------------------------------------------- crypto-agility drills
    @app.post("/api/v1/agility-drills", status_code=201, tags=["renewal campaigns"])
    def start_drill(body: DrillIn, p: Platform = Depends(platform), who: Actor = Depends(actor)):
        """Move every active certificate of the source CAs (default: all other
        issuing CAs) to target_ca through an ARI campaign, and time it."""
        from certadillo.ca import agility
        from certadillo.enrollment import ari

        drill = p.start_drill(who, **body.model_dump())
        p.commit()
        out = agility.status(p, drill)
        out["warnings"] = ari.campaign_warnings(body.renew_within_hours, p.settings.ari_retry_after_seconds)
        return out

    @app.get("/api/v1/agility-drills", tags=["renewal campaigns"])
    def list_drills(p: Platform = Depends(platform), who: Actor = Depends(actor)):
        from certadillo.ca import agility
        from certadillo.db import AgilityDrill

        who.require("admin", "operator", "approver", "auditor")
        out = []
        for d in p.s.query(AgilityDrill).order_by(AgilityDrill.id.desc()).all():
            st = agility.status(p, d)
            st.pop("certificates")
            out.append(st)
        return out

    @app.get("/api/v1/agility-drills/{drill_id}", tags=["renewal campaigns"])
    def get_drill(drill_id: int, p: Platform = Depends(platform), who: Actor = Depends(actor)):
        from certadillo.ca import agility
        from certadillo.db import AgilityDrill

        who.require("admin", "operator", "approver", "auditor")
        drill = p.s.get(AgilityDrill, drill_id)
        if drill is None:
            raise NotFound("drill not found")
        return agility.status(p, drill)

    @app.post("/api/v1/agility-drills/{drill_id}/close", tags=["renewal campaigns"])
    def close_drill(drill_id: int, p: Platform = Depends(platform), who: Actor = Depends(actor)):
        out = p.close_drill(who, drill_id)
        p.commit()
        return out

    @app.post("/api/v1/renewal-campaigns/{campaign_id}/close", tags=["renewal campaigns"])
    def close_campaign(campaign_id: int, p: Platform = Depends(platform), who: Actor = Depends(actor)):
        from certadillo.audit.log import record
        from certadillo.db import RenewalCampaign
        from certadillo.enrollment import ari

        who.require("admin", "operator")
        camp = p.s.get(RenewalCampaign, campaign_id)
        if camp is None:
            raise NotFound("campaign not found")
        camp.status = "closed"
        record(p.s, who.name, "renewal_campaign.close", f"campaign:{camp.id}", {})
        p.commit()
        return ari.campaign_status(p.s, camp)

    # ---------------------------------------------------------- AD CS audit
    @app.post("/api/v1/adcs/audit/import", tags=["adcs"])
    def adcs_import(body: AdcsImportIn, p: Platform = Depends(platform), who: Actor = Depends(actor)):
        """Audit templates exported by Export-CertadilloAdcsTemplates (read-only)."""
        from certadillo.adcs.audit import audit_from_json

        who.require("admin", "operator")
        run_id, findings = audit_from_json(p.s, body.document, who.name)
        p.commit()
        by_sev: dict[str, int] = {}
        for f in findings:
            by_sev[f["severity"]] = by_sev.get(f["severity"], 0) + 1
        return {"run_id": run_id, "findings": findings, "counts": by_sev}

    @app.post("/api/v1/adcs/audit/ldap", tags=["adcs"])
    def adcs_ldap(p: Platform = Depends(platform), who: Actor = Depends(actor)):
        """Audit the live directory over LDAP using the configured CERTADILLO_ADCS_LDAP_* settings."""
        from certadillo.adcs.audit import audit_from_ldap
        from certadillo.adcs.collector import LdapCollector

        who.require("admin", "operator")
        s = p.settings
        if not (s.adcs_ldap_url and s.adcs_ldap_user and s.adcs_ldap_base):
            raise PolicyError("set CERTADILLO_ADCS_LDAP_URL, _USER, _PASSWORD and _BASE first")
        collector = LdapCollector(s.adcs_ldap_url, s.adcs_ldap_user, s.adcs_ldap_password or "", s.adcs_ldap_base)
        run_id, findings = audit_from_ldap(p.s, collector, who.name)
        p.commit()
        return {"run_id": run_id, "findings": findings}

    @app.get("/api/v1/adcs/findings", tags=["adcs"])
    def adcs_findings(p: Platform = Depends(platform), who: Actor = Depends(actor)):
        """The findings of the most recent AD CS audit run."""
        from certadillo.adcs.audit import latest_run
        from certadillo.adcs.analyzer import ESC_TITLES

        who.require("admin", "operator", "approver", "auditor")
        run_id, rows = latest_run(p.s)
        return {
            "run_id": run_id,
            "esc_catalogue": ESC_TITLES,
            "findings": [
                {"object_type": r.object_type, "object_name": r.object_name, "esc": r.esc,
                 "severity": r.severity, "title": r.title, "detail": r.detail,
                 "principals": r.principals, "remark": r.remark, "source": r.source}
                for r in rows
            ],
        }

    # ---------------------------------------------------------- AD CS gateway
    @app.post("/api/v1/adcs/gateway/jobs/claim", tags=["adcs"])
    def gateway_claim(limit: int = Query(10, ge=1, le=100), p: Platform = Depends(platform),
                      who: Actor = Depends(actor)):
        """A gateway worker claims pending jobs to submit to a Microsoft CA."""
        jobs = p.gateway_claim(who, limit)
        p.commit()
        return {"jobs": [gateway_job_json(j) for j in jobs]}

    @app.post("/api/v1/adcs/gateway/jobs/{job_id}/complete", tags=["adcs"])
    def gateway_complete(job_id: int, body: AdcsJobCompleteIn, p: Platform = Depends(platform),
                         who: Actor = Depends(actor)):
        job = p.gateway_complete(who, job_id, certificate_pem=body.certificate_pem, chain_pem=body.chain_pem,
                                 error=body.error, certificates=body.certificates)
        p.commit()
        return gateway_job_json(job)

    @app.get("/api/v1/adcs/gateway/jobs/{job_id}", tags=["adcs"])
    def gateway_job(job_id: int, p: Platform = Depends(platform), who: Actor = Depends(actor)):
        """The requester (or a gateway) polls a job."""
        job = p.s.get(AdcsJob, job_id)
        if job is None:
            raise NotFound("job not found")
        if who.role == "app" and job.app_id != who.app_id:
            raise NotFound("job not found")
        out = gateway_job_json(job)
        if job.certificate_id:
            out["certificate"] = cert_json(p.s.get(Certificate, job.certificate_id), include_pem=True)
        return out

    @app.get("/api/v1/adcs/gateway/jobs", tags=["adcs"])
    def gateway_jobs(status: str | None = None, p: Platform = Depends(platform), who: Actor = Depends(actor)):
        who.require("admin", "operator", "gateway", "auditor")
        q = p.s.query(AdcsJob)
        if status:
            q = q.filter_by(status=status)
        return [gateway_job_json(j) for j in q.order_by(AdcsJob.id.desc()).limit(500).all()]

    @app.post("/api/v1/adcs/inventory", status_code=202, tags=["adcs"])
    def adcs_inventory(body: AdcsInventoryIn, p: Platform = Depends(platform), who: Actor = Depends(actor)):
        job = p.request_inventory(who, body.ca)
        p.commit()
        return {"job_id": job.id}

    # ---------------------------------------------------------- SSH
    @app.get("/api/v1/ssh/ca", tags=["ssh"], response_class=PlainTextResponse)
    def ssh_ca(p: Platform = Depends(platform)):
        return p.ssh.public_key_line() + "\n"

    @app.post("/api/v1/ssh/certificates", status_code=201, tags=["ssh"])
    def ssh_issue(body: SSHIn, p: Platform = Depends(platform), who: Actor = Depends(actor)):
        row = p.issue_ssh(who, body.public_key, body.cert_type, body.principals, body.key_id,
                          body.validity_hours, body.validity_days, body.source_address)
        p.commit()
        return {"id": row.id, "serial": row.serial, "valid_before": as_utc(row.valid_before).isoformat(),
                "certificate": row.cert_text}

    # ---------------------------------------------------------- discovery / inventory
    @app.post("/api/v1/discovery/scan", tags=["inventory"])
    def discovery(body: ScanIn, p: Platform = Depends(platform), who: Actor = Depends(actor)):
        who.require("admin", "operator")
        out = []
        for r in scan(body.targets, timeout=body.timeout):
            if r.cert is None:
                out.append({"target": r.target, "error": r.error})
                continue
            row, findings, new = p.ingest(who.name, r.cert, "discovered", r.target)
            out.append({"target": r.target, "certificate_id": row.id, "new": new, "common_name": row.common_name,
                        "not_after": as_utc(row.not_after).isoformat(),
                        "findings": [{"rule": a, "message": b} for a, b in findings]})
        p.commit()
        return out

    @app.post("/api/v1/inventory/import", tags=["inventory"])
    def import_pem(body: ImportIn, p: Platform = Depends(platform), who: Actor = Depends(actor)):
        who.require("admin", "operator")
        out = []
        for cert in parse_pem_bundle(body.pem):
            row, findings, new = p.ingest(who.name, cert, "imported", body.location, body.app_id)
            out.append({"certificate_id": row.id, "new": new, "findings": [f[0] for f in findings]})
        p.commit()
        return out

    # ---------------------------------------------------------- CA admin
    @app.get("/api/v1/cas", tags=["ca"])
    def list_cas(p: Platform = Depends(platform), who: Actor = Depends(actor)):
        who.require("admin", "operator", "approver", "auditor")
        out = []
        for ca in p.s.query(CertificateAuthority).all():
            c = x509.load_pem_x509_certificate(ca.cert_pem.encode())
            out.append({"name": ca.name, "subject": ca.subject, "root": ca.is_root, "signer": ca.signer_type,
                        "not_after": c.not_valid_after_utc.isoformat(), "crl_number": ca.crl_number,
                        "owner": ca.owner, "standby": ca.standby, "successor_of": ca.successor_of,
                        "cross_signed": bool(ca.cross_cert_pem), "reverse_link": bool(ca.link_cert_pem)})
        return out

    @app.get("/api/v1/cas/rollover", tags=["ca"])
    def ca_rollover(p: Platform = Depends(platform), who: Actor = Depends(actor)):
        """Each issuing CA's rollover: when its successor is asked for, when it takes over, and who acts."""
        who.require("admin", "operator", "approver", "auditor")
        from certadillo.ca import rollover

        plans = rollover.plans(p.s, p.settings, p.policies)
        by = {pl.ca: pl for pl in plans}
        out = []
        for pl in plans:
            d = pl.as_dict()
            d["responsibility"] = rollover.responsibility(p.s, p.settings, p.policies, p.ca.get(pl.ca), by)
            out.append(d)
        return out

    # ---------------------------------------------------------- break-glass custodians
    @app.get("/api/v1/break-glass", tags=["break-glass"])
    def break_glass_list(p: Platform = Depends(platform), who: Actor = Depends(actor)):
        """Each break-glass secret: who holds it, whether the quorum holds, and its last drill. Never the secret."""
        who.require("admin", "approver", "auditor")
        from certadillo import breakglass

        return [st.as_dict() for st in breakglass.states(p.s)]

    @app.post("/api/v1/break-glass", status_code=201, tags=["break-glass"])
    def break_glass_add(body: BreakGlassIn, p: Platform = Depends(platform), who: Actor = Depends(actor)):
        who.require("admin")
        from certadillo import breakglass

        s = breakglass.add_secret(p.s, who.name, **body.model_dump())
        p.commit()
        return breakglass.state(p.s, s).as_dict()

    @app.post("/api/v1/break-glass/{name}/custodians", status_code=201, tags=["break-glass"])
    def custodian_add(name: str, body: CustodianIn, p: Platform = Depends(platform), who: Actor = Depends(actor)):
        who.require("admin")
        from certadillo import breakglass

        c = breakglass.add_custodian(p.s, who.name, name, **body.model_dump())
        p.commit()
        return {"id": c.id, "holder": c.holder, "secret": name}

    @app.delete("/api/v1/break-glass/{name}/custodians/{custodian_id}", tags=["break-glass"])
    def custodian_remove(name: str, custodian_id: int, reason: str = "", p: Platform = Depends(platform),
                         who: Actor = Depends(actor)):
        """Take a holder off the register, after the secret has been re-split without them."""
        who.require("admin")
        from certadillo import breakglass

        breakglass.remove_custodian(p.s, who.name, name, custodian_id, reason)
        p.commit()
        return {"removed": custodian_id, "secret": name}

    @app.post("/api/v1/custodians/leavers", tags=["break-glass"])
    def custodian_leavers(body: LeaversIn, p: Platform = Depends(platform), who: Actor = Depends(actor)):
        """For the IdP or HR leaver workflow: names, emails or logins of people who left.
        Returns the break-glass shares they held (often none)."""
        who.require("admin")
        from certadillo import breakglass

        hits = breakglass.mark_leavers(p.s, who.name, body.holders)
        p.commit()
        return {"marked": hits}

    @app.post("/api/v1/break-glass/{name}/drills", status_code=201, tags=["break-glass"])
    def unlock_drill(name: str, body: UnlockDrillIn, p: Platform = Depends(platform), who: Actor = Depends(actor)):
        """Record an emergency-unlock drill. A passed drill needs the quorum of different current holders."""
        who.require("admin", "approver")
        from certadillo import breakglass

        d = breakglass.record_drill(p.s, who.name, name, body.participants, body.outcome, body.notes)
        p.commit()
        return {"id": d.id, "secret": name, "outcome": d.outcome, "held_at": as_utc(d.held_at).isoformat()}

    @app.get("/api/v1/certificates/{cert_id}/owner-candidates", tags=["inventory"])
    def owner_candidates(cert_id: int, dns: bool = False, cmdb: bool = False, p: Platform = Depends(platform),
                         who: Actor = Depends(actor)):
        """Who an unmanaged certificate probably belongs to, with the evidence. Changes nothing."""
        who.require("admin", "operator", "approver", "auditor")
        from certadillo import ownerfinder

        c = p.s.get(Certificate, cert_id)
        if c is None:
            raise LookupError("certificate not found")
        return ownerfinder.candidates(p.s, p.settings, c, dns=dns, cmdb=cmdb)

    # ---------------------------------------------------------- AI assistant proposals
    @app.post("/api/v1/proposals", status_code=201, tags=["assistant"])
    def make_proposals(body: ProposalsIn, request: Request, p: Platform = Depends(platform),
                       who: Actor = Depends(actor)):
        """An assistant proposes; each proposal becomes an approval request that a person decides."""
        from certadillo import proposals
        from certadillo.api.deps import assistant_meta

        who.require("assistant")
        if who.role != "assistant":
            raise Forbidden("proposals come from an assistant key; people use the normal endpoints")
        out = proposals.propose(p, who, [i.model_dump() for i in body.proposals], assistant_meta(request))
        p.commit()
        return {"proposals": out, "note": "each is an approval request; a person decides it"}

    @app.put("/api/v1/cas/{name}/owner", tags=["ca"])
    def set_ca_owner(name: str, body: CAOwnerIn, p: Platform = Depends(platform), who: Actor = Depends(actor)):
        """Name the person or team who acts when this CA needs a person. Alerts carry it."""
        who.require("admin")
        ca = p.ca.get(name)
        old, ca.owner = ca.owner, body.owner.strip()
        record(p.s, who.name, "ca.owner", name, {"owner": ca.owner, "previous": old})
        p.commit()
        return {"ca": name, "owner": ca.owner}

    @app.post("/api/v1/cas/{name}/switch", tags=["ca"])
    def ca_switch(name: str, p: Platform = Depends(platform), who: Actor = Depends(actor)):
        """Switch to the standby successor of NAME now, before its scheduled date."""
        who.require("admin")
        from certadillo.ca import rollover

        succ = rollover.switch(p, name, actor=who.name)
        p.commit()
        return {"ca": name, "successor": succ.name}

    @app.post("/api/v1/cas/{name}/crl", tags=["ca"])
    def import_ca_crl(name: str, body: CrlImportIn, p: Platform = Depends(platform), who: Actor = Depends(actor)):
        """Publish a CRL signed in the offline ceremony for an offline root."""
        who.require("admin")
        from certadillo.ca.offline import import_crl

        res = import_crl(p, name, body.crl_pem.encode(), who.name)
        p.commit()
        return res

    @app.get("/api/v1/issuers", tags=["ca"])
    def list_issuers(p: Platform = Depends(platform), who: Actor = Depends(actor)):
        """Every CA that can sign for Certadillo: the built-in CAs, AD CS through the gateway,
        Vault PKI and the upstream issuers from the policy file. For each, which profiles and
        policy folders route to it and what it has issued. No credentials are returned."""
        who.require("admin", "operator", "approver", "auditor")
        from sqlalchemy import func

        from certadillo.ca.backends import _registry
        from certadillo.ca.issuers import describe

        profiles = p.policies.get("profiles", {})
        folders = p.s.query(PolicyFolder).all()

        def routing(name):
            prof = sorted(k for k, v in profiles.items() if v.get("issuer", "local") == name)
            fold = sorted(policy_folders.path(p.s, f) for f in folders
                          if ((f.settings or {}).get("issuer") or {}).get("value") == name)
            return prof, fold

        stats = {b: (n, last) for b, n, last in p.s.query(Certificate.backend, func.count(Certificate.id),
                                                              func.max(Certificate.created_at))
                 .filter(Certificate.source == "issued").group_by(Certificate.backend).all()}
        active = dict(p.s.query(Certificate.backend, func.count(Certificate.id))
                      .filter(Certificate.source == "issued", Certificate.status == "active")
                      .group_by(Certificate.backend).all())

        def with_usage(entry):
            prof, fold = routing(entry["name"])
            n, last = stats.get(entry["name"], (0, None))
            entry.update(profiles=prof, folders=fold, issued=n, active=active.get(entry["name"], 0),
                         last_issued=as_utc(last).isoformat() if last else None)
            return entry

        cas = []
        for ca in p.s.query(CertificateAuthority).order_by(CertificateAuthority.id).all():
            c = x509.load_pem_x509_certificate(ca.cert_pem.encode())
            cas.append({"name": ca.name, "root": ca.is_root, "signer": ca.signer_type,
                        "not_after": c.not_valid_after_utc.isoformat()})
        try:
            default = p.ca.default_issuing().name
        except LookupError:
            default = None
        out = [with_usage({"name": "local", "type": "local", "config": {"default_issuing_ca": default, "cas": cas},
                           "credentials": {}})]
        if any(v.get("issuer") == "adcs" for v in profiles.values()):
            out.append(with_usage({"name": "adcs", "type": "adcs", "config": {"through": "gateway worker job queue"},
                                   "credentials": {}}))
        for name, backend in sorted(_registry.items()):
            out.append(with_usage(describe(name, backend)))
        return out

    @app.get("/api/v1/cas/keys", tags=["ca"])
    def ca_keys(p: Platform = Depends(platform), who: Actor = Depends(actor)):
        """Where each CA key lives and whether it is reachable and intact (a live check for Vault-held keys)."""
        who.require("admin", "operator", "auditor")
        return p.ca.key_health()

    @app.post("/api/v1/cas", status_code=202, tags=["ca"])
    def create_sub_ca(body: SubCAIn, p: Platform = Depends(platform), who: Actor = Depends(actor)):
        who.require("admin")
        p.ca.check_can_sign_ca(p.ca.get(body.parent))
        if p.s.query(CertificateAuthority).filter_by(name=body.name).first():
            raise ValueError(f"CA {body.name} already exists")
        req = p._request_approval(who, "create_ca", body.model_dump())
        p.commit()
        return {"status": "pending_approval", "approval_id": req.id}

    # ---------------------------------------------------------- alerts, audit, reports
    @app.get("/api/v1/alerts", tags=["observability"])
    def alerts(include_resolved: bool = False, p: Platform = Depends(platform), who: Actor = Depends(actor)):
        who.require("admin", "operator", "approver", "auditor")
        q = p.s.query(AlertState)
        if not include_resolved:
            q = q.filter(AlertState.resolved_at.is_(None))
        order = {"critical": 0, "warning": 1, "info": 2}
        rows = sorted(q.all(), key=lambda a: (order.get(a.severity, 3), a.rule))
        return [{"fingerprint": a.fingerprint, "rule": a.rule, "severity": a.severity, "summary": a.summary,
                 "labels": a.labels, "first_seen": as_utc(a.first_seen).isoformat(),
                 "resolved_at": as_utc(a.resolved_at).isoformat() if a.resolved_at else None} for a in rows]

    @app.post("/api/v1/alerts/evaluate", tags=["observability"])
    def alerts_evaluate(p: Platform = Depends(platform), who: Actor = Depends(actor)):
        """Evaluate alerts now instead of waiting for housekeeping (after a fix, or in a lab).
        Notifications are sent as housekeeping would send them."""
        who.require("admin", "operator")
        from certadillo.alerting.evaluator import reconcile
        from certadillo.alerting.notifiers import build_global_notifiers

        out = reconcile(p.s, p.settings, p.policies, build_global_notifiers(p.settings))
        record(p.s, who.name, "alerts.evaluate", "alerts", {k: v for k, v in out.items() if isinstance(v, int)})
        p.commit()
        return out

    @app.get("/api/v1/alerts/{fingerprint}/triage", tags=["observability"])
    def alert_triage(fingerprint: str, p: Platform = Depends(platform), who: Actor = Depends(actor)):
        """What depends on the alert's certificate or CA, who acts, by when, and drafts of the change."""
        who.require("admin", "operator", "approver", "auditor")
        from certadillo.alerting import triage

        a = p.s.get(AlertState, fingerprint)
        if a is None:
            raise LookupError("alert not found")
        return triage.triage(p.s, p.settings, p.policies, a)

    @app.post("/api/v1/alerts/{fingerprint}/triage/post", tags=["observability"])
    def alert_triage_post(fingerprint: str, body: TriagePostIn, p: Platform = Depends(platform),
                          who: Actor = Depends(actor)):
        """Post the write-up through a configured Slack, Jira or ServiceNow channel. Sends text; changes nothing."""
        who.require("admin", "operator")
        from certadillo.alerting import triage
        from certadillo.alerting.notifiers import build_global_notifiers

        a = p.s.get(AlertState, fingerprint)
        if a is None:
            raise LookupError("alert not found")
        t = triage.triage(p.s, p.settings, p.policies, a)
        n = next((x for x in build_global_notifiers(p.settings) if x.name == body.channel), None)
        if n is None:
            raise ValueError(f"no {body.channel} channel is configured on this server")
        triage.post(t, n)
        record(p.s, who.name, "alert.triage.post", fingerprint, {"channel": body.channel, "rule": a.rule})
        p.commit()
        return {"posted": body.channel, "subject": t["subject"]}

    @app.get("/api/v1/leaders", tags=["observability"])
    def leaders(who: Actor = Depends(actor)):
        """Which replica runs each background task, and until when its lease lasts."""
        from certadillo import leader

        who.require("admin", "operator", "auditor")
        return {"this_replica": leader.IDENTITY, "leases": leader.status()}

    @app.post("/api/v1/alerts/evaluate", tags=["observability"])
    def evaluate_now(who: Actor = Depends(actor)):
        who.require("admin", "operator")
        return run_housekeeping()

    @app.get("/api/v1/audit", tags=["governance"])
    def audit(limit: int = Query(100, le=1000), action: str | None = Query(None, max_length=120),
              actor_name: str | None = Query(None, alias="actor", max_length=200),
              target: str | None = Query(None, max_length=200), since: datetime | None = None,
              p: Platform = Depends(platform), who: Actor = Depends(actor)):
        """Newest first. action matches a prefix (certificate. for every certificate
        event); actor and target match exactly; since is an ISO 8601 time."""
        who.require("admin", "auditor", "approver", "operator")
        q = p.s.query(AuditEvent)
        if action:
            q = q.filter(AuditEvent.action.startswith(action, autoescape=True))
        if actor_name:
            q = q.filter(AuditEvent.actor == actor_name)
        if target:
            q = q.filter(AuditEvent.target == target)
        if since:
            q = q.filter(AuditEvent.ts >= (since if since.tzinfo else since.replace(tzinfo=timezone.utc)))
        return [{"id": e.id, "ts": as_utc(e.ts).isoformat(), "actor": e.actor, "action": e.action, "target": e.target,
                 "details": e.details, "hash": e.hash}
                for e in q.order_by(AuditEvent.id.desc()).limit(limit)]

    @app.get("/api/v1/audit/verify", tags=["governance"])
    def audit_verify(p: Platform = Depends(platform), who: Actor = Depends(actor)):
        who.require("admin", "operator", "approver", "auditor")
        return verify_chain(p.s)

    @app.get("/api/v1/audit/head", tags=["governance"])
    def audit_head(p: Platform = Depends(platform), who: Actor = Depends(actor)):
        """The current chain head as a signed anchor, for an external monitor to
        pull and keep. Nothing is written or sent."""
        from certadillo.audit.log import make_anchor

        who.require("admin", "auditor")
        a = make_anchor(p.s, p.settings.base_url)
        if a is None:
            raise PolicyError([("audit_chain", "the chain is empty or broken; nothing to anchor")])
        return a

    @app.post("/api/v1/audit/anchor", tags=["governance"])
    def audit_anchor(p: Platform = Depends(platform), who: Actor = Depends(actor)):
        """Anchor now, to the configured file and/or URL."""
        from certadillo.audit.log import make_anchor, publish_anchor
        from certadillo.audit.log import record as audit_record

        who.require("admin")
        a = make_anchor(p.s, p.settings.base_url)
        if a is None:
            raise PolicyError([("audit_chain", "the chain is empty or broken; nothing to anchor")])
        sinks = publish_anchor(a, p.settings)
        if not sinks:
            raise PolicyError([("audit_anchor", "set CERTADILLO_AUDIT_ANCHOR_FILE or CERTADILLO_AUDIT_ANCHOR_URL")])
        audit_record(p.s, who.name, "audit.anchor", f"event:{a['event_id']}", {"hash": a["hash"], "sinks": sinks})
        p.commit()
        return {**a, "sinks": sinks}

    @app.get("/api/v1/integrity", tags=["governance"])
    def integrity_scan(p: Platform = Depends(platform), who: Actor = Depends(actor)):
        """Rows whose integrity seal does not match (changed outside Certadillo),
        and active certificates the audit trail says were revoked."""
        from certadillo import integrity

        who.require("admin", "operator", "auditor")
        problems = integrity.scan(p.s)
        return {"ok": not problems, "problems": problems}

    @app.get("/api/v1/reports/summary", tags=["reports"])
    def report_summary(p: Platform = Depends(platform), who: Actor = Depends(actor)):
        who.require("admin", "operator", "approver", "auditor")
        return reports.summary(p.s, p.settings)

    @app.get("/api/v1/reports/crypto", tags=["reports"])
    def report_crypto(p: Platform = Depends(platform), who: Actor = Depends(actor)):
        who.require("admin", "operator", "approver", "auditor")
        return reports.crypto_report(p.s)

    @app.get("/api/v1/reports/cbom", tags=["reports"])
    def report_cbom(p: Platform = Depends(platform), who: Actor = Depends(actor)):
        who.require("admin", "operator", "approver", "auditor")
        return reports.cbom(p.s)

    @app.get("/api/v1/evidence/schema", tags=["reports"])
    def evidence_schema(who: Actor = Depends(actor)):
        """The sources and filters an evidence query accepts."""
        who.require("admin", "operator", "approver", "auditor")
        from certadillo.reporting import evidence

        return evidence.schema()

    @app.post("/api/v1/evidence/query", tags=["reports"])
    def evidence_query(body: EvidenceQueryIn, p: Platform = Depends(platform), who: Actor = Depends(actor)):
        """A question over the inventory or the audit trail; every row cites its record. Changes nothing."""
        who.require("admin", "operator", "approver", "auditor")
        from certadillo.reporting import evidence

        return evidence.query(p.s, body.model_dump())

    @app.post("/api/v1/evidence/ask", tags=["reports"])
    def evidence_ask(body: AskIn, p: Platform = Depends(platform), who: Actor = Depends(actor)):
        """A question in plain words: the configured model picks the query, Certadillo runs it.
        The model sees the question and the query schema, never records."""
        who.require("admin", "operator", "approver", "auditor")
        if who.role == "assistant":
            raise Forbidden("an assistant uses its own model; it can send the structured query instead")
        from certadillo import ai

        try:
            out = ai.ask(p.s, p.settings, body.question, who.name)
        except ai.AIUnavailable as exc:
            return JSONResponse({"error": "ai_unavailable", "message": str(exc),
                                 "hint": "send a structured query to POST /api/v1/evidence/query"}, 503)
        p.commit()
        return out

    @app.get("/api/v1/reports/pci-evidence", tags=["reports"])
    def report_pci_evidence(days: int = 90, format: str = "json", p: Platform = Depends(platform),
                            who: Actor = Depends(actor)):
        """A draft PCI DSS v4.0 4.2.1.1 evidence pack for a person to review (json or markdown)."""
        who.require("admin", "operator", "approver", "auditor")
        from certadillo.reporting import evidence

        pack = evidence.pci_evidence(p.s, p.settings, max(1, min(days, 400)))
        if format == "markdown":
            return PlainTextResponse(evidence.pci_markdown(pack), media_type="text/markdown",
                                     headers={"Content-Disposition": 'attachment; filename="pci-4.2.1.1-evidence.md"'})
        return pack

    @app.get("/api/v1/reports/pci-inventory", tags=["reports"])
    def report_pci(format: str = "json", p: Platform = Depends(platform), who: Actor = Depends(actor)):
        who.require("admin", "operator", "approver", "auditor")
        data = reports.pci_inventory(p.s, format)
        if format == "csv":
            return PlainTextResponse(data, media_type="text/csv",
                                     headers={"Content-Disposition": 'attachment; filename="pci-4.2.1.1-inventory.csv"'})
        return data

    # ---------------------------------------------------------- public PKI repository
    def _link(p: Platform, name: str, which: str) -> x509.Certificate:
        ca = p.ca.get(name)
        pem_ = ca.cross_cert_pem if which == "cross" else ca.link_cert_pem
        if not pem_:
            raise LookupError(f"CA {name} has no {'cross' if which == 'cross' else 'reverse link'} certificate")
        return x509.load_pem_x509_certificate(pem_.encode())

    @app.get("/pki/ca/{name}/{which}.crt", tags=["pki"])
    def ca_link_der(name: str, which: str, p: Platform = Depends(platform)):
        """Root rollover link certificates: `cross` is this (new) root signed by
        the root it replaces; `link` is this (old) root signed by its successor."""
        if which not in ("cross", "link"):
            raise LookupError("not found")
        return Response(_link(p, name, which).public_bytes(serialization.Encoding.DER),
                        media_type="application/pkix-cert")

    @app.get("/pki/ca/{name}/{which}.pem", tags=["pki"], response_class=PlainTextResponse)
    def ca_link_pem(name: str, which: str, p: Platform = Depends(platform)):
        if which not in ("cross", "link"):
            raise LookupError("not found")
        return _link(p, name, which).public_bytes(serialization.Encoding.PEM).decode()

    @app.get("/pki/ca/{name}.crt", tags=["pki"])
    def ca_der(name: str, p: Platform = Depends(platform)):
        c = x509.load_pem_x509_certificate(p.ca.get(name).cert_pem.encode())
        return Response(c.public_bytes(serialization.Encoding.DER), media_type="application/pkix-cert")

    @app.get("/pki/ca/{name}.pem", tags=["pki"], response_class=PlainTextResponse)
    def ca_pem(name: str, p: Platform = Depends(platform)):
        return p.ca.get(name).cert_pem

    @app.get("/pki/crl/{name}.crl", tags=["pki"])
    def crl(name: str, p: Platform = Depends(platform)):
        der = p.ca.current_crl(p.ca.get(name))
        p.commit()
        return Response(der, media_type="application/pkix-crl", headers={"Cache-Control": "max-age=300"})

    @app.post("/pki/ocsp", tags=["pki"])
    async def ocsp_post(request: Request, p: Platform = Depends(platform)):
        der = ocsp.respond(p.s, p.ca, await request.body())
        p.commit()
        return Response(der, media_type="application/ocsp-response")

    @app.get("/pki/ocsp/{encoded:path}", tags=["pki"])
    def ocsp_get(encoded: str, p: Platform = Depends(platform)):
        from urllib.parse import unquote

        der = ocsp.respond(p.s, p.ca, base64.b64decode(unquote(encoded)))
        p.commit()
        return Response(der, media_type="application/ocsp-response", headers={"Cache-Control": "max-age=300"})

    @app.get("/pki/spiffe/bundle", tags=["pki"])
    def spiffe_bundle(p: Platform = Depends(platform)):
        """SPIFFE trust bundle (JWKS form) for workloads and SPIRE federation."""
        from certadillo.enrollment.acme import b64u

        keys = []
        for ca in p.s.query(CertificateAuthority).all():
            c = x509.load_pem_x509_certificate(ca.cert_pem.encode())
            if not ca.is_root:
                continue
            pub = c.public_key()
            jwk = {"use": "x509-svid", "x5c": [base64.b64encode(c.public_bytes(serialization.Encoding.DER)).decode()]}
            from certadillo.crypto.signers import ml_dsa_params

            params = ml_dsa_params(pub)
            if params:
                # ML-DSA keys as "AKP" JWKs (IETF draft-ietf-cose-dilithium)
                jwk.update(kty="AKP", alg=params.upper(), pub=b64u(pub.public_bytes_raw()))
                keys.append(jwk)
                continue
            nums = pub.public_numbers()
            if hasattr(nums, "curve"):
                size = (pub.curve.key_size + 7) // 8
                jwk.update(kty="EC", crv={"secp256r1": "P-256", "secp384r1": "P-384"}.get(pub.curve.name, pub.curve.name),
                           x=b64u(nums.x.to_bytes(size, "big")), y=b64u(nums.y.to_bytes(size, "big")))
            else:
                jwk.update(kty="RSA", n=b64u(nums.n.to_bytes((nums.n.bit_length() + 7) // 8, "big")),
                           e=b64u(nums.e.to_bytes(3, "big")))
            keys.append(jwk)
        return {"keys": keys, "spiffe_sequence": 1, "spiffe_refresh_hint": 300,
                "trust_domain": p.policies.get("spiffe_trust_domain")}

    app.include_router(est.router)
    app.include_router(acme.router)
    app.include_router(scep.router)
    app.include_router(cmp.router)

    # ---------------------------------------------------------- wider discovery
    from certadillo.discovery import sources as disc

    @app.post("/api/v1/discovery/agent-report", tags=["inventory"])
    def agent_report(body: AgentReportIn, p: Platform = Depends(platform), who: Actor = Depends(actor)):
        who.require("agent", "admin", "operator")
        out = disc.ingest_agent_report(p, who, body.host, body.certificates, body.key_files)
        if body.ssh_keys is not None:
            from certadillo.audit.log import record
            from certadillo.discovery import sshkeys

            res = sshkeys.ingest(p, who.name, body.host, body.ssh_keys)
            record(p.s, who.name, "discovery.agent.ssh_keys", body.host, res)
            out.update(res)
        p.commit()
        return out

    # ---------------------------------------------------------- code signing
    from certadillo.codesign import service as codesign
    from certadillo.db import SigningKey, SigningRequest

    @app.post("/api/v1/signing/keys", status_code=202, tags=["code signing"])
    def create_signing_key(body: SigningKeyIn, p: Platform = Depends(platform), who: Actor = Depends(actor)):
        """Ask for a new signing key. Always decided by an approver."""
        req = codesign.request_key(p, who, body.name, body.app_id, body.purpose, body.alg)
        p.commit()
        return {"status": "pending_approval", "approval_id": req.id}

    @app.get("/api/v1/signing/keys", tags=["code signing"])
    def list_signing_keys(p: Platform = Depends(platform), who: Actor = Depends(actor)):
        who.require("admin", "operator", "approver", "auditor", "app")
        q = p.s.query(SigningKey)
        if who.role == "app":
            q = q.filter_by(app_id=who.app_id)
        return [codesign.key_json(p, k) for k in q.order_by(SigningKey.id).all()]

    @app.get("/api/v1/signing/keys/{name}/chain", tags=["code signing"], response_class=PlainTextResponse)
    def signing_key_chain(name: str, p: Platform = Depends(platform), who: Actor = Depends(actor)):
        """The issuing chain up to the root, PEM, for verifiers."""
        who.require("admin", "operator", "approver", "auditor", "app")
        k = p.s.query(SigningKey).filter_by(name=name).one_or_none()
        if k is None or (who.role == "app" and who.app_id != k.app_id):
            raise NotFound("signing key not found")
        return codesign.chain_pem(p, k)

    @app.post("/api/v1/signing/sign", tags=["code signing"])
    def sign_digest(body: SignIn, p: Platform = Depends(platform), who: Actor = Depends(actor)):
        """Sign an artifact digest. A test key answers with the signature; a release key
        answers 202 with an approval id, and the signature appears on the request once approved."""
        req = codesign.request_signature(p, who, body.key, body.digest_alg, body.digest, body.artifact)
        p.commit()
        out = codesign.request_json(p, req)
        return JSONResponse(out, status_code=200 if req.status == "signed" else 202)

    @app.get("/api/v1/signing/requests/{request_id}", tags=["code signing"])
    def signing_request(request_id: int, p: Platform = Depends(platform), who: Actor = Depends(actor)):
        r = p.s.get(SigningRequest, request_id)
        k = p.s.get(SigningKey, r.key_id) if r else None
        if r is None or (who.role == "app" and who.app_id != k.app_id) or \
                who.role not in ("admin", "operator", "approver", "auditor", "app"):
            raise NotFound("signing request not found")
        return codesign.request_json(p, r)

    @app.get("/api/v1/signing/requests", tags=["code signing"])
    def signing_requests(status: str | None = None, p: Platform = Depends(platform), who: Actor = Depends(actor)):
        who.require("admin", "operator", "approver", "auditor")
        q = p.s.query(SigningRequest)
        if status:
            q = q.filter_by(status=status)
        return [codesign.request_json(p, r, include_signature=False)
                for r in q.order_by(SigningRequest.id.desc()).limit(500).all()]

    @app.post("/tsa", tags=["pki"])
    async def timestamp(request: Request, p: Platform = Depends(platform)):
        """RFC 3161 time-stamping (application/timestamp-query in, application/timestamp-reply out)."""
        from certadillo.codesign import tsa

        body = await request.body()
        if len(body) > 16384:
            return Response(status_code=413)
        der, meta = tsa.respond(p.ca, p.ca.default_issuing(), body)
        p.commit()
        log.info("timestamp", extra=meta)
        return Response(der, media_type="application/timestamp-reply", headers={"Cache-Control": "no-store"})

    @app.post("/api/v1/inventory/keycensus", tags=["inventory"])
    async def import_keycensus(request: Request, p: Platform = Depends(platform), who: Actor = Depends(actor)):
        """Import a keycensus inventory.json: keys from HSMs, KMS and Vault, and the
        applications linked to each key and certificate."""
        who.require("admin", "operator")
        from certadillo.discovery.keycensus import import_inventory

        raw = await request.body()
        if len(raw) > 64 * 1024 * 1024:
            raise ValueError("inventory larger than 64 MB")
        try:
            doc = json.loads(raw)
        except ValueError:
            raise ValueError("the body is not JSON") from None
        res = import_inventory(p, who.name, doc)
        p.commit()
        return res

    @app.get("/api/v1/inventory/external", tags=["inventory"])
    def external_assets(kind: str | None = None, application: str | None = None, certificate_id: int | None = None,
                        status: str = "present", p: Platform = Depends(platform), who: Actor = Depends(actor)):
        """Assets imported from keycensus. Filter by kind, by an application keycensus linked, or by
        the Certadillo certificate they match."""
        who.require("admin", "operator", "auditor")
        from certadillo.db import ExternalAsset
        from certadillo.discovery.keycensus import as_json

        q = p.s.query(ExternalAsset).filter_by(status=status)
        if kind:
            q = q.filter_by(kind=kind)
        if certificate_id is not None:
            q = q.filter_by(certificate_id=certificate_id)
        rows = [a for a in q.order_by(ExternalAsset.id).limit(20000).all()
                if application is None or application in (a.applications or [])]
        return [as_json(a) for a in rows]

    @app.get("/api/v1/ssh-keys", tags=["inventory"])
    def ssh_keys(host: str | None = None, account: str | None = None, owner: str | None = None,
                 status: str = "present", p: Platform = Depends(platform), who: Actor = Depends(actor)):
        """Static SSH keys found by host agents. `owner=none` lists the keys nobody has claimed."""
        who.require("admin", "operator", "auditor")
        from certadillo.db import SshKey
        from certadillo.discovery.sshkeys import as_json

        q = p.s.query(SshKey).filter_by(status=status)
        if host:
            q = q.filter_by(host=host)
        if account:
            q = q.filter_by(account=account)
        if owner == "none":
            q = q.filter(SshKey.owner.is_(None))
        elif owner:
            q = q.filter_by(owner=owner)
        return [as_json(k) for k in q.order_by(SshKey.host, SshKey.path).limit(5000).all()]

    @app.put("/api/v1/ssh-keys/{key_id}/owner", tags=["inventory"])
    def ssh_key_owner(key_id: int, body: SshOwnerIn, p: Platform = Depends(platform), who: Actor = Depends(actor)):
        """Record who is responsible for a key, everywhere it appears (same fingerprint)."""
        who.require("admin", "operator")
        from certadillo.audit.log import record
        from certadillo.db import SshKey
        from certadillo.discovery.sshkeys import as_json

        k = p.s.get(SshKey, key_id)
        if k is None:
            raise NotFound("SSH key not found")
        rows = p.s.query(SshKey).filter_by(fingerprint=k.fingerprint).all()
        for r in rows:
            r.owner, r.owner_note = body.owner, body.note
        record(p.s, who.name, "ssh_key.owner", k.fingerprint, {"owner": body.owner, "note": body.note,
                                                             "places": len(rows)})
        p.commit()
        return as_json(k)

    @app.get("/api/v1/audit/shipping", tags=["governance"])
    def audit_shipping(p: Platform = Depends(platform), who: Actor = Depends(actor)):
        who.require("admin", "auditor")
        from certadillo.audit.shipping import lag

        return [{k: v for k, v in row.items() if k != "spec"} for row in lag(p.s, p.settings)]

    @app.get("/api/v1/audit/signing-key", tags=["governance"])
    def audit_signing_key(p: Platform = Depends(platform), who: Actor = Depends(actor)):
        who.require("admin", "auditor")
        from certadillo.audit.shipping import key_id, load_public_key, public_key_pem

        pem = public_key_pem(p.settings)
        return {"algorithm": "Ed25519", "key_id": key_id(load_public_key(pem.encode())), "public_key_pem": pem}

    @app.get("/api/v1/discovery/sources", tags=["inventory"])
    def discovery_sources(p: Platform = Depends(platform), who: Actor = Depends(actor)):
        who.require("admin", "operator", "auditor")
        rt = get_runtime()
        out = []
        for name, src in rt.discovery_sources.items():
            last = p.s.query(DiscoveryRun).filter_by(source=name).order_by(DiscoveryRun.id.desc()).first()
            out.append({"name": name, "type": src.kind, "interval_hours": src.cfg.get("interval_hours", 24),
                        "last_run": None if last is None else {
                            "status": last.status, "found": last.found, "new": last.new, "error": last.error,
                            "started_at": as_utc(last.started_at).isoformat()}})
        return out

    @app.post("/api/v1/discovery/sources/{name}/run", tags=["inventory"])
    def run_discovery_source(name: str, p: Platform = Depends(platform), who: Actor = Depends(actor)):
        who.require("admin", "operator")
        src = get_runtime().discovery_sources.get(name)
        if src is None:
            raise NotFound("no such discovery source")
        run = disc.run_source(p, name, src, who.name)
        p.commit()
        return JSONResponse({"source": name, "status": run.status, "found": run.found, "new": run.new,
                             "error": run.error}, 200 if run.status == "ok" else 502)

    @app.get("/api/v1/discovery/findings", tags=["inventory"])
    def discovery_findings(status: str = "open", kind: str | None = None, p: Platform = Depends(platform),
                           who: Actor = Depends(actor)):
        who.require("admin", "operator", "auditor")
        q = p.s.query(DiscoveryFinding).filter_by(status=status)
        if kind:
            q = q.filter_by(kind=kind)
        return [{"id": f.id, "kind": f.kind, "location": f.location, "detail": f.detail, "status": f.status,
                 "first_seen": as_utc(f.first_seen).isoformat(), "last_seen": as_utc(f.last_seen).isoformat()}
                for f in q.order_by(DiscoveryFinding.id).all()]

    @app.post("/api/v1/discovery/findings/{finding_id}/acknowledge", tags=["inventory"])
    def acknowledge_finding(finding_id: int, body: AckIn, p: Platform = Depends(platform),
                            who: Actor = Depends(actor)):
        who.require("admin", "operator")
        f = p.s.get(DiscoveryFinding, finding_id)
        if f is None:
            raise NotFound("finding not found")
        f.status, f.acknowledged_by = "acknowledged", who.name
        f.detail = {**f.detail, "acknowledged_comment": body.comment}
        record(p.s, who.name, "discovery.finding.acknowledge", f.key, {"comment": body.comment})
        p.commit()
        return {"id": f.id, "status": f.status}

    # ---------------------------------------------------------- policy tree
    from certadillo.policy import folders as policy_folders

    def _policy_result(result, approval, what):
        if approval is not None:
            return JSONResponse({"status": "pending_approval", "approval_id": approval.id, "change": what}, 202)
        return JSONResponse({"status": "applied", **result}, 201)

    def folder_json(p: Platform, f: PolicyFolder) -> dict:
        return {"id": f.id, "name": f.name, "parent_id": f.parent_id, "path": policy_folders.path(p.s, f),
                "settings": f.settings, "effective": policy_folders.effective(p.s, f.id),
                "apps": p.s.query(App).filter_by(folder_id=f.id).count()}

    @app.get("/api/v1/folders", tags=["policy"])
    def list_folders(p: Platform = Depends(platform), who: Actor = Depends(actor)):
        who.require("admin", "operator", "approver", "auditor")
        return [folder_json(p, f) for f in p.s.query(PolicyFolder).order_by(PolicyFolder.id).all()]

    @app.get("/api/v1/folders/settings", tags=["policy"])
    def folder_settings_schema(who: Actor = Depends(actor)):
        return {k: desc for k, (_, desc) in policy_folders.SETTINGS.items()}

    @app.post("/api/v1/folders", tags=["policy"])
    def create_folder(body: FolderIn, p: Platform = Depends(platform), who: Actor = Depends(actor)):
        result, approval = p.create_folder(who, body.name, body.parent_id, body.settings)
        p.commit()
        return _policy_result(result, approval, "create_folder")

    @app.put("/api/v1/folders/{folder_id}/settings", tags=["policy"])
    def update_folder(folder_id: int, body: FolderSettingsIn, p: Platform = Depends(platform),
                      who: Actor = Depends(actor)):
        result, approval = p.update_folder(who, folder_id, body.settings)
        p.commit()
        return _policy_result(result, approval, "update_folder")

    @app.post("/api/v1/apps/{app_id}/move", tags=["policy"])
    def move_app(app_id: int, body: MoveIn, p: Platform = Depends(platform), who: Actor = Depends(actor)):
        result, approval = p.move_app(who, app_id, body.folder_id)
        p.commit()
        return _policy_result(result, approval, "move_app")

    @app.get("/api/v1/apps/{app_id}/policy", tags=["policy"])
    def app_policy(app_id: int, p: Platform = Depends(platform), who: Actor = Depends(actor)):
        a = p.s.get(App, app_id)
        if a is None or (who.role == "app" and who.app_id != app_id):
            raise NotFound("app not found")
        f = p.s.get(PolicyFolder, a.folder_id) if a.folder_id else None
        return {"app": a.name, "profile": a.profile, "folder": policy_folders.path(p.s, f),
                "profile_rules": p.policies["profiles"].get(a.profile, {}),
                "folder_rules": policy_folders.effective(p.s, a.folder_id)}

    # ---------------------------------------------------------- push provisioning
    from certadillo.provisioning import engine as prov
    from certadillo.provisioning.drivers import kinds as provisioning_kinds

    @app.get("/api/v1/provisioning/kinds", tags=["provisioning"])
    def prov_kinds(who: Actor = Depends(actor)):
        return provisioning_kinds()

    @app.post("/api/v1/targets", status_code=201, tags=["provisioning"])
    def create_target(body: TargetIn, p: Platform = Depends(platform), who: Actor = Depends(actor)):
        t = prov.create_target(p, who, body.name, body.kind, body.team_id, body.config, body.credential_ref)
        p.commit()
        return prov.target_json(t)

    @app.get("/api/v1/targets", tags=["provisioning"])
    def list_targets(p: Platform = Depends(platform), who: Actor = Depends(actor)):
        who.require("admin", "operator", "auditor")
        return [prov.target_json(t) for t in p.s.query(ProvisioningTarget).order_by(ProvisioningTarget.id).all()]

    @app.post("/api/v1/installations", status_code=201, tags=["provisioning"])
    def create_installation(body: InstallationIn, p: Platform = Depends(platform), who: Actor = Depends(actor)):
        app_id = body.app_id or who.app_id
        if app_id is None:
            raise ValueError("app_id is required")
        i = prov.create_installation(p, who, app_id, body.target_id, body.common_name, body.sans, body.key_type,
                                     body.key_location, body.params, body.validate_endpoint, body.auto_renew)
        p.commit()
        return prov.installation_json(i)

    def _installation(p: Platform, who: Actor, inst_id: int) -> Installation:
        i = p.s.get(Installation, inst_id)
        if i is None or (who.role == "app" and i.app_id != who.app_id):
            raise NotFound("installation not found")
        if who.role not in ("app", "admin", "operator", "auditor"):
            raise Forbidden("role cannot read installations")
        return i

    @app.get("/api/v1/installations", tags=["provisioning"])
    def list_installations(p: Platform = Depends(platform), who: Actor = Depends(actor)):
        q = p.s.query(Installation)
        if who.role == "app":
            q = q.filter_by(app_id=who.app_id)
        else:
            who.require("admin", "operator", "auditor")
        return [prov.installation_json(i) for i in q.order_by(Installation.id).all()]

    @app.get("/api/v1/installations/{inst_id}", tags=["provisioning"])
    def get_installation(inst_id: int, p: Platform = Depends(platform), who: Actor = Depends(actor)):
        i = _installation(p, who, inst_id)
        runs = p.s.query(ProvisioningRun).filter_by(installation_id=i.id).order_by(ProvisioningRun.id.desc()).limit(20).all()
        return prov.installation_json(i, runs)

    @app.post("/api/v1/installations/{inst_id}/provision", tags=["provisioning"])
    def provision_now(inst_id: int, p: Platform = Depends(platform), who: Actor = Depends(actor)):
        i = _installation(p, who, inst_id)
        if who.role == "auditor":
            raise Forbidden("auditors cannot provision")
        run = prov.provision(p, i.id, who.name, "manual")
        p.commit()
        runs = p.s.query(ProvisioningRun).filter_by(installation_id=i.id).order_by(ProvisioningRun.id.desc()).limit(1).all()
        return JSONResponse(prov.installation_json(i, runs), 200 if run.status == "ok" else 502)

    # ---------------------------------------------------------- web console
    static_dir = resources.files("certadillo").joinpath("web/static")

    @app.get("/kb", include_in_schema=False)
    def kb_redirect():
        return RedirectResponse("/kb/")

    app.mount("/kb", StaticFiles(directory=str(static_dir.joinpath("kb")), html=True), name="kb")
    app.mount("/static", StaticFiles(directory=str(static_dir)), name="static")

    @app.get("/", include_in_schema=False)
    def index():
        return FileResponse(str(static_dir.joinpath("index.html")))

    return app


def main_app() -> FastAPI:  # uvicorn --factory certadillo.api.app:main_app
    return create_app()
