"""Registration authority (RA) layer.

Protocol front ends (REST, EST, ACME, CLI, UI) call these functions and
nothing else, so onboarding rules, policy checks, dual control, audit and
metrics apply the same way to every enrollment path."""
from __future__ import annotations

import hashlib
import secrets
from dataclasses import dataclass
from datetime import datetime, timezone

from cryptography import x509
from cryptography.hazmat.primitives import serialization

from certadillo import integrity
from certadillo.audit.log import record
from certadillo.ca.authority import CAService, cert_row_fields, spki_sha256
from certadillo.ca.backends import get_backend
from certadillo.ca.ssh import SSHCA
from certadillo.db import (
    AdcsJob,
    App,
    ApprovalRequest,
    Certificate,
    CertificateAuthority,
    PolicyFolder,
    Principal,
    Team,
    as_utc,
)
from certadillo.observability.metrics import ISSUANCE_TOTAL, POLICY_VIOLATIONS, REVOCATIONS
from certadillo.policy.engine import PolicyEngine, PolicyError, grade_certificate

ROLES = {"admin", "approver", "operator", "auditor", "app", "gateway", "agent", "assistant"}
ENVIRONMENTS = {"dev", "test", "prod"}


class Forbidden(Exception):
    pass


class NotFound(Exception):
    pass


def assert_people(session, *names: str) -> None:
    """Ceremony operators and witnesses are people: refuse a name that belongs
    to an AI assistant's credential."""
    wanted = {n.strip().lower() for n in names if n}
    for p in session.query(Principal).filter_by(role="assistant"):
        if p.name.strip().lower() in wanted:
            raise ValueError(f"{p.name} is an AI assistant; a ceremony needs people as operator and witness")


def hash_key(raw: str) -> str:
    return hashlib.sha256(raw.encode()).hexdigest()


def new_api_key() -> str:
    return "cdl_" + secrets.token_urlsafe(32)


@dataclass
class Actor:
    name: str
    role: str
    app_id: int | None = None
    via: str = ""  # "session" for a console single sign-on cookie (CSRF checks apply)

    def require(self, *roles: str) -> None:
        # An AI assistant reads what an auditor reads and can only propose
        # (POST /api/v1/proposals); it never approves, signs or changes policy.
        # api/deps.py refuses its other writes before they reach a handler.
        if self.role == "assistant" and ("auditor" in roles or "assistant" in roles):
            return
        if self.role not in roles:
            raise Forbidden(f"role '{self.role}' cannot perform this action (needs one of {', '.join(roles)})")


class Platform:
    def __init__(self, session, settings, policies: dict, keystore):
        self.s = session
        self.settings = settings
        self.policies = policies
        self.engine = PolicyEngine(policies)
        self.ca = CAService(session, keystore, settings, policies)
        self.ssh = SSHCA(session, settings, policies)
        # Windows-logon SID lookups. Injectable for tests; built from settings otherwise.
        self.directory_resolver = None
        # OIDC JWKS client. None uses the real PyJWKClient (fetches the IdP's keys);
        # tests inject a client backed by a local key.
        self._jwk_client = None

    def commit(self) -> None:
        self.s.commit()

    # ------------------------------------------------------------- principals
    def create_principal(self, actor: Actor | None, name: str, role: str, app_id: int | None = None,
                         raw_key: str | None = None) -> str:
        if actor is not None:
            actor.require("admin")
        if role not in ROLES:
            raise ValueError(f"unknown role {role}")
        raw = raw_key or new_api_key()
        creator = actor.name if actor else "system"
        self.s.add(Principal(name=name, role=role, key_hash=hash_key(raw), app_id=app_id, created_by=creator))
        self.s.flush()
        record(self.s, creator, "principal.create", name, {"role": role, "app_id": app_id})
        return raw

    def deactivate_principal(self, actor: Actor, name: str) -> None:
        actor.require("admin")
        p = self.s.query(Principal).filter_by(name=name).one_or_none()
        if p is None:
            raise NotFound("principal not found")
        p.active = False
        record(self.s, actor.name, "principal.deactivate", name, {"role": p.role})

    def authenticate(self, raw_key: str | None) -> Actor | None:
        if not raw_key:
            return None
        p = self.s.query(Principal).filter_by(key_hash=hash_key(raw_key), active=True).one_or_none()
        if p is None:
            return None
        from certadillo import integrity

        if not integrity.verify(p):
            # inserted or edited outside the application: never trust it
            self.note_auth_failure("api_key", f"principal {p.name!r} failed its integrity check")
            return None
        if p.app_id:
            app = self.s.get(App, p.app_id)
            if app is None or app.status != "active":
                return None
        return Actor(p.name, p.role, p.app_id)

    def authenticate_request(self, cred) -> Actor | None:
        """Run the credential through the authenticator chain (OIDC token, then
        API key). The first authenticator to return an Actor wins."""
        from certadillo.auth import build_authenticators

        for auth in build_authenticators(self.settings, jwk_client=self._jwk_client):
            actor = auth.authenticate(cred, self)
            if actor is not None:
                return actor
        return None

    def actor_from_token(self, subject: str, role: str, app_ref) -> Actor | None:
        """Build an Actor from validated token claims. For an app role, the app
        claim must resolve to an active onboarded app, or the token is refused
        (fail closed). The audit actor is the IdP subject."""
        name = f"idp:{subject}"
        if role != "app":
            return Actor(name=name, role=role, app_id=None)
        if app_ref is None:
            self.note_auth_failure("oidc", f"app token for {subject!r} carries no {self.settings.oidc_app_claim} claim")
            return None
        app = None
        if isinstance(app_ref, int) or (isinstance(app_ref, str) and app_ref.isdigit()):
            app = self.s.get(App, int(app_ref))
        if app is None:
            app = self.s.query(App).filter_by(name=str(app_ref)).one_or_none()
        if app is None or app.status != "active":
            self.note_auth_failure("oidc", f"app token names app {app_ref!r} which is not an active app")
            return None
        return Actor(name=name, role="app", app_id=app.id)

    def approval_intact(self, req) -> bool:
        """False when the approval row was changed outside the application."""
        from certadillo import integrity

        ok = integrity.verify(req)
        if not ok:
            import logging

            logging.getLogger("certadillo.integrity").error("approval %s failed its integrity check", req.id)
        return ok

    def note_auth_failure(self, kind: str, detail: str) -> None:
        """A rejected credential. Logged, not written to the hash-chained audit
        trail, because the caller is unauthenticated."""
        import logging

        logging.getLogger("certadillo.auth").warning("auth rejected (%s): %s", kind, detail)

    # ------------------------------------------------------------- onboarding
    def create_team(self, actor: Actor, name: str, contact_email: str, chat_channel: str | None = None,
                    webhook_url: str | None = None, cost_center: str | None = None) -> Team:
        actor.require("admin", "operator")
        if self.s.query(Team).filter_by(name=name).first():
            raise ValueError(f"team {name} already exists")
        t = Team(name=name, contact_email=contact_email, chat_channel=chat_channel,
                 webhook_url=None, webhook_enc=self.cipher.encrypt(webhook_url) if webhook_url else None,
                 cost_center=cost_center)
        self.s.add(t)
        self.s.flush()
        record(self.s, actor.name, "team.create", name, {"contact": contact_email, "cost_center": cost_center})
        return t

    def onboard_app(self, actor: Actor, team_id: int, name: str, environment: str, profile: str,
                    allowed_domains: list[str], data_classification: str = "internal",
                    folder_id: int | None = None) -> tuple[App, ApprovalRequest | None]:
        actor.require("admin", "operator")
        if environment not in ENVIRONMENTS:
            raise ValueError(f"environment must be one of {sorted(ENVIRONMENTS)}")
        self.engine.profile(profile)
        if not allowed_domains:
            raise ValueError("allowed_domains is required (the RA scope for this app)")
        from certadillo.policy.engine import validate_scope, within_domains

        allowed_domains = validate_scope(allowed_domains)
        if self.s.get(Team, team_id) is None:
            raise NotFound("team not found")
        if folder_id is not None:
            from certadillo.policy import folders

            folder = self.s.get(PolicyFolder, folder_id)
            if folder is None:
                raise NotFound("folder not found")
            if not all(integrity.verify(f) for f in folders.ancestors(self.s, folder)):
                raise Forbidden("this policy folder failed its integrity check")
            folders.check_app(folders.effective(self.s, folder_id), profile, allowed_domains)
        # The environment is a label the requester picks, so it cannot be what
        # skips the second person. Only a scope entirely inside the configured
        # dev zones can; anything else is treated as production.
        dev_scope = environment != "prod" and all(within_domains(d, self.settings.dev_domains) for d in allowed_domains)
        needs_approval = not dev_scope and "onboard_prod_app" in self.settings.dual_control_actions
        app = App(team_id=team_id, name=name, environment=environment, profile=profile, folder_id=folder_id,
                  allowed_domains=allowed_domains, data_classification=data_classification,
                  status="pending_approval" if needs_approval else "active", created_by=actor.name)
        self.s.add(app)
        self.s.flush()
        approval = None
        if needs_approval:
            approval = self._request_approval(actor, "onboard_prod_app", {"app_id": app.id})
        record(self.s, actor.name, "app.onboard", name, {
            "team_id": team_id, "environment": environment, "profile": profile,
            "allowed_domains": allowed_domains, "classification": data_classification, "status": app.status,
        })
        return app, approval

    # ------------------------------------------------------------- policy tree
    def _policy_change(self, actor: Actor, payload: dict) -> tuple[dict | None, ApprovalRequest | None]:
        """Folder and app-placement changes change what apps may get, so by
        default they go through a second person ("policy_change" in DUAL_CONTROL)."""
        actor.require("admin")
        self._apply_policy_change(actor.name, payload, dry_run=True)
        if "policy_change" in self.settings.dual_control_actions:
            return None, self._request_approval(actor, "policy_change", payload)
        return self._apply_policy_change(actor.name, payload), None

    def create_folder(self, actor: Actor, name: str, parent_id: int | None = None, settings: dict | None = None):
        return self._policy_change(actor, {"op": "create_folder", "name": name, "parent_id": parent_id,
                                           "settings": settings or {}})

    def update_folder(self, actor: Actor, folder_id: int, settings: dict):
        return self._policy_change(actor, {"op": "update_folder", "folder_id": folder_id, "settings": settings})

    def move_app(self, actor: Actor, app_id: int, folder_id: int | None):
        return self._policy_change(actor, {"op": "move_app", "app_id": app_id, "folder_id": folder_id})

    def _apply_policy_change(self, who: str, p: dict, dry_run: bool = False) -> dict:
        from certadillo.policy import folders

        def folder(fid):
            f = self.s.get(PolicyFolder, fid)
            if f is None:
                raise NotFound("folder not found")
            if not all(integrity.verify(x) for x in folders.ancestors(self.s, f)):
                raise Forbidden("a policy folder failed its integrity check")
            return f

        op = p.get("op")
        if op == "create_folder":
            name = folders.check_name(p["name"])
            if p.get("parent_id") is not None:
                folder(p["parent_id"])
            if self.s.query(PolicyFolder).filter_by(name=name, parent_id=p.get("parent_id")).first():
                raise ValueError(f"a folder named {name} already exists there")
            settings = folders.check_settings(self.s, p.get("parent_id"), p.get("settings") or {})
            if dry_run:
                return {}
            f = PolicyFolder(name=name, parent_id=p.get("parent_id"), settings=settings, created_by=who)
            self.s.add(f)
            self.s.flush()
            record(self.s, who, "policy.folder.create", folders.path(self.s, f), {"settings": settings})
            return {"folder_id": f.id}
        if op == "update_folder":
            f = folder(p["folder_id"])
            settings = folders.check_settings(self.s, f.parent_id, p.get("settings") or {})
            if dry_run:
                return {}
            before = f.settings
            f.settings = settings
            record(self.s, who, "policy.folder.update", folders.path(self.s, f), {"before": before, "after": settings})
            return {"folder_id": f.id}
        if op == "move_app":
            app = self.s.get(App, p["app_id"])
            if app is None:
                raise NotFound("app not found")
            if not integrity.verify(app):
                raise Forbidden("this app failed its integrity check")
            if p.get("folder_id") is not None:
                folder(p["folder_id"])
            folders.check_app(folders.effective(self.s, p.get("folder_id")), app.profile, app.allowed_domains)
            if dry_run:
                return {}
            src = folders.path(self.s, self.s.get(PolicyFolder, app.folder_id)) if app.folder_id else "\\"
            app.folder_id = p.get("folder_id")
            dst = folders.path(self.s, self.s.get(PolicyFolder, app.folder_id)) if app.folder_id else "\\"
            record(self.s, who, "policy.app.move", app.name, {"from": src, "to": dst})
            return {"app_id": app.id}
        raise ValueError("unknown policy change")

    def mint_app_credential(self, actor: Actor, app_id: int) -> str:
        actor.require("admin", "operator")
        app = self.s.get(App, app_id)
        if app is None:
            raise NotFound("app not found")
        if app.status != "active":
            raise Forbidden(f"app is {app.status}; credentials are issued only to active apps")
        n = self.s.query(Principal).filter_by(app_id=app_id).count()
        raw = new_api_key()
        self.s.add(Principal(name=f"app:{app.name}:{n + 1}", role="app", key_hash=hash_key(raw), app_id=app.id,
                             created_by=actor.name))
        self.s.flush()
        record(self.s, actor.name, "principal.create", f"app:{app.name}:{n + 1}", {"role": "app", "app_id": app.id})
        return raw

    def mint_acme_eab(self, actor: Actor, app_id: int) -> dict:
        """One-time External Account Binding credential for ACME clients."""
        import base64

        from certadillo.db import AcmeEab

        actor.require("admin", "operator")
        app = self.s.get(App, app_id)
        if app is None:
            raise NotFound("app not found")
        if app.status != "active":
            raise Forbidden(f"app is {app.status}")
        kid = "eab_" + secrets.token_hex(8)
        key = base64.urlsafe_b64encode(secrets.token_bytes(32)).rstrip(b"=").decode()
        self.s.add(AcmeEab(kid=kid, hmac_key_b64=None, hmac_key_enc=self.cipher.encrypt(key), app_id=app_id))
        self.s.flush()
        record(self.s, actor.name, "acme.eab.create", app.name, {"kid": kid})
        return {"kid": kid, "hmac_key": key}

    def mint_scep_challenge(self, actor: Actor, app_id: int, ttl_minutes: int = 60) -> dict:
        """One-time SCEP challenge password for a device enrolling into this app."""
        from datetime import timedelta

        from certadillo.db import ScepChallenge

        actor.require("admin", "operator")
        app = self.s.get(App, app_id)
        if app is None:
            raise NotFound("app not found")
        if app.status != "active":
            raise Forbidden(f"app is {app.status}")
        raw = secrets.token_hex(16)
        expires = datetime.now(timezone.utc) + timedelta(minutes=ttl_minutes)
        self.s.add(ScepChallenge(challenge_hash=hash_key(raw), app_id=app_id, expires_at=expires))
        self.s.flush()
        record(self.s, actor.name, "scep.challenge.create", app.name, {"expires": expires.isoformat()})
        return {"challenge": raw, "expires": expires.isoformat()}

    def redeem_scep_challenge(self, raw: str) -> App:
        from certadillo.db import ScepChallenge, as_utc

        ch = self.s.query(ScepChallenge).filter_by(challenge_hash=hash_key(raw)).one_or_none()
        if ch is None or ch.used or as_utc(ch.expires_at) < datetime.now(timezone.utc):
            raise Forbidden("SCEP challenge password is unknown, used or expired")
        ch.used = True
        self.s.flush()
        return self.s.get(App, ch.app_id)

    def add_est_trust_anchor(self, actor: Actor, app_id: int, name: str, cert_pem: str):
        actor.require("admin", "operator")
        app = self.s.get(App, app_id)
        if app is None:
            raise NotFound("app not found")
        try:
            ca = x509.load_pem_x509_certificate(cert_pem.encode())
        except ValueError:
            raise ValueError("cert_pem is not a PEM certificate") from None
        try:
            if not ca.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
                raise ValueError("the trust anchor must be a CA certificate")
        except x509.ExtensionNotFound:
            raise ValueError("the trust anchor must be a CA certificate") from None
        payload = {"app_id": app_id, "name": name, "cert_pem": cert_pem}
        if app.environment == "prod":
            return self._request_approval(actor, "add_est_trust_anchor", payload)
        return self._add_trust_anchor(actor.name, payload)

    def _add_trust_anchor(self, who: str, p: dict) -> dict:
        from certadillo.db import EstTrustAnchor

        ta = EstTrustAnchor(app_id=p["app_id"], name=p["name"], cert_pem=p["cert_pem"], created_by=who)
        self.s.add(ta)
        self.s.flush()
        subject = x509.load_pem_x509_certificate(p["cert_pem"].encode()).subject.rfc4514_string()
        record(self.s, who, "est.trust_anchor.add", f"app:{p['app_id']}", {"name": p["name"], "subject": subject})
        return {"id": ta.id, "name": ta.name, "subject": subject}

    @property
    def cipher(self):
        """Field encryption for secret columns (local key or Vault Transit)."""
        from certadillo.crypto.fieldcipher import get_cipher

        return get_cipher(self.settings)

    def eab_hmac_key(self, cred) -> str:
        """The EAB HMAC key (base64url), decrypted; legacy rows may be plaintext."""
        if cred.hmac_key_enc:
            return self.cipher.decrypt_str(cred.hmac_key_enc)
        return cred.hmac_key_b64

    def _legacy_cmp_box(self):
        """How CMP secrets were encrypted before field encryption; kept to read
        and re-encrypt old rows."""
        import base64

        from cryptography.fernet import Fernet
        from cryptography.hazmat.primitives.kdf.hkdf import HKDF

        from cryptography.hazmat.primitives import hashes

        key = HKDF(algorithm=hashes.SHA256(),
                   length=32, salt=b"certadillo-cmp-secrets", info=b"v1").derive(self.settings.key_passphrase.encode())
        return Fernet(base64.urlsafe_b64encode(key))

    def mint_cmp_secret(self, actor: Actor, app_id: int, ttl_minutes: int = 60) -> dict:
        """One-time reference and shared secret for MAC-protected CMP initial enrollment."""
        from datetime import timedelta

        from certadillo.db import CmpSecret

        actor.require("admin", "operator")
        app = self.s.get(App, app_id)
        if app is None:
            raise NotFound("app not found")
        if app.status != "active":
            raise Forbidden(f"app is {app.status}")
        ref = "cmp-" + secrets.token_hex(6)
        raw = secrets.token_urlsafe(18)
        expires = datetime.now(timezone.utc) + timedelta(minutes=ttl_minutes)
        self.s.add(CmpSecret(reference=ref, secret_enc=self.cipher.encrypt(raw),
                             app_id=app_id, expires_at=expires))
        self.s.flush()
        record(self.s, actor.name, "cmp.secret.create", app.name, {"reference": ref, "expires": expires.isoformat()})
        return {"reference": ref, "secret": raw, "expires": expires.isoformat()}

    def cmp_secret_plain(self, row) -> bytes:
        from certadillo.crypto.fieldcipher import is_encrypted

        if is_encrypted(row.secret_enc):
            return self.cipher.decrypt(row.secret_enc)
        return self._legacy_cmp_box().decrypt(row.secret_enc.encode())

    # ------------------------------------------------------------- dual control
    def _request_approval(self, actor: Actor, action: str, payload: dict) -> ApprovalRequest:
        req = ApprovalRequest(action=action, payload=payload, requested_by=actor.name)
        self.s.add(req)
        self.s.flush()
        record(self.s, actor.name, "approval.request", f"approval:{req.id}", {"action": action, **payload})
        return req

    def decide(self, actor: Actor, approval_id: int, approve: bool, comment: str | None = None) -> ApprovalRequest:
        from certadillo.observability import tracing

        with tracing.span("certadillo.approval.decide", approval_id=approval_id, approve=approve):
            return self._decide(actor, approval_id, approve, comment)

    def _decide(self, actor: Actor, approval_id: int, approve: bool, comment: str | None = None) -> ApprovalRequest:
        actor.require("approver")  # separation of duties: admins request, approvers decide
        req = self.s.get(ApprovalRequest, approval_id)
        if req is None:
            raise NotFound("approval not found")
        if not self.approval_intact(req):
            raise Forbidden("this approval request failed its integrity check and cannot be decided")
        if req.status != "pending":
            raise ValueError(f"approval already {req.status}")
        if req.requested_by == actor.name:
            raise Forbidden("maker-checker: the requester cannot approve their own request")
        me = self.s.query(Principal).filter_by(name=actor.name).one_or_none()
        if me is not None and me.created_by == req.requested_by:
            raise Forbidden("maker-checker: this approver credential was issued by the requester")
        from certadillo.integrations import servicenow

        servicenow.check_approver(self, req, actor)
        if approve:
            self._still_valid(req)
            needed = int((req.payload or {}).get("required_approvals", 1))
            if needed > 1:
                # Some requests (a CA rollover asked for by housekeeping, with no
                # human requester) need several different approvers instead.
                p = dict(req.payload)
                given = list(p.get("approved_by") or [])
                if actor.name in given:
                    raise Forbidden("dual control: this approver has already approved; a different one must")
                given.append(actor.name)
                p["approved_by"] = given
                req.payload = p
                if len(given) < needed:
                    record(self.s, actor.name, "approval.partial", f"approval:{req.id}",
                           {"action": req.action, "comment": comment, "approvals": len(given), "needed": needed})
                    return req
        req.status = "approved" if approve else "rejected"
        req.decided_by = actor.name
        req.decided_at = datetime.now(timezone.utc)
        req.comment = comment
        record(self.s, actor.name, f"approval.{req.status}", f"approval:{req.id}", {"action": req.action, "comment": comment})
        if approve:
            self._execute(req)
        elif req.action == "onboard_prod_app":
            app = self.s.get(App, req.payload["app_id"])
            app.status = "rejected"
        elif req.action == "code_sign":
            from certadillo.codesign import service as codesign

            codesign.reject(self, req.payload["request_id"], actor.name)
        servicenow.on_decision(self, req)
        return req

    def _still_valid(self, req: ApprovalRequest) -> None:
        """An approval is a decision about the world as it was when it was asked.
        Refuse to carry it out if the app or the requester changed since."""
        p = req.payload or {}
        if req.action in ("onboard_prod_app", "issue_certificate", "add_est_trust_anchor", "codesign_key_create"):
            app = self.s.get(App, p.get("app_id"))
            want = "pending_approval" if req.action == "onboard_prod_app" else "active"
            if app is None or app.status != want:
                raise Forbidden(f"the app is no longer {want.replace('_', ' ')}; this request cannot be approved")
        if req.action == "assign_certificate":
            c = self.s.get(Certificate, p.get("certificate_id"))
            if c is None or c.app_id is not None or self.s.get(App, p.get("app_id")) is None:
                raise Forbidden("the certificate has been assigned since, or the app is gone; this request "
                                "cannot be approved")
        requester = self.s.query(Principal).filter_by(name=req.requested_by).one_or_none()
        if requester is not None and not requester.active:
            raise Forbidden("the requester's credential has been deactivated; this request cannot be approved")

    def _execute(self, req: ApprovalRequest) -> None:
        p = dict(req.payload)
        if req.action == "onboard_prod_app":
            app = self.s.get(App, p["app_id"])
            app.status = "active"
            record(self.s, req.decided_by, "app.activate", app.name, {"approval": req.id})
        elif req.action == "issue_certificate":
            from certadillo.policy.engine import TemplateRequest

            app = self.s.get(App, p["app_id"])
            csr = TemplateRequest.from_payload(p["template"]) if p.get("template") else \
                x509.load_pem_x509_csr(p["csr_pem"].encode())
            # pop_verified: the protocol front end checked proof of possession over the
            # client's original bytes before normalising the CSR (SCEP clients)
            decision = self._evaluate(csr, app, p["profile"], p.get("days"), p.get("hours"),
                                      pop_verified=bool(p.get("pop_verified")))
            if decision.upns:
                # Re-resolve the SID at issuance: the account may have been disabled
                # while the request waited for approval.
                self._apply_logon_sid(decision, app, p.get("protocol", "rest"))
            if self.policies["profiles"].get(p["profile"], {}).get("issuer") == "adcs":
                job = self._enqueue_adcs_issue(Actor(req.requested_by, "app", app.id), app, decision,
                                               p.get("csr_pem"), p.get("protocol", "rest"))
                p["adcs_job_id"] = job.id
                req.payload = p
                return
            row = self._sign(csr, decision, app, p.get("protocol", "rest"), Actor(req.requested_by, "app", app.id))
            if p.get("previous_id"):
                prev = self.s.get(Certificate, p["previous_id"])
                if prev is not None and prev.status == "active":
                    prev.status, prev.replaced_by = "superseded", row.id
            p["certificate_id"] = row.id
            req.payload = p
        elif req.action == "create_ca":
            parent = self.ca.get(p["parent"])
            alg = p.get("alg", "ec-p384")
            new = self.ca.create_subordinate(parent, p["name"], years=p.get("years", 5), alg=alg)
            new.standby = bool(p.get("standby"))
            new.successor_of = p.get("successor_of")
            new.owner = p.get("owner")
            self.ca.generate_crl(new)
            record(self.s, req.decided_by, "ca.create", p["name"],
                   {"parent": p["parent"], "approval": req.id, "alg": alg, "standby": new.standby,
                    "successor_of": new.successor_of, "approved_by": p.get("approved_by")})
        elif req.action == "assign_certificate":
            c = self.s.get(Certificate, p["certificate_id"])
            c.app_id = p["app_id"]
            record(self.s, req.decided_by, "certificate.assign", c.serial_hex,
                   {"app_id": p["app_id"], "approval": req.id, "proposed_by": req.requested_by})
        elif req.action == "create_campaign":
            from certadillo.enrollment import ari

            camp = ari.create_campaign(self.s, req.decided_by, p["name"], p["reason"], p["criteria"],
                                       p.get("renew_within_hours", 72), None, "superseded", False)
            p["campaign_id"] = getattr(camp, "id", None) if not isinstance(camp, dict) else camp.get("id")
            req.payload = p
        elif req.action == "add_est_trust_anchor":
            self._add_trust_anchor(req.requested_by, p)
        elif req.action == "policy_change":
            p.update(self._apply_policy_change(req.decided_by, p))
            req.payload = p
        elif req.action == "codesign_key_create":
            from certadillo.codesign import service as codesign

            p.update(codesign.create_key_now(self, req.requested_by, req.decided_by, p))
            req.payload = p
        elif req.action == "code_sign":
            from certadillo.codesign import service as codesign

            codesign.sign_now(self, p["request_id"], req.decided_by)
        elif req.action == "campaign_revoke_remaining":
            n = self._campaign_revoke(Actor(req.requested_by, "operator"), p["campaign_id"], "remaining",
                                      p.get("change_ref"))
            p["revoked"] = n
            req.payload = p

    # ------------------------------------------------------------- issuance
    def _logon_resolver(self):
        if self.directory_resolver is not None:
            return self.directory_resolver
        s = self.settings
        if not (s.adcs_ldap_url and s.adcs_ldap_user and s.adcs_ldap_base):
            raise PolicyError([("directory", "Windows logon needs CERTADILLO_ADCS_LDAP_URL, _USER, _PASSWORD, _BASE")])
        from certadillo.adcs.directory import DirectoryResolver

        self.directory_resolver = DirectoryResolver(s.adcs_ldap_url, s.adcs_ldap_user,
                                                    s.adcs_ldap_password or "", s.adcs_ldap_base)
        return self.directory_resolver

    def _apply_logon_sid(self, decision, app: App, protocol: str) -> bool:
        """Resolve the UPN's account SID and set decision.sid. Fails closed;
        refuses a disabled account. Returns True if the account is sensitive
        (adminCount=1) and issuance must go through a second approver."""
        from certadillo.adcs.directory import DirectoryError

        resolver = self._logon_resolver()
        upn = decision.upns[0]
        try:
            account = resolver.resolve_upn(upn)
        except DirectoryError as exc:
            v = [("directory", str(exc))]
            ISSUANCE_TOTAL.labels(profile=decision.profile, protocol=protocol, result="rejected").inc()
            record(self.s, "system", "certificate.rejected", app.name,
                   {"profile": decision.profile, "protocol": protocol, "violations": v})
            self.s.commit()
            raise PolicyError(v) from None
        if not account.enabled:
            v = [("account_disabled", f"account for {upn} is disabled")]
            ISSUANCE_TOTAL.labels(profile=decision.profile, protocol=protocol, result="rejected").inc()
            record(self.s, "system", "certificate.rejected", app.name,
                   {"profile": decision.profile, "protocol": protocol, "violations": v})
            self.s.commit()
            raise PolicyError(v)
        decision.sid = account.sid
        return account.admin_count

    def _evaluate(self, csr, app: App, profile: str, days=None, hours=None, prev_fp=None, pop_verified=False):
        """The profile's rules, then the app's policy folder on top."""
        from certadillo.policy import folders

        try:
            decision = self.engine.evaluate(csr, profile, app.allowed_domains, days, hours, prev_fp, pop_verified)
            return folders.apply(folders.effective(self.s, app.folder_id), decision, csr, days, hours)
        except PolicyError as e:
            # plain steps for the requester, from the same violations (policy/explain.py)
            if getattr(e, "explanation", None) is None and hasattr(csr, "subject"):
                from certadillo.policy.explain import from_csr

                try:
                    e.explanation = from_csr(csr, e.violations, app, profile,
                                             self.policies.get("profiles", {}).get(profile, {}))
                except Exception:  # noqa: BLE001 - an explanation must never hide the refusal
                    import logging

                    logging.getLogger("certadillo").exception("could not explain a policy refusal")
            raise

    def check_request(self, actor: Actor, app_id: int, csr_pem: str, profile: str | None = None,
                      days: int | None = None, hours: int | None = None) -> dict:
        """What request_certificate would decide for this CSR, without issuing,
        recording, counting or spending the app's rate limit. For people and
        read-only tools (the MCP server) that want to explain a refusal or
        test a CSR before sending it."""
        actor.require("admin", "operator", "approver", "auditor", "app")
        app = self.s.get(App, app_id)
        if app is None or (actor.role == "app" and actor.app_id != app_id):
            raise NotFound("app not found")
        profile = profile or app.profile
        out = {"app": app.name, "app_status": app.status, "profile": profile, "allowed": False, "violations": []}
        blocks = []
        if app.status != "active":
            blocks.append(("app_status", f"app is {app.status}"))
        if not integrity.verify(app):
            blocks.append(("app_integrity", "this app failed its integrity check (changed outside Certadillo)"))
        if profile != app.profile:
            blocks.append(("profile_not_onboarded", f"app is onboarded for '{app.profile}', not '{profile}'"))
        try:
            csr = x509.load_pem_x509_csr(csr_pem.encode())
        except (ValueError, AttributeError):
            blocks.append(("csr_format", "CSR is not valid PEM PKCS#10"))
            csr = None
        if csr is not None and profile in self.policies.get("profiles", {}):
            try:
                d = self._evaluate(csr, app, profile, days, hours)
                prof = self.policies["profiles"][profile]
                out["decision"] = {
                    "validity_days": round(d.validity.total_seconds() / 86400, 2), "dns_names": d.dns_names,
                    "uris": d.uris, "emails": d.emails, "upns": d.upns, "common_name": d.common_name,
                    "dual_control": d.dual_control,
                    "issuer": d.issuer or prof.get("issuer", "local"), "issuing_ca": d.ca,
                }
            except PolicyError as e:
                blocks.extend(e.violations)
        out["violations"] = [{"rule": r, "message": m} for r, m in blocks]
        out["allowed"] = not blocks
        if blocks:
            from certadillo.policy.explain import explain, from_csr

            prof = self.policies.get("profiles", {}).get(profile, {})
            out["explanation"] = (from_csr(csr, blocks, app, profile, prof) if csr is not None else
                                  explain(blocks, app=app.name, allowed_domains=app.allowed_domains,
                                          profile_name=profile, profile=prof))
        if out["allowed"] and out["decision"]["dual_control"]:
            out["note"] = "allowed, but issuance waits for a second person's approval"
        return out

    def request_certificate(self, actor: Actor, app_id: int, csr_pem: str | None, profile: str | None = None,
                            days: int | None = None, hours: int | None = None, protocol: str = "rest",
                            previous: Certificate | None = None,
                            pop_verified: bool = False, template=None) -> Certificate | ApprovalRequest:
        from certadillo.observability import tracing

        with tracing.span("certadillo.enrollment.request", app_id=app_id, profile=profile, protocol=protocol,
                          actor_role=actor.role, renewal=previous is not None) as sp:
            result = self._request_certificate(actor, app_id, csr_pem, profile, days, hours, protocol, previous,
                                               pop_verified, template)
            tracing.set_attrs(sp, outcome="pending_approval" if isinstance(result, ApprovalRequest) else "issued")
            return result

    def _request_certificate(self, actor: Actor, app_id: int, csr_pem: str | None, profile: str | None = None,
                            days: int | None = None, hours: int | None = None, protocol: str = "rest",
                            previous: Certificate | None = None,
                            pop_verified: bool = False, template=None) -> Certificate | ApprovalRequest:
        """pop_verified: the front end already checked the CSR signature over the
        client's original encoding (SCEP clients that emit non-DER CSRs).
        template: a TemplateRequest instead of a CSR (CMP), proof of possession
        already checked by the front end."""
        app = self.s.get(App, app_id)
        if app is None:
            raise NotFound("app not found")
        if actor.role == "app" and actor.app_id != app_id:
            raise Forbidden("an app credential can only request certificates for its own app")
        if actor.role not in ("app", "admin", "operator"):
            raise Forbidden("role cannot request certificates")
        if app.status != "active":
            raise Forbidden(f"app is {app.status}")
        if not integrity.verify(app):
            raise Forbidden("this app failed its integrity check (changed outside Certadillo)")
        from certadillo.ratelimit import check_issuance

        check_issuance(self.settings, app.name, actor.role)  # every protocol, whoever asks for this app
        profile = profile or app.profile
        if profile != app.profile:
            ISSUANCE_TOTAL.labels(profile=profile, protocol=protocol, result="rejected").inc()
            POLICY_VIOLATIONS.labels(rule="profile_not_onboarded").inc()
            violations = [("profile_not_onboarded", f"app is onboarded for '{app.profile}', not '{profile}'")]
            record(self.s, actor.name, "certificate.rejected", app.name,
                   {"profile": profile, "protocol": protocol, "violations": violations})
            self.s.commit()
            raise PolicyError(violations)
        if template is not None:
            csr = template
        else:
            try:
                csr = x509.load_pem_x509_csr(csr_pem.encode())
            except (ValueError, AttributeError):
                raise PolicyError([("csr_format", "CSR is not valid PEM PKCS#10")]) from None
        prev_fp = spki_sha256(x509.load_pem_x509_certificate(previous.pem.encode())) if previous else None
        try:
            decision = self._evaluate(csr, app, profile, days, hours, prev_fp, pop_verified)
        except PolicyError as e:
            ISSUANCE_TOTAL.labels(profile=profile, protocol=protocol, result="rejected").inc()
            for rule, _ in e.violations:
                POLICY_VIOLATIONS.labels(rule=rule).inc()
            record(self.s, actor.name, "certificate.rejected", app.name,
                   {"profile": profile, "protocol": protocol, "violations": e.violations})
            self.s.commit()  # keep the rejection in the audit trail
            raise
        if decision.upns:
            # Resolve the account SID from the directory (never the request). A
            # sensitive account forces dual control regardless of the profile.
            admin_count = self._apply_logon_sid(decision, app, protocol)
            if admin_count:
                decision.dual_control = True
        if decision.dual_control:
            ISSUANCE_TOTAL.labels(profile=profile, protocol=protocol, result="pending_approval").inc()
            return self._request_approval(actor, "issue_certificate", {
                "app_id": app.id, "csr_pem": csr_pem, "template": template.to_payload() if template else None,
                "profile": profile, "days": days, "hours": hours,
                "protocol": protocol, "previous_id": previous.id if previous else None,
                "pop_verified": pop_verified,
            })
        if self.policies["profiles"].get(profile, {}).get("issuer") == "adcs":
            return self._enqueue_adcs_issue(actor, app, decision, csr_pem, protocol)
        row = self._sign(csr, decision, app, protocol, actor)
        if previous is not None:
            previous.status = "superseded"
            previous.replaced_by = row.id
            record(self.s, actor.name, "certificate.renew", previous.serial_hex, {"new_serial": row.serial_hex})
        return row

    def _sign(self, csr, decision, app: App, protocol: str, actor: Actor) -> Certificate:
        issuer = decision.issuer or self.policies["profiles"][decision.profile].get("issuer", "local")
        if issuer == "local":
            row = self.ca.issue(csr, decision, ca=self.ca.get(decision.ca) if decision.ca else None, app_id=app.id)
        else:
            backend = get_backend(issuer)
            if backend is None:
                raise RuntimeError(f"issuer backend '{issuer}' is not configured")
            result = backend.sign(csr, decision)
            leaf, chain = result[0], result[1]
            _check_upstream(leaf, csr, decision, issuer)
            row = Certificate(app_id=app.id, profile=decision.profile, source="issued", backend=issuer,
                              backend_ref=result[2] if len(result) > 2 else None,
                              chain_pem="".join(c.public_bytes(serialization.Encoding.PEM).decode() for c in chain),
                              **cert_row_fields(leaf))
            self.s.add(row)
            self.s.flush()
        row.protocol = protocol
        ISSUANCE_TOTAL.labels(profile=decision.profile, protocol=protocol, result="issued").inc()
        detail = {"app": app.name, "profile": decision.profile, "protocol": protocol, "backend": row.backend,
                  "sans": row.sans, "not_after": row.not_after.isoformat()}
        if as_utc(row.not_after) - as_utc(row.not_before) < decision.validity:
            # cut short to the issuing CA's own expiry (IssuanceTruncated alert)
            detail["truncated_from_days"] = decision.validity.days
        record(self.s, actor.name, "certificate.issue", row.serial_hex, detail)
        return row

    def renew(self, actor: Actor, cert_id: int, csr_pem: str, protocol: str = "rest") -> Certificate | ApprovalRequest:
        prev = self.s.get(Certificate, cert_id)
        if prev is None or prev.source != "issued":
            raise NotFound("certificate not found or not issued here")
        if prev.status != "active":
            raise ValueError(f"certificate is {prev.status}")
        return self.request_certificate(actor, prev.app_id, csr_pem, prev.profile, protocol=protocol, previous=prev)

    def revoke(self, actor: Actor, cert_id: int, reason: str, change_ref: str | None = None) -> Certificate:
        row = self.s.get(Certificate, cert_id)
        if row is None:
            raise NotFound("certificate not found")
        if actor.role == "app":
            if row.app_id != actor.app_id:
                raise Forbidden("an app can only revoke its own certificates")
        else:
            actor.require("admin", "operator")
        app = self.s.get(App, row.app_id) if row.app_id else None
        if app and app.environment == "prod" and actor.role != "app" and reason != "key_compromise" and not change_ref:
            raise PolicyError([("change_ref", "production revocations need a change ticket reference")])
        if row.backend == "adcs":
            from certadillo.adcs import gateway

            prof = self.policies["profiles"].get(row.profile, {}) if row.profile else {}
            gateway.enqueue_revoke(self.s, row, reason, prof.get("adcs_ca"), actor.name)
            row.status, row.revoked_at, row.revocation_reason = "revoked", datetime.now(timezone.utc), reason
        elif row.backend != "local":
            backend = get_backend(row.backend)
            if backend is None:
                raise RuntimeError(f"backend {row.backend} not configured")
            try:
                backend.revoke(row.serial_hex, reason, ref=row.backend_ref, cert_pem=row.pem)
            except TypeError:  # an older backend with the two-argument signature
                backend.revoke(row.serial_hex, reason)
            row.status, row.revoked_at, row.revocation_reason = "revoked", datetime.now(timezone.utc), reason
        else:
            self.ca.revoke(row, reason)
            # publish a fresh CRL right away; OCSP already answers from live state
            self.ca.generate_crl(self.s.get(CertificateAuthority, row.ca_id))
        REVOCATIONS.labels(reason=reason).inc()
        record(self.s, actor.name, "certificate.revoke", row.serial_hex, {"reason": reason, "change_ref": change_ref})
        return row

    # ------------------------------------------------------------- AD CS gateway
    def _enqueue_adcs_issue(self, actor: Actor, app: App, decision, csr_pem: str | None, protocol: str):
        from certadillo.adcs import gateway

        if not csr_pem:
            raise PolicyError([("adcs_csr", "the AD CS gateway needs a PKCS#10 CSR (not a CMP template)")])
        prof = self.policies["profiles"].get(decision.profile, {})
        job = gateway.enqueue_issue(self.s, app.id, decision.profile, csr_pem,
                                    prof.get("adcs_ca"), prof.get("adcs_template"), actor.name)
        ISSUANCE_TOTAL.labels(profile=decision.profile, protocol=protocol, result="gateway_queued").inc()
        record(self.s, actor.name, "adcs.job.issue", f"job:{job.id}",
               {"app": app.name, "profile": decision.profile, "template": prof.get("adcs_template")})
        return job

    def gateway_claim(self, actor: Actor, limit: int = 10):
        from certadillo.adcs import gateway

        actor.require("admin", "gateway")
        jobs = gateway.claim(self.s, actor.name, limit)
        record(self.s, actor.name, "adcs.gateway.claim", "gateway", {"count": len(jobs)})
        return jobs

    def gateway_complete(self, actor: Actor, job_id: int, *, certificate_pem: str | None = None,
                         chain_pem: str | None = None, error: str | None = None, certificates: list | None = None):
        """The gateway reports a job's outcome. issue -> ingest the certificate;
        revoke -> mark done; inventory -> ingest the certificates it found."""
        from certadillo.adcs import gateway

        actor.require("admin", "gateway")
        job = self.s.get(AdcsJob, job_id)
        if job is None:
            raise NotFound("job not found")
        if job.status in ("done", "failed"):
            raise PolicyError([("job_state", f"job {job_id} is already {job.status}")])
        if error:
            gateway.fail(self.s, job, error)
            record(self.s, actor.name, "adcs.job.failed", f"job:{job.id}", {"type": job.job_type, "error": error[:200]})
            return job

        if job.job_type == "issue":
            cert = x509.load_pem_x509_certificate(certificate_pem.encode())
            row, _findings, _new = self.ingest(actor.name, cert, "issued",
                                               f"adcs:{job.adcs_ca or 'ca'}", app_id=job.app_id)
            row.backend = "adcs"
            row.profile = job.profile
            job.certificate_id = row.id
            job.result_cert_pem = certificate_pem
            job.result_chain_pem = chain_pem
        elif job.job_type == "revoke":
            pass  # the gateway carried it out on the CA; our row was marked at request time
        elif job.job_type == "inventory":
            self._ingest_inventory(actor.name, job, certificates or [])
        job.status = "done"
        job.completed_at = datetime.now(timezone.utc)
        self.s.flush()
        record(self.s, actor.name, "adcs.job.done", f"job:{job.id}", {"type": job.job_type})
        return job

    def _ingest_inventory(self, actor_name: str, job: AdcsJob, certificates: list) -> None:
        """Ingest certificates an inventory job pulled from a Microsoft CA. Each
        item is {certificate_pem, template?}. A template maps to an app when a
        profile names it, so ownership follows onboarding."""
        template_to_app = {}
        for a in self.s.query(App).all():
            prof = self.policies["profiles"].get(a.profile, {})
            if prof.get("issuer") == "adcs" and prof.get("adcs_template"):
                template_to_app[prof["adcs_template"]] = a.id
        for item in certificates:
            pem = item.get("certificate_pem") if isinstance(item, dict) else item
            if not pem:
                continue
            cert = x509.load_pem_x509_certificate(pem.encode())
            app_id = template_to_app.get(item.get("template")) if isinstance(item, dict) else None
            self.ingest(actor_name, cert, "imported", f"adcs:{job.adcs_ca or 'ca'}", app_id=app_id)

    def request_inventory(self, actor: Actor, ca: str):
        from certadillo.adcs import gateway

        actor.require("admin", "operator")
        job = gateway.enqueue_inventory(self.s, ca, actor.name)
        record(self.s, actor.name, "adcs.job.inventory", f"job:{job.id}", {"ca": ca})
        return job

    # ------------------------------------------------------------- renewal campaigns (ARI)
    def create_campaign(self, actor: Actor, name: str, reason: str, criteria: dict, renew_within_hours: int = 24,
                        explanation_url: str | None = None, revocation_reason: str = "superseded",
                        immediate: bool = False):
        from certadillo.ca.authority import REASONS
        from certadillo.enrollment import ari

        actor.require("admin", "operator")
        if revocation_reason not in REASONS:
            raise ValueError(f"unknown revocation reason {revocation_reason}")
        return ari.create_campaign(self.s, actor.name, name, reason, criteria, renew_within_hours, explanation_url,
                                   revocation_reason, immediate)

    # ------------------------------------------------------------- crypto-agility drills
    def start_drill(self, actor: Actor, name: str, target_ca: str, source_cas: list[str] | None = None,
                    renew_within_hours: int = 72, immediate: bool = False):
        from certadillo.ca import agility

        actor.require("admin", "operator")
        return agility.start(self, actor.name, name, target_ca, source_cas, renew_within_hours, immediate)

    def close_drill(self, actor: Actor, drill_id: int) -> dict:
        from certadillo.ca import agility
        from certadillo.db import AgilityDrill

        actor.require("admin", "operator")
        drill = self.s.get(AgilityDrill, drill_id)
        if drill is None:
            raise NotFound("drill not found")
        return agility.close(self, actor.name, drill)

    def campaign_revoke(self, actor: Actor, campaign_id: int, which: str, change_ref: str | None = None):
        """which = 'replaced': revoke certificates that already have a successor,
        so nothing breaks. which = 'remaining': the hard cutoff for everything
        else, which can take services down, so it needs a second person."""
        actor.require("admin", "operator")
        if which == "remaining":
            return self._request_approval(actor, "campaign_revoke_remaining",
                                          {"campaign_id": campaign_id, "change_ref": change_ref})
        return self._campaign_revoke(actor, campaign_id, which, change_ref)

    def _campaign_revoke(self, actor: Actor, campaign_id: int, which: str, change_ref: str | None) -> int:
        from certadillo.db import RenewalAdvice, RenewalCampaign, as_utc
        from certadillo.enrollment import ari

        camp = self.s.get(RenewalCampaign, campaign_id)
        if camp is None:
            raise NotFound("campaign not found")
        since = as_utc(camp.created_at)
        n = 0
        for adv in self.s.query(RenewalAdvice).filter_by(campaign_id=camp.id).all():
            c = self.s.get(Certificate, adv.certificate_id)
            if c.status == "revoked":
                continue
            has_successor = ari.replacement_for(self.s, c, since) is not None
            if (which == "replaced") != has_successor:
                continue
            self.revoke(actor, c.id, camp.revocation_reason, change_ref)
            adv.revoked_by_campaign = True
            n += 1
        record(self.s, actor.name, f"renewal_campaign.revoke_{which}", f"campaign:{camp.id}",
               {"revoked": n, "reason": camp.revocation_reason, "change_ref": change_ref})
        return n

    # ------------------------------------------------------------- SSH
    def issue_ssh(self, actor: Actor, public_key: str, cert_type: str, principals: list[str], key_id: str,
                  hours: int | None = None, days: int | None = None, source_address: str | None = None):
        actor.require("admin", "operator", "app")
        row = self.ssh.issue(public_key, cert_type, principals, key_id, hours, days,
                             app_id=actor.app_id, source_address=source_address)
        record(self.s, actor.name, "ssh.issue", key_id, {"type": cert_type, "principals": principals,
                                                        "valid_before": row.valid_before.isoformat()})
        return row

    # ------------------------------------------------------------- inventory
    def ingest(self, actor_name: str, cert: x509.Certificate, source: str, location: str | None = None,
               app_id: int | None = None) -> tuple[Certificate, list[tuple[str, str]], bool]:
        fields = cert_row_fields(cert)
        existing = self.s.query(Certificate).filter_by(fingerprint_sha256=fields["fingerprint_sha256"]).one_or_none()
        now = datetime.now(timezone.utc)
        # Publicly trusted TLS certificates carry embedded Certificate Transparency
        # SCTs; private enterprise certificates do not.
        try:
            cert.extensions.get_extension_for_class(x509.PrecertificateSignedCertificateTimestamps)
            is_public = True
        except (x509.ExtensionNotFound, ValueError):
            is_public = False
        findings = grade_certificate(cert, self.policies, is_public)
        if existing:
            existing.last_seen = now
            if location and not existing.location:
                existing.location = location
            self._retire_replaced(actor_name, existing, source, location)
            return existing, findings, False
        row = Certificate(source=source, location=location, app_id=app_id, last_seen=now, **fields)
        self.s.add(row)
        self.s.flush()
        self._retire_replaced(actor_name, row, source, location)
        record(self.s, actor_name, f"certificate.{source}", row.serial_hex, {
            "location": location, "cn": row.common_name, "not_after": row.not_after.isoformat(),
            "findings": [f[0] for f in findings],
        })
        return row, findings, True

    def _retire_replaced(self, actor_name: str, current: Certificate, source: str, location: str | None) -> None:
        """A scan that sees a different certificate at the same endpoint means the
        old one was replaced there; stop tracking (and alerting on) the old one."""
        if source != "discovered" or not location:
            return
        stale = (
            self.s.query(Certificate)
            .filter(Certificate.location == location, Certificate.source == "discovered",
                    Certificate.status == "active", Certificate.id != current.id)
            .all()
        )
        for old in stale:
            old.status = "superseded"
            old.replaced_by = current.id
            record(self.s, actor_name, "certificate.replaced_at_endpoint", old.serial_hex,
                   {"location": location, "new_serial": current.serial_hex})


def _check_upstream(leaf: x509.Certificate, csr, decision, issuer: str) -> None:
    """Do not take an upstream CA's word for it: the certificate must carry the
    requested key and no name the policy did not approve."""
    from cryptography.hazmat.primitives import serialization as ser

    spki = ser.Encoding.DER, ser.PublicFormat.SubjectPublicKeyInfo
    if leaf.public_key().public_bytes(*spki) != csr.public_key().public_bytes(*spki):
        raise RuntimeError(f"issuer {issuer} returned a certificate for a different key")
    try:
        names = set(leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
                    .get_values_for_type(x509.DNSName))
    except x509.ExtensionNotFound:
        names = set()
    extra = names - set(decision.dns_names)
    if extra:
        raise RuntimeError(f"issuer {issuer} added names the policy did not approve: {sorted(extra)}")
