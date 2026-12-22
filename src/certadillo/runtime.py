"""Process-wide wiring: settings, database, key store, policies, bootstrap."""
from __future__ import annotations

import logging
from contextlib import contextmanager
from dataclasses import dataclass, field

from certadillo import db
from certadillo.config import Settings, get_settings
from certadillo.crypto.signers import build_keystore
from certadillo.db import CertificateAuthority, Principal
from certadillo.observability.metrics import register_inventory_collector
from certadillo.policy.engine import load_policies
from certadillo.services import Platform, hash_key

log = logging.getLogger("certadillo")


@dataclass
class Runtime:
    settings: Settings
    policies: dict
    keystore: object
    discovery_sources: dict = field(default_factory=dict)

    @contextmanager
    def platform(self):
        session = db.get_session()
        try:
            yield Platform(session, self.settings, self.policies, self.keystore)
            session.commit()
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()


_rt: Runtime | None = None
# the settings of a runtime that is being built: code that runs during startup
# (Vault Transit key creation, issuer checks) must see these, not start another
_starting: Settings | None = None


def current_settings() -> Settings | None:
    """The settings in force, without ever building a runtime: those of the
    runtime being started, else of the running one, else None."""
    return _starting or (_rt.settings if _rt is not None else None)


def init_runtime(settings: Settings | None = None) -> Runtime:
    global _starting
    settings = settings or get_settings()
    _starting = settings
    try:
        return _init_runtime(settings)
    finally:
        _starting = None


def _init_runtime(settings: Settings) -> Runtime:
    global _rt
    db.init_db(settings.db_url, settings.db_auto_migrate, settings.db_schema)
    from certadillo import integrity

    integrity.configure(settings)
    rt = Runtime(settings=settings, policies=load_policies(settings.policy_file), keystore=build_keystore(settings))
    from certadillo.ca.issuers import register_from_policies

    register_from_policies(rt.policies, settings)
    from certadillo.discovery.sources import configured

    rt.discovery_sources = configured(rt.policies, settings)
    from certadillo.audit.shipping import check_config, signing_key

    check_config(settings)  # a mistyped sink stops startup instead of silently shipping nowhere
    if settings.audit_ship:
        signing_key(settings)  # created (or unlocked) now, so a wrong passphrase fails at startup
    register_inventory_collector(db.get_session)
    bootstrap(rt)
    try:
        from certadillo import selfdeps

        with rt.platform() as p:
            selfdeps.warn_at_startup(p.s, settings)
    except Exception:  # noqa: BLE001 - a warning must never stop startup
        logging.getLogger("certadillo").exception("self-dependency check failed")
    _rt = rt
    return rt


def get_runtime() -> Runtime:
    if _rt is None:
        return init_runtime()
    return _rt


def bootstrap(rt: Runtime) -> None:
    from certadillo import integrity
    from certadillo.crypto.fieldcipher import backfill_encrypted_fields

    with rt.platform() as p:
        s = p.s
        # once per deployment: seal rows written before sealing existed, then enforce
        integrity.backfill(s, rt.settings)
        backfill_encrypted_fields(p)
        for raw, name, role in (
            (rt.settings.bootstrap_admin_key, "bootstrap-admin", "admin"),
            (rt.settings.bootstrap_approver_key, "bootstrap-approver", "approver"),
        ):
            if raw and not s.query(Principal).filter_by(key_hash=hash_key(raw)).first():
                p.create_principal(None, name, role, raw_key=raw)
        if rt.settings.auto_init_ca and not s.query(CertificateAuthority).first():
            init_hierarchy(p)


def init_hierarchy(p: Platform) -> None:
    from certadillo.audit.log import record

    root = p.ca.create_root("root-ca")
    issuing = p.ca.create_subordinate(root, "issuing-ca-1")
    p.ca.generate_crl(root, next_update_hours=24 * 30)
    p.ca.generate_crl(issuing)
    record(p.s, "system", "ca.init", "root-ca", {"issuing": issuing.name, "signer": issuing.signer_type})
    log.info("CA hierarchy created", extra={"root": root.subject, "issuing": issuing.subject})
