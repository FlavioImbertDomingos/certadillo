"""Renewal paths that depend on themselves.

The outage this guards against: every certificate renews automatically, then
an intermediate expires, and the tool that would fix it cannot log in, because
its own credential (a Vault login certificate, a database client certificate,
the TLS certificate of a peer it must reach) chains to the CA that just
expired. Nothing can be renewed until someone fixes it by hand, in the worst
possible hour.

This module finds Certadillo's own credentials and connections that chain to
one of Certadillo's own CAs:

- CA bundles it trusts for its own connections (CERTADILLO_VAULT_CACERT,
  CERTADILLO_AUDIT_SHIP_CACERT, sslrootcert in the database URL): if one holds
  a Certadillo CA, that peer's TLS certificate comes from Certadillo;
- certificate files it cannot find by itself, listed in
  CERTADILLO_SELF_DEPENDENCY_FILES (Vault Agent's login certificate, the
  proxy's TLS certificate for Certadillo, a database client certificate);
- with `probe=True`, the certificate each HTTPS peer it relies on presents
  (Vault, the IdP, audit sinks, its own BASE_URL), through the egress
  allow-list.
"""
from __future__ import annotations

import logging
import socket
import ssl
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from cryptography import x509
from cryptography.exceptions import InvalidSignature

log = logging.getLogger("certadillo.selfdeps")


@dataclass
class Dependency:
    what: str          # the credential or connection, in words
    source: str        # setting, file or URL it was found through
    how: str           # trusts | issued_by
    ca: str            # the Certadillo CA it depends on
    ca_not_after: datetime
    subject: str = ""

    def as_dict(self) -> dict:
        return {**self.__dict__, "ca_not_after": self.ca_not_after.isoformat()}

    def sentence(self) -> str:
        verb = ("trusts only certificates from" if self.how == "trusts" else "uses a certificate issued by")
        return (f"{self.what} ({self.source}) {verb} Certadillo CA {self.ca}, which expires "
                f"{self.ca_not_after:%Y-%m-%d}")


def _own_cas(session) -> list[tuple[str, x509.Certificate]]:
    from certadillo.db import CertificateAuthority

    return [(ca.name, x509.load_pem_x509_certificate(ca.cert_pem.encode()))
            for ca in session.query(CertificateAuthority).all()]


def _issued_by(cert: x509.Certificate, cas) -> tuple[str, x509.Certificate] | None:
    for name, ca in cas:
        if cert.issuer != ca.subject:
            continue
        try:
            cert.verify_directly_issued_by(ca)
            return name, ca
        except (ValueError, TypeError, InvalidSignature):  # same name, different key: not this CA
            continue
    return None


def _same(cert: x509.Certificate, cas) -> tuple[str, x509.Certificate] | None:
    for name, ca in cas:
        if cert == ca:
            return name, ca
    return None


def _load(path: str) -> list[x509.Certificate]:
    data = Path(path).read_bytes()
    try:
        return x509.load_pem_x509_certificates(data)
    except ValueError:
        return [x509.load_der_x509_certificate(data)]


def check_bundle(what: str, source: str, path: str, cas) -> list[Dependency]:
    """A file of certificates: a CA bundle trusted for a connection, or a
    credential (leaf, possibly with its chain)."""
    out = []
    try:
        certs = _load(path)
    except (OSError, ValueError) as exc:
        log.warning("self-dependency check could not read %s (%s): %s", path, source, exc)
        return out
    for cert in certs:
        hit = _same(cert, cas)
        how = "trusts"
        if hit is None:
            hit = _issued_by(cert, cas)
            how = "issued_by"
        if hit is not None:
            out.append(Dependency(what, source, how, hit[0], hit[1].not_valid_after_utc,
                                  cert.subject.rfc4514_string()))
            break  # one finding per file is enough
    return out


def _db_files(db_url: str | None) -> list[tuple[str, str]]:
    if not db_url:
        return []
    q = parse_qs(urlsplit(db_url).query)
    out = []
    for key, what in (("sslrootcert", "database server TLS"), ("sslcert", "database client certificate"),
                      ("ssl_ca", "database server TLS"), ("ssl_cert", "database client certificate")):
        for v in q.get(key, []):
            out.append((what, f"{key} in CERTADILLO_DB_URL", v))
    return out


def probe_targets(settings) -> list[tuple[str, str]]:
    """(what, https URL) for each peer Certadillo itself relies on."""
    out = [("Certadillo's own TLS endpoint", settings.base_url)]
    if getattr(settings, "vault_addr", None):
        out.append(("Vault", settings.vault_addr))
    for attr, what in (("oidc_issuer", "the identity provider"), ("oidc_jwks_uri", "the identity provider's JWKS")):
        if getattr(settings, attr, None):
            out.append((what, getattr(settings, attr)))
    for sink in getattr(settings, "audit_ship", None) or []:
        if sink.startswith("https://"):
            out.append(("an audit sink", sink))
    return [(w, u) for w, u in out if u and u.startswith("https://")]


def _peer_certs(url: str, timeout: float = 3.0) -> list[x509.Certificate]:
    parts = urlsplit(url)
    host, port = parts.hostname, parts.port or 443
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE  # we read what the peer presents; nothing is sent
    with socket.create_connection((host, port), timeout=timeout) as raw, \
            ctx.wrap_socket(raw, server_hostname=host) as tls:
        chain = getattr(tls, "get_unverified_chain", None)  # Python 3.13+
        if chain is not None:
            return [x509.load_der_x509_certificate(c) for c in chain() or [] if isinstance(c, bytes)]
        der = tls.getpeercert(binary_form=True)
        return [x509.load_der_x509_certificate(der)] if der else []


def check_probe(what: str, url: str, cas, fetch=_peer_certs) -> list[Dependency]:
    from certadillo import egress

    try:
        egress.check(url, "self-dependency")
        certs = fetch(url)
    except Exception as exc:  # noqa: BLE001 - an unreachable peer is another alert's business
        log.info("self-dependency probe of %s skipped: %s", url, exc)
        return []
    for cert in certs:
        hit = _same(cert, cas) or _issued_by(cert, cas)
        if hit is not None:
            return [Dependency(f"{what} presents a TLS certificate that", url, "issued_by", hit[0],
                               hit[1].not_valid_after_utc, cert.subject.rfc4514_string())]
    return []


def find(session, settings, probe: bool = False, fetch=_peer_certs) -> list[Dependency]:
    cas = _own_cas(session)
    if not cas:
        return []
    files: list[tuple[str, str, str]] = []
    if getattr(settings, "vault_cacert", None):
        files.append(("Vault's TLS", "CERTADILLO_VAULT_CACERT", settings.vault_cacert))
    if getattr(settings, "audit_ship_cacert", None):
        files.append(("the audit sink's TLS", "CERTADILLO_AUDIT_SHIP_CACERT", settings.audit_ship_cacert))
    files += _db_files(getattr(settings, "db_url", None))
    for path in getattr(settings, "self_dependency_files", None) or []:
        files.append((f"credential file {Path(path).name}", "CERTADILLO_SELF_DEPENDENCY_FILES", path))
    out: list[Dependency] = []
    for what, source, path in files:
        out += check_bundle(what, source, path, cas)
    if probe:
        for what, url in probe_targets(settings):
            out += check_probe(what, url, cas, fetch)
    return out


def warn_at_startup(session, settings) -> list[Dependency]:
    """Log each file-based finding once at startup (no network calls)."""
    deps = find(session, settings, probe=False)
    for d in deps:
        log.warning("self-dependency: %s; if that CA expires, Certadillo may be unable to renew it. "
                    "See docs/guide/30-self-dependency.md", d.sentence())
    return deps


# Peers are probed by housekeeping, not on every alert evaluation: the last
# result is kept here for the evaluator.
_probed: dict = {"at": None, "deps": []}


def refresh_probes(session, settings, fetch=_peer_certs) -> list[Dependency]:
    cas = _own_cas(session)
    deps: list[Dependency] = []
    if cas:
        for what, url in probe_targets(settings):
            deps += check_probe(what, url, cas, fetch)
    _probed.update(at=datetime.now(timezone.utc), deps=deps)
    return deps


def current(session, settings) -> list[Dependency]:
    """File findings now, plus the last probe results."""
    return find(session, settings, probe=False) + list(_probed["deps"])
