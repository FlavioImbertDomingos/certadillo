"""Root rollover: a new root, cross-signed by the old one.

A root is built into trust stores, apps and devices that Certadillo does not
control, so it cannot simply be swapped like an issuing CA. The new root is
published alongside two link certificates:

- the cross certificate: the new root's name and key, signed by the old root.
  A client that trusts only the old root still validates a chain that ends in
  it, so the new hierarchy works everywhere from the first day;
- the reverse link: the old root's name and key, signed by the new root, for
  clients that already trust only the new root but still meet old chains.

Path length. Through the cross certificate, a leaf's path below the old root
has two CAs (the cross certificate and the issuing CA), and through the reverse
link, two below the new root. Strict validators (OpenSSL among them) enforce a
root's own path length, so a root limited to 1, as Certadillo's roots were
until root rollover existed, cannot vouch for the new hierarchy that way. So:

- a successor root is made with path length 2 (SUCCESSOR_PATH_LENGTH): its
  reverse link works, and so does its own cross certificate at the next
  rollover;
- when the old root's limit rules the cross path out, the new root starts on
  standby: issuing CAs stay under the old root until an admin activates the
  new one (`certadillo ca root-activate OLD`), once trust stores have it.

Clients then move to the new root at their own pace, years before the old one
expires. Issuing CA successors are made under the new root from then on
(see rollover.py), and the chains Certadillo hands out carry the cross
certificate while the old root is still valid.

Online roots roll over with `certadillo ca root-rollover`. An offline root's
key never reaches the server: `certadillo offline-root init --cn` makes the
new root, `offline-root cross-sign` signs each link certificate on the
offline machine, and `certadillo ca import-root` publishes the result.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.hazmat.primitives import serialization

from certadillo.crypto.signers import sign_x509


class RootRolloverError(ValueError):
    pass


SUCCESSOR_PATH_LENGTH = 2


def cross_path_works(old: x509.Certificate) -> bool:
    """Whether a client that trusts only `old` can reach an issuing CA under
    its successor through the cross certificate (two CAs below `old`)."""
    pl = old.extensions.get_extension_for_class(x509.BasicConstraints).value.path_length
    return pl is None or pl >= 2


def _ku() -> x509.KeyUsage:
    return x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=False,
                         data_encipherment=False, key_agreement=False, key_cert_sign=True, crl_sign=True,
                         encipher_only=False, decipher_only=False)


def link_builder(issuer: x509.Certificate, subject: x509.Certificate) -> x509.CertificateBuilder:
    """A CA certificate for `subject`'s name and key, to be signed by `issuer`.
    It lives as long as the shorter of the two, keeps the subject's path
    length, and identifies both keys, so path building can follow it either
    way."""
    if subject.subject == issuer.subject:
        raise RootRolloverError("the new root must have a different name from the old one "
                                "(clients tell the two apart by name)")
    pl = subject.extensions.get_extension_for_class(x509.BasicConstraints).value.path_length
    now = datetime.now(timezone.utc)
    return (x509.CertificateBuilder()
            .subject_name(subject.subject).issuer_name(issuer.subject).public_key(subject.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=5))
            .not_valid_after(min(subject.not_valid_after_utc, issuer.not_valid_after_utc))
            .add_extension(x509.BasicConstraints(ca=True, path_length=pl), critical=True)
            .add_extension(_ku(), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(subject.public_key()), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer.public_key()), critical=False))


def pem(cert: x509.Certificate) -> str:
    return cert.public_bytes(serialization.Encoding.PEM).decode()


def check_links(old: x509.Certificate, new: x509.Certificate, cross: x509.Certificate | None,
                link: x509.Certificate | None) -> None:
    """The cross certificate is the new root's key signed by the old root; the
    reverse link is the old root's key signed by the new root."""
    spki = (serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    for what, c, subj, iss in (("cross certificate", cross, new, old), ("reverse link", link, old, new)):
        if c is None:
            continue
        if c.subject != subj.subject or c.public_key().public_bytes(*spki) != subj.public_key().public_bytes(*spki):
            raise RootRolloverError(f"the {what} is not for {subj.subject.rfc4514_string()}'s key")
        try:
            c.verify_directly_issued_by(iss)
        except Exception as exc:  # noqa: BLE001 - name or signature mismatch
            raise RootRolloverError(f"the {what} is not signed by {iss.subject.rfc4514_string()}: {exc}") from None


def roll_online(p, old_name: str, new_name: str, years: int = 20, alg: str | None = None,
                operator: str = "", witness: str = "") -> dict:
    """Create a new root next to an online one, and both link certificates.
    Run in a key ceremony with a ceremony token: the application's own
    credentials should not be able to sign with a root."""
    from certadillo.services import assert_people

    assert_people(p.s, operator, witness)
    from certadillo.audit.log import record
    from certadillo.ca.rollover import key_alg

    old = p.ca.get(old_name)
    if not old.is_root:
        raise RootRolloverError(f"{old_name} is not a root")
    if old.signer_type == "offline":
        raise RootRolloverError(f"{old_name} is an offline root: run `certadillo offline-root init --cn` and "
                                "`offline-root cross-sign` on the offline machine, then `certadillo ca import-root`")
    if p.s.query(type(old)).filter_by(successor_of=old_name).first():
        raise RootRolloverError(f"{old_name} already has a successor root")
    old_cert = x509.load_pem_x509_certificate(old.cert_pem.encode())
    new = p.ca.create_root(new_name, years=years, alg=alg or key_alg(old_cert),
                           common_name=f"{p.settings.org_name} Root CA {_generation(new_name)}",
                           path_length=SUCCESSOR_PATH_LENGTH)
    new_cert = x509.load_pem_x509_certificate(new.cert_pem.encode())
    cross = sign_x509(link_builder(old_cert, new_cert), p.ca.signer_for(old))
    link = sign_x509(link_builder(new_cert, old_cert), p.ca.signer_for(new))
    check_links(old_cert, new_cert, cross, link)
    new.successor_of, new.owner = old_name, old.owner
    new.cross_cert_pem, old.link_cert_pem = pem(cross), pem(link)
    new.standby = not cross_path_works(old_cert)
    p.s.flush()
    record(p.s, f"ceremony:{operator}" if operator else "cli", "ca.root.rollover", new_name,
           {"previous": old_name, "operator": operator, "witness": witness, "key_ref": new.key_ref,
            "new_sha256": new_cert.fingerprint(_sha256()).hex(),
            "not_after": new_cert.not_valid_after_utc.isoformat()})
    return summary(p, new)


def import_root(p, name: str, cert_pem: str, successor_of: str, cross_pem: str, link_pem: str | None = None,
                operator: str = "", witness: str = "") -> dict:
    """Publish a new offline root and the link certificates signed at the
    offline machine. Nothing here can sign with it."""
    from certadillo.services import assert_people

    assert_people(p.s, operator, witness)
    from certadillo.audit.log import record
    from certadillo.ca.offline import OFFLINE
    from certadillo.db import CertificateAuthority

    old = p.ca.get(successor_of)
    if not old.is_root:
        raise RootRolloverError(f"{successor_of} is not a root")
    if p.s.query(CertificateAuthority).filter_by(name=name).first():
        raise RootRolloverError(f"CA {name} already exists")
    new_cert = x509.load_pem_x509_certificate(cert_pem.encode())
    if new_cert.issuer != new_cert.subject:
        raise RootRolloverError("the new root certificate is not self-signed")
    new_cert.verify_directly_issued_by(new_cert)
    old_cert = x509.load_pem_x509_certificate(old.cert_pem.encode())
    cross = x509.load_pem_x509_certificate(cross_pem.encode())
    link = x509.load_pem_x509_certificate(link_pem.encode()) if link_pem else None
    check_links(old_cert, new_cert, cross, link)
    fp = new_cert.fingerprint(_sha256()).hex()
    new = CertificateAuthority(name=name, subject=new_cert.subject.rfc4514_string(), cert_pem=pem(new_cert),
                               key_ref=f"{OFFLINE}:{fp}", signer_type=OFFLINE, is_root=True,
                               successor_of=successor_of, owner=old.owner, cross_cert_pem=pem(cross),
                               standby=not cross_path_works(old_cert))
    p.s.add(new)
    if link is not None:
        old.link_cert_pem = pem(link)
    p.s.flush()
    record(p.s, f"ceremony:{operator}" if operator else "cli", "ca.root.import", name,
           {"previous": successor_of, "sha256": fp, "operator": operator, "witness": witness,
            "reverse_link": link is not None})
    return summary(p, new)


def summary(p, new) -> dict:
    c = x509.load_pem_x509_certificate(new.cert_pem.encode())
    return {"root": new.name, "previous": new.successor_of, "subject": new.subject, "standby": new.standby,
            "note": ("the old root's path length rules out the cross path: issuing CAs stay under it until you "
                     f"activate {new.name} with `certadillo ca root-activate {new.successor_of}`, once relying "
                     "parties trust it") if new.standby else
                    "new issuing CAs are made under the new root; chains carry the cross certificate",
            "sha256": c.fingerprint(_sha256()).hex(), "not_after": c.not_valid_after_utc.isoformat(),
            "published": {"root": f"{p.settings.base_url}/pki/ca/{new.name}.crt",
                          "cross": f"{p.settings.base_url}/pki/ca/{new.name}/cross.crt",
                          "reverse_link": f"{p.settings.base_url}/pki/ca/{new.successor_of}/link.crt"}}


def successor_root(session, root) -> object | None:
    from certadillo.db import CertificateAuthority

    return session.query(CertificateAuthority).filter_by(successor_of=root.name, is_root=True).one_or_none()


def transition_cert(session, root) -> x509.Certificate | None:
    """The cross certificate to send after `root` in chains, while the root
    it links back to is still valid: clients that trust only the old root
    then reach it through this certificate."""
    if not root.is_root or not root.cross_cert_pem or not root.successor_of:
        return None
    from certadillo.db import CertificateAuthority

    prev = session.query(CertificateAuthority).filter_by(name=root.successor_of).one_or_none()
    if prev is None:
        return None
    if x509.load_pem_x509_certificate(prev.cert_pem.encode()).not_valid_after_utc <= datetime.now(timezone.utc):
        return None
    return x509.load_pem_x509_certificate(root.cross_cert_pem.encode())


def _generation(name: str) -> str:
    tail = name.rsplit("-", 1)[-1]
    return tail if tail.isdigit() else name


def _sha256():
    from cryptography.hazmat.primitives import hashes

    return hashes.SHA256()
