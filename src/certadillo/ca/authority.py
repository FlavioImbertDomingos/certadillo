"""Local certificate authority: hierarchy, issuance, revocation, CRL."""
from __future__ import annotations

import hashlib
from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import AuthorityInformationAccessOID, ExtendedKeyUsageOID, NameOID

from certadillo.crypto.signers import SoftwareKeyStore, sign_x509
from certadillo.observability.metrics import CRL_GENERATED, ISSUANCE_TRUNCATED
from certadillo.db import Certificate, CertificateAuthority, as_utc
from certadillo.policy.engine import EKU, Decision, describe_cert_key, describe_key

REASONS = {
    "unspecified": x509.ReasonFlags.unspecified,
    "key_compromise": x509.ReasonFlags.key_compromise,
    "ca_compromise": x509.ReasonFlags.ca_compromise,
    "affiliation_changed": x509.ReasonFlags.affiliation_changed,
    "superseded": x509.ReasonFlags.superseded,
    "cessation_of_operation": x509.ReasonFlags.cessation_of_operation,
    "certificate_hold": x509.ReasonFlags.certificate_hold,
    "privilege_withdrawn": x509.ReasonFlags.privilege_withdrawn,
}


def pem(cert: x509.Certificate) -> str:
    return cert.public_bytes(serialization.Encoding.PEM).decode()


def fingerprint(cert: x509.Certificate) -> str:
    return cert.fingerprint(hashes.SHA256()).hex()


def cert_row_fields(cert: x509.Certificate) -> dict:
    ktype, bits, _ = describe_cert_key(cert)
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        sans = [str(n.value) for n in san]
    except x509.ExtensionNotFound:
        sans = []
    cn = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    return dict(
        serial_hex=format(cert.serial_number, "x"),
        fingerprint_sha256=fingerprint(cert),
        issuer=cert.issuer.rfc4514_string(),
        common_name=cn[0].value if cn else (sans[0] if sans else ""),
        sans=sans,
        not_before=cert.not_valid_before_utc,
        not_after=cert.not_valid_after_utc,
        key_type=ktype,
        key_size=bits,
        sig_alg=cert.signature_algorithm_oid._name,
        pem=pem(cert),
    )


class CAService:
    def __init__(self, session, keystore, settings, policies: dict, ocsp_keystore: SoftwareKeyStore | None = None):
        self.s = session
        self.policies = policies
        self.keystore = keystore
        self.settings = settings
        # OCSP delegated responder keys stay in software: short-lived, low value,
        # and signed by the HSM-held issuing CA (RFC 6960 section 4.2.2.2).
        self.ocsp_keystore = ocsp_keystore or SoftwareKeyStore(settings.data_dir / "ocsp-keys", settings.key_passphrase)

    # ------------------------------------------------------------------ hierarchy
    def get(self, name: str) -> CertificateAuthority:
        ca = self.s.query(CertificateAuthority).filter_by(name=name).one_or_none()
        if ca is None:
            raise LookupError(f"CA {name} not found")
        return ca

    def issuing_cas(self, now: datetime | None = None) -> list[tuple[CertificateAuthority, x509.Certificate]]:
        return valid_issuing_cas(self.s, now)

    def default_issuing(self, min_remaining: timedelta | None = None) -> CertificateAuthority:
        """The issuing CA for a new certificate: the newest valid one that
        lives at least `min_remaining` longer, so the certificate is not cut
        short. When none does, the valid CA that expires last (issue() then
        shortens the certificate and counts it). Never an expired CA."""
        now = datetime.now(timezone.utc)
        valid = self.issuing_cas(now)
        if not valid:
            any_issuing = any(path_length(ca) == 0 and not ca.standby
                              for ca in self.s.query(CertificateAuthority).filter_by(is_root=False))
            if any_issuing:
                raise CAUnusable("every issuing CA has expired or is not valid yet; create a successor "
                                 "(POST /api/v1/cas, approved by a second person) or import one")
            raise LookupError("no issuing CA; run `certadillo init`")
        if min_remaining:
            for ca, cert in valid:
                if cert.not_valid_after_utc - now >= min_remaining:
                    return ca
            return max(valid, key=lambda t: t[1].not_valid_after_utc)[0]
        return valid[0][0]

    def check_can_sign_ca(self, parent: CertificateAuthority) -> int | None:
        """Return the parent's pathlen, refusing parents that cannot have sub-CAs."""
        pl = path_length(parent)
        if pl == 0:
            raise ValueError(f"CA {parent.name} has pathlen 0 and cannot issue subordinate CAs")
        return pl

    def key_health(self) -> list[dict]:
        """For each CA: where its key lives and whether it is reachable and intact.
        For Vault-held keys this is a live call, so an expired token, an
        unreachable Vault, a trimmed key version, or a key someone made
        exportable shows up here before the next signature fails."""
        out = []
        for ca in self.s.query(CertificateAuthority).order_by(CertificateAuthority.id):
            backend = ca.key_ref.split(":", 1)[0]
            row = {"ca": ca.name, "backend": backend, "key_ref": ca.key_ref, "ok": True, "problems": []}
            if backend == "offline":
                out.append(row)
                continue
            try:
                self.signer_for(ca)
                if backend == "vault-transit":
                    h = self.keystore.store_for(ca.key_ref).health(ca.key_ref)
                    row["vault"] = h
                    if not h["version_present"]:
                        row["problems"].append(f"key version {h['version']} is no longer in Vault")
                    if h["exportable"]:
                        row["problems"].append("the Vault key has been made exportable")
                    if h["deletion_allowed"]:
                        row["problems"].append("deletion is allowed on the Vault key")
            except Exception as exc:  # noqa: BLE001 - report every failure mode, not only Vault's
                row["problems"].append(str(exc)[:300])
            row["ok"] = not row["problems"]
            out.append(row)
        return out

    def _name_constraints(self) -> x509.NameConstraints | None:
        """Name constraints for new subordinate CAs, from CERTADILLO_CA_PERMITTED_DNS,
        _EXCLUDED_DNS and _PERMITTED_EMAIL. A stolen key for a constrained CA
        can only mint certificates that relying parties accept for those names."""
        s = self.settings
        permitted = [_dns_subtree(d) for d in s.ca_permitted_dns]
        permitted += [x509.RFC822Name(e.strip()) for e in s.ca_permitted_email]
        excluded = [_dns_subtree(d) for d in s.ca_excluded_dns]
        if not permitted and not excluded:
            return None
        return x509.NameConstraints(permitted_subtrees=permitted or None, excluded_subtrees=excluded or None)

    def signer_for(self, ca: CertificateAuthority):
        if ca.key_ref.startswith("offline:"):
            raise RuntimeError(f"CA {ca.name}'s key is offline; sign with it in the offline ceremony "
                               "(`certadillo offline-root`), not on this server")
        signer = self.keystore.load(ca.key_ref)
        # The key behind key_ref must be the one in the CA certificate. For an
        # external key (HSM, Vault) this catches a key replaced or re-created
        # outside Certadillo before anything is signed with it.
        spki = serialization.PublicFormat.SubjectPublicKeyInfo
        cert_pub = x509.load_pem_x509_certificate(ca.cert_pem.encode()).public_key()
        if signer.public_key().public_bytes(serialization.Encoding.DER, spki) != \
                cert_pub.public_bytes(serialization.Encoding.DER, spki):
            raise RuntimeError(f"the key behind {ca.key_ref} does not match CA {ca.name}'s certificate; "
                               "refusing to sign")
        return signer

    def _name(self, cn: str) -> x509.Name:
        return x509.Name(
            [
                x509.NameAttribute(NameOID.COUNTRY_NAME, "US"),
                x509.NameAttribute(NameOID.ORGANIZATION_NAME, self.settings.org_name),
                x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, "Digital Certificate Services"),
                x509.NameAttribute(NameOID.COMMON_NAME, cn),
            ]
        )

    def create_root(self, name: str = "root-ca", years: int = 20, alg: str = "ec-p384",
                    common_name: str | None = None, path_length: int | None = 1) -> CertificateAuthority:
        signer = self.keystore.generate(name, alg)
        subject = self._name(common_name or f"{self.settings.org_name} Root CA")
        now = datetime.now(timezone.utc)
        pub = signer.public_key()
        b = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(subject)
            .public_key(pub)
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=5))
            .not_valid_after(now + timedelta(days=365 * years))
            .add_extension(x509.BasicConstraints(ca=True, path_length=path_length), critical=True)
            .add_extension(_ca_key_usage(), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(pub), critical=False)
        )
        cert = sign_x509(b, signer)
        ca = CertificateAuthority(
            name=name,
            subject=subject.rfc4514_string(),
            cert_pem=pem(cert),
            key_ref=signer.key_ref,
            signer_type=signer.kind,
            is_root=True,
        )
        self.s.add(ca)
        self.s.flush()
        return ca

    def create_subordinate(
        self, parent: CertificateAuthority, name: str, years: int = 5, alg: str = "ec-p384", path_length: int = 0
    ) -> CertificateAuthority:
        parent_pl = self.check_can_sign_ca(parent)
        if parent_pl is not None:
            path_length = min(path_length, parent_pl - 1)
        parent_cert = x509.load_pem_x509_certificate(parent.cert_pem.encode())
        parent_signer = self.signer_for(parent)
        signer = self.keystore.generate(name, alg)
        subject = self._name(f"{self.settings.org_name} Issuing CA {name}")
        now = datetime.now(timezone.utc)
        pub = signer.public_key()
        not_after = min(now + timedelta(days=365 * years), parent_cert.not_valid_after_utc)
        b = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(parent_cert.subject)
            .public_key(pub)
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=5))
            .not_valid_after(not_after)
            .add_extension(x509.BasicConstraints(ca=True, path_length=path_length), critical=True)
            .add_extension(_ca_key_usage(), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(pub), critical=False)
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(parent_cert.public_key()), critical=False
            )
            .add_extension(self._cdp(parent.name), critical=False)
        )
        nc = self._name_constraints()
        if nc is not None:
            # RFC 5280 4.2.1.10: conforming CAs mark name constraints critical
            b = b.add_extension(nc, critical=True)
        cert = sign_x509(b, parent_signer)
        ca = CertificateAuthority(
            name=name,
            parent_id=parent.id,
            subject=subject.rfc4514_string(),
            cert_pem=pem(cert),
            key_ref=signer.key_ref,
            signer_type=signer.kind,
            is_root=False,
        )
        self.s.add(ca)
        self.s.flush()
        self.rotate_ocsp_signer(ca)
        return ca

    def rotate_ocsp_signer(self, ca: CertificateAuthority, days: int = 30) -> None:
        ca_cert = x509.load_pem_x509_certificate(ca.cert_pem.encode())
        label = f"ocsp-{ca.name}-{int(datetime.now().timestamp())}"
        osigner = self.ocsp_keystore.generate(label, "ec-p256")
        now = datetime.now(timezone.utc)
        b = (
            x509.CertificateBuilder()
            .subject_name(self._name(f"OCSP Responder {ca.name}"))
            .issuer_name(ca_cert.subject)
            .public_key(osigner.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=5))
            .not_valid_after(now + timedelta(days=days))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.OCSP_SIGNING]), critical=False)
            .add_extension(x509.OCSPNoCheck(), critical=False)
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_cert.public_key()), critical=False
            )
        )
        cert = sign_x509(b, self.signer_for(ca))
        ca.ocsp_cert_pem = pem(cert)
        ca.ocsp_key_ref = osigner.key_ref

    def ensure_scep_ra(self, ca: CertificateAuthority):
        """RSA registration-authority certificate for SCEP. SCEP clients encrypt
        their request to it and it signs the CertRep; EC keys cannot do the
        key transport SCEP needs, so it is RSA even when the CA is EC."""
        now = datetime.now(timezone.utc)
        if ca.scep_ra_cert_pem:
            cert = x509.load_pem_x509_certificate(ca.scep_ra_cert_pem.encode())
            if cert.not_valid_after_utc - now > timedelta(days=30):
                return cert, self.ocsp_keystore.load(ca.scep_ra_key_ref).private_key
        ca_cert = x509.load_pem_x509_certificate(ca.cert_pem.encode())
        label = f"scep-ra-{ca.name}-{int(now.timestamp())}"
        rsigner = self.ocsp_keystore.generate(label, "rsa-3072")
        b = (
            x509.CertificateBuilder()
            .subject_name(self._name(f"SCEP RA {ca.name}"))
            .issuer_name(ca_cert.subject)
            .public_key(rsigner.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=5))
            .not_valid_after(min(now + timedelta(days=365), ca_cert.not_valid_after_utc))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True, content_commitment=False, key_encipherment=True,
                    data_encipherment=False, key_agreement=False, key_cert_sign=False, crl_sign=False,
                    encipher_only=False, decipher_only=False,
                ),
                critical=True,
            )
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_cert.public_key()), critical=False)
        )
        cert = sign_x509(b, self.signer_for(ca))
        ca.scep_ra_cert_pem = pem(cert)
        ca.scep_ra_key_ref = rsigner.key_ref
        self.s.flush()
        return cert, rsigner.private_key

    def ensure_cmp_ra(self, ca: CertificateAuthority):
        """EC P-256 certificate that signs CMP responses, with the id-kp-cmcRA
        extended key usage RFC 9483 section 3.1 expects on a CMP protection
        certificate that is not the CA itself."""
        now = datetime.now(timezone.utc)
        if ca.cmp_ra_cert_pem:
            cert = x509.load_pem_x509_certificate(ca.cmp_ra_cert_pem.encode())
            if cert.not_valid_after_utc - now > timedelta(days=30):
                return cert, self.ocsp_keystore.load(ca.cmp_ra_key_ref).private_key
        ca_cert = x509.load_pem_x509_certificate(ca.cert_pem.encode())
        signer = self.ocsp_keystore.generate(f"cmp-ra-{ca.name}-{int(now.timestamp())}", "ec-p256")
        b = (
            x509.CertificateBuilder()
            .subject_name(self._name(f"CMP RA {ca.name}"))
            .issuer_name(ca_cert.subject)
            .public_key(signer.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=5))
            .not_valid_after(min(now + timedelta(days=365), ca_cert.not_valid_after_utc))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True, content_commitment=False, key_encipherment=False,
                    data_encipherment=False, key_agreement=False, key_cert_sign=False, crl_sign=False,
                    encipher_only=False, decipher_only=False,
                ),
                critical=True,
            )
            .add_extension(x509.ExtendedKeyUsage([x509.ObjectIdentifier("1.3.6.1.5.5.7.3.28")]), critical=False)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(signer.public_key()), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_cert.public_key()), critical=False)
        )
        cert = sign_x509(b, self.signer_for(ca))
        ca.cmp_ra_cert_pem = pem(cert)
        ca.cmp_ra_key_ref = signer.key_ref
        self.s.flush()
        return cert, signer.private_key

    def served_chain(self, ca: CertificateAuthority | None) -> list[x509.Certificate]:
        """The CA certificates to send after a leaf: the intermediates, and
        during a root rollover the new root's cross certificate, so clients
        that still trust only the old root can validate. Roots themselves
        are left out; clients get them out of band."""
        if ca is None:
            return []
        from certadillo.ca.rootroll import transition_cert

        full = self.chain(ca)
        top = ca
        while top is not None and top.parent_id:
            top = self.s.get(CertificateAuthority, top.parent_id)
        cross = transition_cert(self.s, top) if top is not None else None
        return full[:-1] + ([cross] if cross is not None else [])

    def chain(self, ca: CertificateAuthority) -> list[x509.Certificate]:
        out = []
        node = ca
        while node is not None:
            out.append(x509.load_pem_x509_certificate(node.cert_pem.encode()))
            node = self.s.get(CertificateAuthority, node.parent_id) if node.parent_id else None
        return out

    # ------------------------------------------------------------------ issuance
    def _cdp(self, ca_name: str) -> x509.CRLDistributionPoints:
        url = f"{self.settings.base_url}/pki/crl/{ca_name}.crl"
        return x509.CRLDistributionPoints(
            [x509.DistributionPoint([x509.UniformResourceIdentifier(url)], None, None, None)]
        )

    def issue(
        self,
        csr: x509.CertificateSigningRequest,
        decision: Decision,
        ca: CertificateAuthority | None = None,
        app_id: int | None = None,
    ) -> Certificate:
        ca = ca or self.default_issuing(min_remaining=decision.validity)
        ca_cert = x509.load_pem_x509_certificate(ca.cert_pem.encode())
        pub = csr.public_key()
        now = datetime.now(timezone.utc)
        if not ca_cert.not_valid_before_utc <= now < ca_cert.not_valid_after_utc:
            # A certificate from an expired CA fails everywhere; one from a CA
            # not valid yet fails until it is. Refuse instead of handing it out.
            state = "expired" if now >= ca_cert.not_valid_after_utc else "is not valid yet"
            raise CAUnusable(f"issuing CA {ca.name} {state} ({ca_cert.not_valid_after_utc:%Y-%m-%d %H:%M} UTC); "
                             "point the policy folder at a valid issuing CA or create a successor")
        not_after = min(now + decision.validity, ca_cert.not_valid_after_utc)
        if not_after < now + decision.validity:
            ISSUANCE_TRUNCATED.labels(ca=ca.name, profile=decision.profile).inc()
        subject_attrs = [x509.NameAttribute(NameOID.ORGANIZATION_NAME, self.settings.org_name)]
        if decision.common_name:
            subject_attrs.append(x509.NameAttribute(NameOID.COMMON_NAME, decision.common_name[:64]))
        san: list[x509.GeneralName] = [x509.DNSName(d) for d in decision.dns_names]
        san += [x509.UniformResourceIdentifier(u) for u in decision.uris]
        san += [x509.RFC822Name(e) for e in decision.emails]
        if decision.upns:
            from certadillo.adcs.windows import upn_othername

            san += [upn_othername(u) for u in decision.upns]
        ekus = _profile_ekus(decision.profile, self.policies)
        eku = [EKU[e] for e in ekus]
        is_rsa = describe_key(pub)[0] == "rsa"
        b = (
            x509.CertificateBuilder()
            .subject_name(x509.Name(subject_attrs))
            .issuer_name(ca_cert.subject)
            .public_key(pub)
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=1))
            .not_valid_after(not_after)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    content_commitment=False,
                    key_encipherment=is_rsa and "code_signing" not in ekus,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=False,
                    crl_sign=False,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .add_extension(x509.ExtendedKeyUsage(eku), critical=False)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(pub), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_cert.public_key()), critical=False)
            .add_extension(self._cdp(ca.name), critical=False)
            .add_extension(
                x509.AuthorityInformationAccess(
                    [
                        x509.AccessDescription(
                            AuthorityInformationAccessOID.OCSP,
                            x509.UniformResourceIdentifier(f"{self.settings.base_url}/pki/ocsp"),
                        ),
                        x509.AccessDescription(
                            AuthorityInformationAccessOID.CA_ISSUERS,
                            x509.UniformResourceIdentifier(f"{self.settings.base_url}/pki/ca/{ca.name}.crt"),
                        ),
                    ]
                ),
                critical=False,
            )
        )
        if san:
            # SPIFFE: SAN is critical when the subject is empty (RFC 5280 4.2.1.6).
            b = b.add_extension(x509.SubjectAlternativeName(san), critical=not decision.common_name)
        if decision.sid:
            # Pin the certificate to the account SID for strong mapping (KB5014754).
            from certadillo.adcs.windows import sid_security_extension

            b = b.add_extension(sid_security_extension(decision.sid), critical=False)
        cert = sign_x509(b, self.signer_for(ca))
        row = Certificate(ca_id=ca.id, app_id=app_id, profile=decision.profile, source="issued", **cert_row_fields(cert))
        self.s.add(row)
        self.s.flush()
        return row

    # ------------------------------------------------------------------ revocation
    def revoke(self, row: Certificate, reason: str) -> Certificate:
        if reason not in REASONS:
            raise ValueError(f"unknown reason {reason}")
        if row.source != "issued":
            raise ValueError("only certificates issued by this platform can be revoked here")
        if row.status == "revoked":
            return row
        row.status = "revoked"
        row.revoked_at = datetime.now(timezone.utc)
        row.revocation_reason = reason
        self.s.flush()
        return row

    def generate_crl(self, ca: CertificateAuthority, next_update_hours: int = 24) -> x509.CertificateRevocationList:
        ca_cert = x509.load_pem_x509_certificate(ca.cert_pem.encode())
        now = datetime.now(timezone.utc)
        ca.crl_number += 1
        b = (
            x509.CertificateRevocationListBuilder()
            .issuer_name(ca_cert.subject)
            .last_update(now)
            .next_update(now + timedelta(hours=next_update_hours))
            .add_extension(x509.CRLNumber(ca.crl_number), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_cert.public_key()), critical=False)
        )
        from certadillo import integrity

        revoked = self.s.query(Certificate).filter_by(ca_id=ca.id, status="revoked").all()
        # A certificate whose status row was changed outside the application is
        # listed as revoked too (fail closed), whatever its status column says.
        audit_revoked = integrity.revoked_serials(self.s)
        tampered = [c for c in self.s.query(Certificate).filter(Certificate.ca_id == ca.id,
                                                                  Certificate.status != "revoked")
                    if not integrity.verify(c) or c.serial_hex in audit_revoked]
        for r in revoked + tampered:
            ok = r.status == "revoked" and integrity.verify(r)
            rc = (
                x509.RevokedCertificateBuilder()
                .serial_number(int(r.serial_hex, 16))
                .revocation_date(as_utc(r.revoked_at) or now)
                .add_extension(x509.CRLReason(REASONS[(r.revocation_reason if ok else None) or "unspecified"]),
                               critical=False)
                .build()
            )
            b = b.add_revoked_certificate(rc)
        crl = sign_x509(b, self.signer_for(ca))
        ca.crl_last_generated = now
        ca.crl_der = crl.public_bytes(serialization.Encoding.DER)
        self.s.flush()
        CRL_GENERATED.labels(ca=ca.name).inc()
        return crl

    def current_crl(self, ca: CertificateAuthority) -> bytes:
        """Serve the published CRL; only re-sign when none exists or it is past nextUpdate.
        An offline CA's CRL is whatever was last imported; it cannot be re-signed here."""
        if ca.signer_type == "offline":
            if not ca.crl_der:
                raise LookupError(f"no CRL has been imported for offline CA {ca.name}")
            return ca.crl_der
        if ca.crl_der:
            crl = x509.load_der_x509_crl(ca.crl_der)
            if crl.next_update_utc and crl.next_update_utc > datetime.now(timezone.utc):
                return ca.crl_der
        self.generate_crl(ca, next_update_hours=24 * 30 if ca.is_root else 24)
        return ca.crl_der


def valid_issuing_cas(session, now: datetime | None = None) -> list[tuple[CertificateAuthority, x509.Certificate]]:
    """CAs that issue end-entity certificates (pathlen 0) and are valid now,
    newest first. A CA that has expired, whose validity has not started yet,
    or that is a standby successor waiting for its rollover, is left out."""
    now = now or datetime.now(timezone.utc)
    out = []
    for ca in session.query(CertificateAuthority).filter_by(is_root=False).order_by(CertificateAuthority.id.desc()):
        if path_length(ca) != 0 or ca.standby:
            continue  # a standby successor signs nothing until the rollover switches to it
        cert = x509.load_pem_x509_certificate(ca.cert_pem.encode())
        if cert.not_valid_before_utc <= now < cert.not_valid_after_utc:
            out.append((ca, cert))
    return out


def max_local_validity(policies: dict) -> tuple[str, timedelta] | None:
    """(profile, validity) of the longest-lived profile the local CAs sign."""
    best = None
    for name, prof in (policies.get("profiles") or {}).items():
        if prof.get("issuer", "local") != "local":
            continue
        if "max_validity_hours" in prof:
            v = timedelta(hours=prof["max_validity_hours"])
        else:
            v = timedelta(days=prof.get("max_validity_days", 0))
        if best is None or v > best[1]:
            best = (name, v)
    return best


class CAUnusable(RuntimeError):
    """No issuing CA can sign right now (expired, or not valid yet). The API
    answers 503: the request is fine, the platform cannot serve it."""


def path_length(ca: CertificateAuthority) -> int | None:
    cert = x509.load_pem_x509_certificate(ca.cert_pem.encode())
    return cert.extensions.get_extension_for_class(x509.BasicConstraints).value.path_length


def _ca_key_usage() -> x509.KeyUsage:
    return x509.KeyUsage(
        digital_signature=True,
        content_commitment=False,
        key_encipherment=False,
        data_encipherment=False,
        key_agreement=False,
        key_cert_sign=True,
        crl_sign=True,
        encipher_only=False,
        decipher_only=False,
    )


def _dns_subtree(value: str) -> x509.DNSName:
    # "*.bank.internal" and ".bank.internal" both mean the bank.internal subtree
    return x509.DNSName(value.strip().lstrip("*").lstrip("."))


def _profile_ekus(profile: str, policies: dict) -> list[str]:
    return policies.get("profiles", {}).get(profile, {}).get("extended_key_usage", ["server_auth"])


def spki_sha256(cert_or_csr) -> str:
    der = cert_or_csr.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return hashlib.sha256(der).hexdigest()


def is_ec(pub) -> bool:
    return isinstance(pub, ec.EllipticCurvePublicKey)
