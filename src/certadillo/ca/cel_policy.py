"""Compile Certadillo certificate profiles into OpenBao PKI CEL roles.

Certadillo checks every request before it reaches a CA. When the CA is an
OpenBao PKI mount, the same rules can also live inside OpenBao as CEL roles
(`pki/cel/roles/:name`, OpenBao 2.4 and later), so a caller who goes to
OpenBao directly with a leaked or over-broad token still cannot get a
certificate the profile forbids. Certadillo stays the primary check; the CEL
role is the backstop.

The compiled role builds the whole certificate template from the request
fields Certadillo sends (CSR names are ignored by OpenBao's CEL signer, only
the CSR's public key is used):

    csr          PEM CSR (public key and proof of possession)
    common_name  subject CN, or "" for none
    dns_names    list of DNS SANs
    uri_sans     list of URI SANs (SPIFFE IDs)
    email_sans   list of rfc822Name SANs
    ttl          lifetime as "<seconds>s"

What the CEL role enforces: name types per profile, names inside the mount's
DNS zones (`cel_domains`), wildcards, the SPIFFE trust domain and ID syntax,
email domains, the profile's maximum lifetime, key algorithm and size (from
the CSR's SubjectPublicKeyInfo), and the key usage, EKU and basic constraints
of the result. What only Certadillo enforces: each app's own name scope,
key-reuse on renewal, approvals and dual control, rate limits and audit.

Profiles CEL cannot express are refused with CelCompileError: Windows logon
(UPN otherName SANs and the SID extension), ML-DSA keys, and profiles routed
to the AD CS gateway.
"""
from __future__ import annotations

import json

EKU_CODES = {"server_auth": 1, "client_auth": 2, "code_signing": 3, "email_protection": 4}
# EKUs Go's x509 package has no constant for go into UnknownExtKeyUsage by OID
EKU_OIDS = {"kdc_auth": "1.3.6.1.5.2.3.5", "smartcard_logon": "1.3.6.1.4.1.311.20.2.2",
            "pkinit_client": "1.3.6.1.5.2.3.4"}
# DER SubjectPublicKeyInfo length of a named-curve EC key: OpenBao exposes the
# raw SPKI to CEL but not the curve, and the length identifies the curve.
EC_SPKI_LEN = {"secp256r1": 91, "secp384r1": 120, "secp521r1": 158}
KU_DIGITAL_SIGNATURE, KU_KEY_ENCIPHERMENT = 1, 4  # Go x509.KeyUsage bits
DNS_RE = r"^(\*\.)?([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)*[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?$"


class CelCompileError(ValueError):
    pass


def _lit(value) -> str:
    """A CEL literal for a str, list of str, or int."""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, str):
        return json.dumps(value)  # JSON string escapes are valid CEL string escapes
    if isinstance(value, (list, tuple)):
        return "[" + ", ".join(_lit(v) for v in value) + "]"
    raise TypeError(f"no CEL literal for {value!r}")


def role_name(prefix: str, profile: str) -> str:
    return f"{prefix}{profile}"


def compile_profile(profile_name: str, prof: dict, domains: list[str], spiffe_trust_domain: str = "") -> dict:
    """Return the body for POST pki/cel/roles/:name ({"cel_program": {...}})."""
    if prof.get("windows_logon"):
        raise CelCompileError(f"{profile_name}: Windows logon certificates need UPN otherName SANs and the SID "
                              "extension, which OpenBao CEL roles cannot produce")
    if prof.get("issuer") == "adcs":
        raise CelCompileError(f"{profile_name}: routed to the AD CS gateway, not to OpenBao")
    allowed = prof.get("allowed_keys", {})
    if allowed.get("ml_dsa"):
        raise CelCompileError(f"{profile_name}: ML-DSA keys are not covered by the CEL backstop yet")
    zones = sorted({d.lower().strip().lstrip("*.").rstrip(".") for d in domains if d.strip()})
    if not zones and not prof.get("require_spiffe_id"):
        raise CelCompileError("cel_domains is empty: give the DNS zones this OpenBao mount may issue for")
    ekus = list(prof.get("extended_key_usage", []))
    unknown = [e for e in ekus if e not in EKU_CODES and e not in EKU_OIDS]
    if unknown:
        raise CelCompileError(f"{profile_name}: no CEL mapping for EKU {unknown}")
    if "max_validity_hours" in prof:
        max_seconds = int(prof["max_validity_hours"]) * 3600
    else:
        max_seconds = int(prof["max_validity_days"]) * 86400

    spiffe = bool(prof.get("require_spiffe_id"))
    email = bool(prof.get("require_email_san"))
    td = (spiffe_trust_domain or "").lower()
    if spiffe and not td:
        raise CelCompileError(f"{profile_name}: spiffe_trust_domain is not set in the policy file")

    rsa_min = allowed.get("rsa_min_bits")
    ec_lens = [EC_SPKI_LEN[c] for c in allowed.get("ec_curves", []) if c in EC_SPKI_LEN]
    key_terms = []
    if rsa_min:
        # SPKI of an RSA key is the modulus plus about 38 bytes of structure
        key_terms.append(f"(alg == 'RSA' && spki >= {int(rsa_min) // 8 + 30})")
    if ec_lens:
        key_terms.append(f"(alg == 'ECDSA' && spki in {_lit(ec_lens)})")
    if not key_terms:
        raise CelCompileError(f"{profile_name}: allowed_keys names no RSA size or EC curve")

    v = []  # (name, expression)
    v.append(("dns", "('dns_names' in request) ? request.dns_names.map(n, string(n).lowerAscii()) : []"))
    v.append(("uris", "('uri_sans' in request) ? request.uri_sans.map(u, string(u)) : []"))
    v.append(("emails", "('email_sans' in request) ? request.email_sans.map(e, string(e).lowerAscii()) : []"))
    v.append(("cn", "('common_name' in request) ? string(request.common_name) : ''"))
    v.append(("ttl", "('ttl' in request) ? duration(string(request.ttl)) : duration('0s')"))
    v.append(("zones", _lit(zones)))
    v.append(("alg", "use_csr ? string(parsed_csr.PublicKeyAlgorithm) : ''"))
    v.append(("spki", "use_csr ? size(parsed_csr.RawSubjectPublicKeyInfo) : 0"))
    in_zone = "zones.exists(z, {n} == z || {n}.endsWith('.' + z))"

    checks = [
        ("use_csr", "only pki/cel/sign is allowed with this role"),
        (" || ".join(key_terms), "key algorithm or size not allowed for this profile"),
        (f"ttl > duration('0s') && ttl <= duration('{max_seconds}s')",
         f"lifetime must be between 1s and {max_seconds}s"),
        ("size(dns) + size(uris) + size(emails) <= 100", "too many names"),
        (f"dns.all(n, n.matches({_lit(DNS_RE)}))", "a DNS name is not valid"),
        ("dns.all(n, " + in_zone.format(n="(n.startsWith('*.') ? n.substring(2) : n)") + ")",
         f"a DNS name is outside {', '.join(zones) or 'the allowed zones'}"),
    ]
    if not prof.get("allow_wildcard", False):
        checks.append(("dns.all(n, !n.contains('*'))", "wildcard names are not allowed for this profile"))
    if prof.get("require_dns_san"):
        checks.append(("size(dns) > 0", "at least one DNS SAN is required"))
    if spiffe:
        prefix = f"spiffe://{td}/"
        checks += [
            ("size(uris) == 1", "exactly one URI SAN, a SPIFFE ID, is required"),
            (f"uris.all(u, u.startsWith({_lit(prefix)}) && "
             r"u.substring(" + str(len(prefix)) + r").matches('^[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)*$') && "
             r"!u.substring(" + str(len(prefix)) + r").split('/').exists(s, s == '.' || s == '..'))",
             f"the SPIFFE ID must be a valid ID in trust domain {td}"),
            ("size(dns) == 0 && size(emails) == 0 && cn == ''", "an SVID carries only its SPIFFE ID"),
        ]
    else:
        checks.append(("size(uris) == 0", "URI SANs are not allowed for this profile"))
    if email:
        checks += [
            ("size(emails) > 0", "an rfc822Name SAN is required"),
            ("emails.all(e, e.matches('^[^@\\\\s]+@[^@\\\\s]+$') && "
             + in_zone.format(n="e.split('@')[1]") + ")",
             "an email address is malformed or outside the allowed zones"),
        ]
    else:
        checks.append(("size(emails) == 0", "email SANs are not allowed for this profile"))
    if not spiffe:
        checks.append(("cn == '' || cn.lowerAscii() in dns || cn.lowerAscii() in emails",
                       "the common name must also be one of the SANs"))

    v.append(("violations", "[" + ", ".join(f"({c}) ? '' : {_lit(m)}" for c, m in checks)
              + "].filter(m, m != '')"))

    ku = f"(alg == 'RSA' ? {KU_DIGITAL_SIGNATURE | KU_KEY_ENCIPHERMENT} : {KU_DIGITAL_SIGNATURE})" \
        if "code_signing" not in ekus else str(KU_DIGITAL_SIGNATURE)
    eku_codes = [EKU_CODES[e] for e in ekus if e in EKU_CODES]
    eku_oids = [EKU_OIDS[e] for e in ekus if e in EKU_OIDS]
    fields = [
        "Subject: PKIX.Name{CommonName: cn}" if not spiffe else "Subject: PKIX.Name{}",
        "NotBefore: now - duration('60s')",
        "NotAfter: now + ttl",
        f"KeyUsage: {ku}",
        f"ExtKeyUsage: {_lit(eku_codes)}",
        "BasicConstraintsValid: true",
        "IsCA: false",
        "DNSNames: dns",
        "EmailAddresses: emails",
    ]
    if eku_oids:
        arcs = ", ".join("ObjectIdentifier{arc: [" + ", ".join(f"{int(a)}u" for a in o.split(".")) + "]}"
                         for o in eku_oids)
        fields.append(f"UnknownExtKeyUsage: [{arcs}]")
    if spiffe:
        fields.append("URIs: uris.map(u, url.URL{Scheme: 'spiffe', Host: u.substring(9).split('/')[0], "
                      "Path: u.substring(9 + size(u.substring(9).split('/')[0]))})")
    template = "CertTemplate{" + ", ".join(fields) + "}"
    expression = (f"size(violations) == 0 ? ValidationOutput{{template: {template}, "
                  f"warnings: ['certadillo profile {profile_name}']}} "
                  f": 'certadillo policy ({profile_name}): ' + violations.join('; ')")
    return {"cel_program": {"variables": [{"name": n, "expression": e} for n, e in v], "expression": expression}}


def compilable_profiles(policies: dict, wanted: list[str] | None = None) -> tuple[list[str], dict[str, str]]:
    """(profiles that compile, {profile: reason} for those skipped)."""
    names = wanted or list(policies.get("profiles", {}))
    ok, skipped = [], {}
    for n in names:
        prof = policies.get("profiles", {}).get(n)
        if prof is None:
            raise CelCompileError(f"profile {n} is not defined")
        try:
            compile_profile(n, prof, ["example.invalid"], policies.get("spiffe_trust_domain", ""))
            ok.append(n)
        except CelCompileError as exc:
            if wanted:
                raise
            skipped[n] = str(exc)
    return ok, skipped


def push_roles(issuer, policies: dict, profiles: list[str] | None = None, dry_run: bool = False,
               client=None) -> dict:
    """Write one CEL role per profile to the issuer's mount. Returns
    {"written": {role: profile}, "skipped": {profile: reason}, "roles": {role: body}}."""
    domains = issuer.cfg.get("cel_domains") or []
    names, skipped = compilable_profiles(policies, profiles)
    prefix = issuer.cel_role_prefix
    roles = {role_name(prefix, n): compile_profile(n, policies["profiles"][n], domains,
                                                   policies.get("spiffe_trust_domain", "")) for n in names}
    written = {}
    if not dry_run:
        client = client or issuer.client()
        for role, body in roles.items():
            client.request("POST", f"{issuer.mount}/cel/roles/{role}", json=body)
            written[role] = role[len(prefix):]
    return {"written": written, "skipped": skipped, "roles": roles}
