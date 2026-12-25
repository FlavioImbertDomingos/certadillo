"""Turn a policy refusal into steps an app team can follow.

The policy engine refuses a request with a list of (rule, message)
violations, which tell a PKI engineer exactly what failed and tell most app
teams very little. This builds, from the same violations and the request:

- one step per problem: what is wrong, what to do, and whether the requester
  can fix it or has to ask the PKI team (a name outside the app's approved
  domains, for example, needs the onboarding scope changed);
- a CSR that would pass, as an openssl command and as `certadillo cert
  request`: the requested names that are inside the app's scope, and a key
  type the profile accepts. It is left out when no requested name could pass.

The explanation is derived from the violations, never instead of them; the
API returns both.
"""
from __future__ import annotations

from typing import Any

YOU, PKI = "you", "the PKI team"

# rule -> (why it matters, what to do, who can do it)
RULES: dict[str, tuple[str, str, str]] = {
    "san_scope": ("Certificates are only issued for the names your app was approved for at onboarding.",
                  "Remove the name, or ask the PKI team to add it (or its domain) to the app's approved domains.", PKI),
    "cn_scope": ("The common name must be one of the app's approved names too.",
                 "Use one of the approved names as the CN, or leave the CN empty and put the names in the SANs.", YOU),
    "san_required": ("Clients check the name in the SANs, not in the CN.",
                     "Add the server's DNS name as a subjectAltName.", YOU),
    "dns_name": ("Only valid DNS names can go in a DNS SAN.",
                 "Fix the spelling: letters, digits and hyphens, separated by dots, no spaces.", YOU),
    "wildcard": ("This profile issues certificates for exact names, so a stolen certificate covers one host.",
                 "List each host name instead of a wildcard, or ask the PKI team about a profile that allows wildcards.", YOU),
    "ip_san": ("IP addresses change hands; names are approved, addresses are not.", "Use a DNS name.", YOU),
    "uri_san": ("URI SANs (SPIFFE IDs) are only issued under the spiffe-svid profile.",
                "Remove the URI, or request a workload identity under spiffe-svid.", YOU),
    "email_scope": ("Email addresses must be in the app's approved mail domains.",
                    "Remove the address, or ask the PKI team to approve its domain.", PKI),
    "key_type": ("The profile accepts only some key types.", "Generate a key of an accepted type (below).", YOU),
    "key_strength": ("Short RSA keys can be factored.", "Generate a longer RSA key, or an EC key (below).", YOU),
    "key_curve": ("The profile accepts only some elliptic curves.", "Generate a key on an accepted curve (below).", YOU),
    "key_reuse": ("A renewal with the old key would keep a possibly exposed key in service.",
                  "Generate a new key pair for the renewal.", YOU),
    "csr_signature": ("The CSR's signature proves you hold the private key; this one does not verify.",
                      "Generate the CSR again from the same key; do not edit it after signing.", YOU),
    "csr_key": ("The CSR's public key could not be read.", "Generate a new key and CSR with a current tool.", YOU),
    "csr_format": ("The request must be a PEM PKCS#10 CSR.",
                   "Send the whole CSR, from -----BEGIN CERTIFICATE REQUEST----- to the END line.", YOU),
    "validity": ("Short-lived certificates limit how long a stolen key is useful.",
                 "Ask for a shorter validity, or leave it out to get the profile's default.", YOU),
    "unknown_profile": ("The profile does not exist.", "Use your app's onboarded profile.", YOU),
    "profile_not_onboarded": ("An app is approved for one profile.",
                              "Use your app's onboarded profile, or ask the PKI team to onboard the app for this one.", PKI),
    "app_status": ("Only an active app can get certificates.",
                   "Wait for the app's onboarding to be approved, or ask the PKI team why it is not active.", PKI),
    "app_integrity": ("The app's record was changed outside Certadillo, so it cannot be trusted.",
                      "Ask the PKI team: this needs investigating.", PKI),
    "spiffe_id": ("A SPIFFE ID has a fixed form: spiffe://trust-domain/path.", "Fix the SPIFFE ID.", YOU),
    "spiffe_trust_domain": ("Workload identities are only issued in the approved trust domain.",
                            "Use the approved trust domain in the SPIFFE ID.", YOU),
    "spiffe_scope": ("Your app may only get the SPIFFE IDs it was approved for.",
                     "Use an approved SPIFFE ID, or ask the PKI team to approve this one.", PKI),
    "upn_required": ("A Windows logon certificate needs the account's UPN.", "Add the UPN otherName SAN.", YOU),
    "upn_format": ("A UPN looks like user@domain.", "Fix the UPN.", YOU),
    "upn_scope": ("The UPN must be in an approved domain.", "Use an approved domain, or ask the PKI team.", PKI),
    "san_type": ("A Windows logon certificate carries only UPN otherName SANs.", "Remove the other SANs.", YOU),
}

CURVE_FLAG = {"secp256r1": "P-256", "secp384r1": "P-384", "secp521r1": "P-521"}


def _key_choice(profile: dict) -> tuple[str, str, str | None] | None:
    """(description, openssl -newkey argument, `certadillo cert request --key-type` value or None) for a key
    the profile accepts. The CLI makes EC P-256, RSA 3072 or ML-DSA keys."""
    allowed = (profile or {}).get("allowed_keys") or {}
    curves = allowed.get("ec_curves") or []
    rsa_min = int(allowed["rsa_min_bits"]) if allowed.get("rsa_min_bits") else None
    if curves:
        c = "secp256r1" if "secp256r1" in curves else curves[0]
        name = CURVE_FLAG.get(c, c)
        cli = "ec" if c == "secp256r1" else ("rsa" if rsa_min and rsa_min <= 3072 else None)
        return f"EC {name}", f"ec -pkeyopt ec_paramgen_curve:{name}", cli
    if rsa_min:
        bits = max(rsa_min, 2048)
        return f"RSA {bits}", f"rsa:{bits}", "rsa" if rsa_min <= 3072 else None
    if allowed.get("ml_dsa"):
        alg = allowed["ml_dsa"][0]
        return alg.upper(), alg.upper(), alg
    return None


def explain(violations: list[tuple[str, str]], *, app: str | None = None, allowed_domains: list[str] | None = None,
            profile_name: str | None = None, profile: dict | None = None,
            requested_names: list[str] | None = None, common_name: str | None = None) -> dict[str, Any]:
    from certadillo.policy.engine import domain_allowed

    steps, seen = [], set()
    for rule, message in violations:
        why, fix, who = RULES.get(rule, ("", "Ask the PKI team what this rule means for your request.", PKI))
        if rule == "san_scope" and allowed_domains:
            fix += f" Approved for {app or 'this app'}: {', '.join(allowed_domains[:8])}."
        key = (rule, fix)
        if key in seen and rule not in ("san_scope", "cn_scope", "dns_name", "wildcard"):
            continue
        seen.add(key)
        steps.append({"rule": rule, "problem": message, "why": why, "fix": fix, "who": who})

    names = [n for n in dict.fromkeys(requested_names or []) if n]
    passing = [n for n in names if allowed_domains is not None and domain_allowed(n, allowed_domains)
               and not (n.startswith("*.") and any(r == "wildcard" for r, _ in violations))]
    key = _key_choice(profile or {})
    out: dict[str, Any] = {
        "summary": (f"{len(steps)} thing(s) to change" + (f" for {app}" if app else "")
                    + (f" under profile {profile_name}" if profile_name else "")
                    + ("; some need the PKI team" if any(s["who"] == PKI for s in steps) else "")),
        "steps": steps, "passing_names": passing,
    }
    if passing and key:
        cn = common_name if common_name in passing else passing[0]
        san = ",".join(f"DNS:{n}" for n in passing)
        desc, newkey, ktype = key
        out["key"] = desc
        out["csr_command"] = (f"openssl req -new -newkey {newkey} -nodes -keyout tls.key -out tls.csr "
                              f"-subj \"/CN={cn}\" -addext \"subjectAltName={san}\"")
        if ktype:
            out["certadillo_command"] = ("certadillo cert request --cn " + cn
                                         + "".join(f" --san {n}" for n in passing) + f" --key-type {ktype}")
        dropped = [n for n in names if n not in passing]
        if dropped:
            out["csr_note"] = f"leaves out {', '.join(dropped[:5])}, which cannot be issued to this app as it stands"
    return out


def from_csr(csr, violations, app, profile_name: str, profile: dict) -> dict[str, Any]:
    """explain() with the request's own names and the app's scope."""
    from cryptography import x509

    names, cn = [], None
    try:
        attrs = csr.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)
        cn = attrs[0].value if attrs else None
        names = csr.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(
            x509.DNSName)
    except (x509.ExtensionNotFound, ValueError, AttributeError):
        pass
    if cn and cn not in names and "." in str(cn) and " " not in str(cn):
        names = [str(cn), *names]
    return explain(violations, app=getattr(app, "name", None), allowed_domains=getattr(app, "allowed_domains", None),
                   profile_name=profile_name, profile=profile, requested_names=list(names),
                   common_name=str(cn) if cn else None)
