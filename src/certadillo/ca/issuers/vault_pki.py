"""A HashiCorp Vault or OpenBao PKI secrets engine as an upstream issuer.

    issuers:
      openbao:
        type: vault-pki
        addr: https://bao.bank.internal:8200
        mount: pki_int              # default pki
        policy: cel                 # role (default) | cel
        role: certadillo            # policy: role -> POST <mount>/sign/<role>
        cel_role_prefix: certadillo-  # policy: cel -> POST <mount>/cel/sign/<prefix><profile>
        cel_domains: [bank.internal]  # zones the CEL roles allow (certadillo issuers push-cel)
        namespace: pki-team         # optional (Vault Enterprise, OpenBao namespaces)
        token_ref: file:/vault/agent/token   # optional; default CERTADILLO_VAULT_TOKEN_FILE / _TOKEN
        cacert: /etc/certadillo/vault-ca.pem # optional CA bundle for the server's TLS certificate

`policy: role` works on both products: the PKI role keeps its own guard rails
and Certadillo's run first. `policy: cel` is OpenBao only (2.4 and later): each
profile maps to a CEL role compiled from the profile by `certadillo issuers
push-cel`, so the profile's rules also hold for anyone who calls OpenBao
directly. Plain http is refused unless `insecure_http: true` (labs only).
"""
from __future__ import annotations

from cryptography import x509
from cryptography.hazmat.primitives import serialization

from certadillo.crypto.vault import VaultClient, VaultError
from certadillo.provisioning import credentials


class VaultPkiError(Exception):
    pass


def colon_serial(serial_hex: str) -> str:
    s = serial_hex.lower()
    s = s.rjust(len(s) + len(s) % 2, "0")
    return ":".join(s[i:i + 2] for i in range(0, len(s), 2))


def server_client(name: str, cfg: dict, settings=None, http=None, token_ref: str | None = None) -> VaultClient:
    """A VaultClient for a server named in the policy file (issuer or discovery source)."""
    addr = str(cfg.get("addr", ""))
    if not addr.startswith("https://") and not (cfg.get("insecure_http") and addr.startswith("http://")):
        raise ValueError(f"{name}: addr must be https:// (or set insecure_http: true in a lab)")
    ref = token_ref or cfg.get("token_ref")
    credentials.check_ref(ref)
    if ref:
        return VaultClient(addr, token=lambda: credentials.resolve(ref, settings), namespace=cfg.get("namespace"),
                           cacert=cfg.get("cacert"), http=http)
    if settings is None or not (settings.vault_token or settings.vault_token_file):
        raise ValueError(f"{name}: set token_ref, or CERTADILLO_VAULT_TOKEN_FILE / CERTADILLO_VAULT_TOKEN")
    return VaultClient(addr, settings.vault_token, settings.vault_token_file,
                       cfg.get("namespace") or settings.vault_namespace,
                       cfg.get("cacert") or settings.vault_cacert, http=http)


class VaultPkiIssuer:
    def __init__(self, name: str, cfg: dict, settings=None, http=None):
        self.name, self.cfg, self.settings, self._http = name, cfg, settings, http
        self.mount = str(cfg.get("mount", "pki")).strip("/")
        self.role = cfg.get("role", "certadillo")
        self.policy = cfg.get("policy", "role")
        self.cel_role_prefix = cfg.get("cel_role_prefix", "certadillo-")
        if self.policy not in ("role", "cel"):
            raise ValueError(f"issuer {name}: policy must be role or cel")
        if not isinstance(cfg.get("cel_domains", []), list):
            raise ValueError(f"issuer {name}: cel_domains must be a list of DNS zones")
        self.client()  # fail at startup on a bad address or missing token configuration

    def client(self, token_ref: str | None = None) -> VaultClient:
        return server_client(f"issuer {self.name}", self.cfg, self.settings, self._http, token_ref)

    def sign_path(self, profile: str) -> str:
        if self.policy == "cel":
            return f"{self.mount}/cel/sign/{self.cel_role_prefix}{profile}"
        return f"{self.mount}/sign/{self.role}"

    def sign(self, csr, decision):
        csr_pem = csr.public_bytes(serialization.Encoding.PEM).decode()
        ttl = f"{int(decision.validity.total_seconds())}s"
        if self.policy == "cel":
            body = {"csr": csr_pem, "common_name": decision.common_name or "", "dns_names": decision.dns_names,
                    "uri_sans": decision.uris, "email_sans": decision.emails, "ttl": ttl,
                    "certadillo_profile": decision.profile}
        else:
            body = {"csr": csr_pem, "common_name": decision.common_name or "", "alt_names": ",".join(decision.dns_names),
                    "uri_sans": ",".join(decision.uris), "ttl": ttl, "format": "pem"}
            if decision.emails:
                body["alt_names"] = ",".join([*decision.dns_names, *decision.emails])
        try:
            data = self.client().request("POST", self.sign_path(decision.profile), json=body)["data"]
        except VaultError as exc:
            raise VaultPkiError(f"{self.name}: signing refused: {exc}") from None
        leaf = x509.load_pem_x509_certificate(data["certificate"].encode())
        chain_pem = data.get("ca_chain") or ([data["issuing_ca"]] if data.get("issuing_ca") else [])
        chain = [x509.load_pem_x509_certificate(c.encode()) for c in chain_pem]
        return leaf, chain, data.get("serial_number")

    def revoke(self, serial_hex: str, reason: str, ref: str | None = None, cert_pem: str | None = None) -> None:
        # the PKI engine has no revocation reasons; the reason stays in Certadillo's audit log
        try:
            self.client().request("POST", f"{self.mount}/revoke", json={"serial_number": ref or colon_serial(serial_hex)})
        except VaultError as exc:
            raise VaultPkiError(f"{self.name}: revocation failed: {exc}") from None
