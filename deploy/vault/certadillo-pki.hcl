# Vault (or OpenBao) policy for the Certadillo application's own token when a
# PKI mount is an upstream issuer with `policy: role`, and KV holds
# push-provisioning credentials. (OpenBao with `policy: cel`:
# deploy/openbao/certadillo-app.hcl.)
#
# It can sign CSRs through one PKI role, revoke, and read the mount's
# certificates for discovery. It cannot use pki/issue (Vault would generate
# and return a private key), write roles, issuers or keys, or reach ACME.
# The role's own allowed_domains, max_ttl and key settings are the only rules
# Vault applies to this token; keep them as tight as the profiles they serve
# (docs/guide/28-vault-openbao.md). Adjust "pki", the role name and the KV
# path to match the issuer's mount, role and credential references.

path "pki/sign/certadillo" {
  capabilities = ["update"]
}

path "pki/revoke" {
  capabilities = ["update"]
}

# discovery source type: vault-pki
path "pki/certs" {
  capabilities = ["list"]
}

path "pki/cert/*" {
  capabilities = ["read"]
}

# push-provisioning credentials: credential_ref vault:secret/data/certadillo/targets/<name>#<field>
path "secret/data/certadillo/targets/*" {
  capabilities = ["read"]
}
