# OpenBao policy for the Certadillo application's own token when an OpenBao
# PKI mount is an upstream issuer with `policy: cel`, and KV holds
# push-provisioning credentials. (HashiCorp Vault, or OpenBao with
# `policy: role`: deploy/vault/certadillo-pki.hcl.)
#
# It can sign only through the CEL roles compiled from Certadillo's profiles,
# revoke, and read the mount's certificates for discovery. It has no access to
# pki/sign/<role>, pki/issue/* or ACME, which do not run the CEL rules, and it
# cannot write roles, CEL programs, issuers or keys: a stolen copy of this
# token still cannot get a certificate the profiles forbid. Adjust "pki", the
# "certadillo-" prefix and the KV path to match the issuer's mount,
# cel_role_prefix and your credential references.

path "pki/cel/sign/certadillo-*" {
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
