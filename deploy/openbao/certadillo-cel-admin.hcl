# Token for `certadillo issuers push-cel`: writes the CEL roles compiled from
# Certadillo's profiles, and nothing else. Keep it away from the application
# server; run push-cel from a pipeline or an operator workstation when the
# profiles change.
path "pki/cel/roles" {
  capabilities = ["list"]
}

path "pki/cel/roles/certadillo-*" {
  capabilities = ["create", "read", "update", "patch", "delete"]
}
