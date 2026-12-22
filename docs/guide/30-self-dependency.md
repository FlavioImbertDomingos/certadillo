# Renewal paths that depend on themselves

A well-known outage goes like this. Every certificate renews automatically. An
intermediate CA above them expires. The tool that would renew it tries to log
in to its secrets store, and fails, because its own login certificate was
issued under the intermediate that just expired. Nothing can be renewed until
someone repairs the loop by hand.

Certadillo is exposed to the same loop wherever its own access depends on a
CA it runs. This page lists the loops to avoid, and how Certadillo finds them.

## What Certadillo checks

At startup, and on every alert evaluation, Certadillo looks for its own
credentials and connections that chain to one of its own CAs:

| Where | What it means |
| --- | --- |
| `CERTADILLO_VAULT_CACERT` holds a Certadillo CA | Vault's TLS certificate comes from Certadillo. If that CA expires, Certadillo cannot reach Vault, where its CA keys and secrets live |
| `CERTADILLO_AUDIT_SHIP_CACERT` holds a Certadillo CA | the audit sink's TLS certificate comes from Certadillo |
| `sslrootcert` or `sslcert` in `CERTADILLO_DB_URL` | the database's TLS, or Certadillo's client certificate for it, comes from Certadillo |
| a file in `CERTADILLO_SELF_DEPENDENCY_FILES` | any credential you list: Vault Agent's or OpenBao Agent's login certificate, the proxy's TLS certificate for Certadillo, an mTLS client certificate |

Housekeeping also opens a TLS connection to each HTTPS peer Certadillo relies
on (Vault, the identity provider and its JWKS, HTTPS audit sinks, and its own
`CERTADILLO_BASE_URL`) and checks the certificate it presents. These probes go
through the egress allow-list: a peer that is not allowed is not contacted.
Nothing is sent over the connection.

Each finding raises a `SelfDependency` alert (warning, critical when the CA
expires within 90 days) with the CA, where the dependency was found, and the
CA's owner, and is logged once at startup. See the
[runbook](../RUNBOOK.md#selfdependency).

```bash
# list the credentials Certadillo cannot discover by itself
export CERTADILLO_SELF_DEPENDENCY_FILES=/etc/vault-agent/login.pem,/etc/nginx/certadillo.pem
```

## Loops to avoid

Vault or OpenBao Agent logging in with a Certadillo certificate. If the agent
uses the `cert` auth method with a certificate Certadillo issued, an expired
issuing CA stops the agent from getting a token, and Certadillo from signing.
Use AppRole (as in `deploy/vault/agent.hcl`) or a cloud identity for the
agent, or a login certificate from a CA outside Certadillo.

Vault's own TLS certificate from Certadillo. The same loop through TLS
instead of login. Give Vault a certificate from another CA, or a separate
root that Certadillo does not depend on.

Certadillo's TLS certificate from its own CA. Clients, including ACME, EST and
SCEP clients renewing their certificates, stop trusting the endpoint they
renew through when that CA expires. Serve Certadillo with a certificate from
another CA (a public one for internet-facing ACME), or at least from a root
other than the one it issues under.

EST devices that can only re-enroll with their current certificate.
`simplereenroll` authenticates with the certificate being renewed. If its CA
has already expired, the device cannot re-enroll and needs a bootstrap
credential again. Approve-ahead rollover ([CA rollover](15-administration.md#ca-rollover))
moves devices to the successor before that happens. Keep an initial
enrollment path (a one-time password or a manufacturer certificate) for
devices that missed it.

The database or the IdP behind a Certadillo CA. Certadillo cannot start, or
nobody can sign in to it, exactly when a CA needs replacing.

## When a loop cannot be avoided

Keep a break-glass path that does not use the loop: a Vault token or AppRole
secret held by the CA custodians, a local admin key for Certadillo, and a
written procedure. Make sure the CA has a named owner (`certadillo ca
set-owner`) and that its rollover is on track (`certadillo ca rollover`).
