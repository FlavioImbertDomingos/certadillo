# HashiCorp Vault and OpenBao

Certadillo can use a Vault or OpenBao cluster in five ways. Each one is
optional and each works with either product, because OpenBao keeps Vault's
HTTP API.

| Use | What Certadillo does | Configured with |
| --- | --- | --- |
| Upstream issuer | sends approved requests to a PKI secrets engine mount for signing | `issuers:` entry of `type: vault-pki` |
| CEL backstop (OpenBao only) | compiles its profiles into CEL roles inside the PKI mount, so the rules also hold for anyone who calls OpenBao directly | `policy: cel` on the issuer, `certadillo issuers push-cel` |
| Discovery source | inventories every certificate the PKI mount has stored | `discovery.sources` entry of `type: vault-pki` |
| Credential store | reads push-provisioning and issuer credentials from KV | `vault:` credential references |
| Key custody | keeps CA keys in Transit and encrypts secret columns | `CERTADILLO_SIGNER=vault-transit`, see [Key custody](../HSM.md) |

Certadillo stays in front in every case. Onboarding, the app's name scope,
profiles, the policy tree, approvals, rate limits, audit, alerts and renewal
run the same as for the built-in CA. Only the signing call goes to the PKI
mount.

## Vault or OpenBao

Both are supported and tested in CI, one job per product. The lab stack ships
OpenBao, for three reasons:

- OpenBao is licensed MPL 2.0, so it can be bundled in Certadillo's Compose
  stack and demo. Vault is under the Business Source License 1.1, which limits
  embedding or hosting it in an offering that competes with HashiCorp's
  products. Pointing Certadillo at a Vault cluster you already run is
  unaffected by this; bundling is where the question comes up. This is not
  legal advice: check the license terms that apply to your deployment.
- OpenBao's PKI engine has CEL roles, which let the backstop below enforce the
  profiles inside the CA. Vault Community has no equivalent.
- OpenBao 2.7 adds control groups for a second-person review of chosen paths.
  Certadillo does not need them (its own approvals run first), but they are
  useful for the paths Certadillo does not cover, such as writing CEL roles.

| Feature | Vault | OpenBao |
| --- | --- | --- |
| Issuer, `policy: role` | yes | yes |
| Issuer, `policy: cel` (the backstop) | no | 2.4 and later (tested on 2.7.3) |
| Discovery source | yes | yes |
| `vault:` credential references, KV v1 and v2 | yes | yes |
| CA keys and field encryption in Transit | yes | yes (the same tests run against both) |
| Namespaces (`namespace:`) | Enterprise | yes |

## Try it: the lab stack

```bash
cp deploy/.env.example deploy/.env      # set every value, including OPENBAO_DEV_ROOT_TOKEN
make up-openbao
```

This starts the usual lab stack plus three services from
`deploy/docker-compose.openbao.yml`:

| Service | Does |
| --- | --- |
| `openbao` | OpenBao 2.7.3 in dev mode: in memory, unsealed, listening on 127.0.0.1:8200. A lab, not a production server |
| `openbao-bootstrap` | runs `deploy/openbao/bootstrap.sh`: a PKI mount with a lab root, a KV v2 secret for a push target, the two ACL policies below, and a token for each written to a shared volume |
| `openbao-cel` | runs `certadillo issuers push-cel openbao` with the CEL admin token, then exits |

Certadillo starts after `openbao-cel` has finished, with
`deploy/openbao/policies.yaml` as its policy file. That file merges over the
shipped profiles (`include_defaults: true`) and adds OpenBao as the `openbao`
issuer and as the `openbao-pki` discovery source.

Route a policy folder to OpenBao, onboard an app in it and request a
certificate:

```bash
S=http://localhost:8080
A=(-H "X-API-Key: $ADMIN_KEY" -H "Content-Type: application/json")

curl -s "${A[@]}" -X POST $S/api/v1/folders -d '{
  "name": "via-openbao", "settings": {"issuer": {"value": "openbao", "locked": true}}}'
# 202 pending_approval: a second person approves the policy change in the console or with the approver key
```

Apps in that folder now get certificates from OpenBao. The response shows
`"backend": "openbao"` and the issuer `CN=Certadillo Lab OpenBao Root`.
Revoking the certificate in Certadillo revokes it in OpenBao:

```bash
curl -s -H "X-Vault-Token: $OPENBAO_DEV_ROOT_TOKEN" -X LIST http://127.0.0.1:8200/v1/pki/certs/revoked
```

Run the discovery source, which lists the mount's certificates:

```bash
curl -s -H "X-API-Key: $ADMIN_KEY" -X POST $S/api/v1/discovery/sources/openbao-pki/run
{"source":"openbao-pki","status":"ok","found":2,"new":0,"error":null}
```

A push target can use the KV secret the bootstrap wrote, with
`"credential_ref": "vault:secret/data/certadillo/targets/f5-lab#password"`.

Dev mode keeps everything in memory. After restarting `openbao`, recreate the
one-shot services so the mount, policies and tokens come back:

```bash
docker compose -f deploy/docker-compose.yml -f deploy/docker-compose.openbao.yml --env-file deploy/.env \
  up -d --force-recreate openbao openbao-bootstrap openbao-cel certadillo
```

## Configure an issuer

```yaml
issuers:
  openbao:
    type: vault-pki
    addr: https://bao.bank.internal:8200
    mount: pki_int
    policy: cel
    cel_role_prefix: certadillo-
    cel_domains: [bank.internal, bank.example]
    token_ref: file:/vault/agent/token          # optional
    cacert: /etc/certadillo/bao-ca.pem          # optional
    # namespace: payments                      # Vault Enterprise or OpenBao namespaces

  vault:
    type: vault-pki
    addr: https://vault.bank.internal:8200
    mount: pki_int
    policy: role
    role: certadillo
```

| Key | Default | Meaning |
| --- | --- | --- |
| `addr` | required | `https://` address. `http://` is refused unless `insecure_http: true`, which is for labs only |
| `mount` | `pki` | path of the PKI secrets engine |
| `policy` | `role` | `role`: sign with `<mount>/sign/<role>`. `cel`: sign with `<mount>/cel/sign/<prefix><profile>` (OpenBao only) |
| `role` | `certadillo` | the PKI role, for `policy: role` |
| `cel_role_prefix` | `certadillo-` | CEL role names are this prefix plus the profile name |
| `cel_domains` | none | DNS zones the CEL roles allow; required for `push-cel` |
| `token_ref` | none | a credential reference for the token. Without it, Certadillo uses `CERTADILLO_VAULT_TOKEN_FILE` or `CERTADILLO_VAULT_TOKEN` |
| `cacert` | system trust | CA bundle for the server's TLS certificate |
| `namespace` | none | sent as `X-Vault-Namespace` |

Route certificates to the issuer from a policy folder (`"issuer": {"value":
"openbao"}`) or from a profile (`issuer: openbao`), as for any
[upstream issuer](24-upstream-issuers.md). A misconfigured issuer stops
Certadillo at startup with the reason.

Certadillo checks what comes back: the certificate must carry the requested
public key and no DNS name the policy did not approve. Revocation in
Certadillo calls `<mount>/revoke`; the PKI engine has no revocation reasons, so
the reason stays in Certadillo's audit log. OCSP and CRLs for these
certificates come from the PKI mount, not from Certadillo.

The mount's intermediate and root are not Certadillo's CAs, but they arrive in
the chain of every certificate it issues there, and Certadillo watches them:
`UpstreamCAExpiring` warns a year before either expires and goes critical at
180 days. Renew the intermediate in the mount and set it as the default issuer
before then; certificates issued afterwards carry the new chain.

## Role mode and CEL mode

With `policy: role`, the PKI role is Vault's or OpenBao's only check on the
token. Certadillo runs its checks first, but anyone holding the application
token can call `<mount>/sign/certadillo` directly and get anything the role
allows. Keep the role as tight as the profiles it serves: `allowed_domains`,
`allow_subdomains`, `allow_wildcard_certificates`, `max_ttl`, `key_type` and
`key_bits`, `server_flag` and `client_flag`. One role serves every profile
routed to the issuer, so a role that must cover several profiles is as loose
as the loosest of them.

With `policy: cel` (OpenBao), each profile gets its own CEL role, compiled from
the profile itself. A request that the profile forbids is refused inside
OpenBao, whoever sends it.

## The CEL backstop

`certadillo issuers push-cel <issuer>` compiles the profiles and writes one CEL
role per profile to `<mount>/cel/roles/<prefix><profile>`:

```console
$ certadillo issuers push-cel openbao --token-ref file:/run/secrets/cel-admin
wrote pki/cel/roles/certadillo-tls-server  (profile tls-server)
wrote pki/cel/roles/certadillo-tls-wildcard  (profile tls-wildcard)
wrote pki/cel/roles/certadillo-tls-client  (profile tls-client)
wrote pki/cel/roles/certadillo-mtls-service  (profile mtls-service)
wrote pki/cel/roles/certadillo-spiffe-svid  (profile spiffe-svid)
wrote pki/cel/roles/certadillo-code-signing  (profile code-signing)
wrote pki/cel/roles/certadillo-windows-kdc  (profile windows-kdc)
wrote pki/cel/roles/certadillo-smime  (profile smime)
skipped tls-server-pq: ML-DSA keys are not covered by the CEL backstop yet
skipped windows-logon: Windows logon certificates need UPN otherName SANs and the SID extension, which OpenBao CEL roles cannot produce
skipped adcs-user: routed to the AD CS gateway, not to OpenBao
```

`--profile` pushes chosen profiles only, and fails on one that cannot be
compiled. `--dry-run` prints the compiled roles without writing them. The
command needs the policy file and a token, but no database, so it can run from
a pipeline whenever the profiles or zones change.

The compiled role builds the whole certificate from the request fields
Certadillo sends (`common_name`, `dns_names`, `uri_sans`, `email_sans`, `ttl`)
and takes only the public key from the CSR. Names placed in the CSR are
ignored, so they cannot be smuggled through.

| The CEL role enforces | Only Certadillo enforces |
| --- | --- |
| which name types the profile allows (DNS, SPIFFE URI, email) | each app's own name scope |
| DNS names inside `cel_domains`, label syntax, wildcards per profile | key reuse on renewal |
| SPIFFE trust domain and ID syntax | approvals and dual control |
| email domains inside `cel_domains` | rate limits |
| the profile's maximum lifetime | the audit trail |
| key algorithm, RSA size and EC curve | |
| key usage, EKUs (including KDC and smart-card OIDs) and `CA:FALSE` | |

`cel_domains` is the set of zones the mount may issue for, which is usually
wider than any one app's scope. The backstop limits what a stolen token can
get; it does not replace the per-app scope check.

A refused request comes back from OpenBao with HTTP 500 and the reasons:

```text
1 error occurred:
	* certadillo policy (tls-server): a DNS name is outside bank.internal; wildcard names are not allowed for this profile
```

Through Certadillo this does not happen in normal use, because the same rules
already ran. If it does, the profile and the CEL roles are out of step: run
`push-cel` again.

### Close the other paths

CEL roles only apply to `<mount>/cel/sign` and `<mount>/cel/issue`. In OpenBao
2.7, `<mount>/sign/<role>`, `<mount>/issue/<role>`, `<mount>/sign-verbatim` and
the mount's ACME directory do not run them. For the backstop to mean anything:

- give the application token only `deploy/openbao/certadillo-app.hcl`, which
  allows `cel/sign/certadillo-*` and nothing else that issues;
- create no PKI roles on that mount, or none the application token can use;
- do not enable ACME on that mount (use a separate mount for ACME clients);
- write CEL roles with a separate token (`certadillo-cel-admin.hcl`), kept off
  the application server. A token that can rewrite CEL roles can switch the
  backstop off.

The test suite checks the first point against a real OpenBao: the shipped
application policy gets 403 on every one of those paths.

### What the CEL backstop does not cover

Profiles that need what CEL roles cannot produce are skipped, and requests for
them should not be routed to OpenBao in CEL mode: Windows logon (UPN otherName
SANs and the SID extension), ML-DSA keys, and profiles routed to the AD CS
gateway. OpenBao exposes the CSR's public key to CEL as raw bytes, so the key
check identifies the EC curve and the RSA size by the length of the
SubjectPublicKeyInfo. That is exact for the named curves and conservative for
RSA (a key slightly under the minimum size can pass); Certadillo's own check
is exact.

## Discovery source

```yaml
discovery:
  sources:
    bao-pki:
      type: vault-pki
      addr: https://bao.bank.internal:8200
      mount: pki_int
      token_ref: file:/vault/agent/token   # optional, as for the issuer
      interval_hours: 6
```

The source lists `<mount>/certs` and reads each certificate, with the location
`vault:<mount>/<serial>`. It needs `list` on `<mount>/certs` and `read` on
`<mount>/cert/*`. Certificates issued with `no_store` are not stored by the
engine and so cannot be found this way; inventory them through Certadillo,
which records everything it issued. Run a source on demand with `POST
/api/v1/discovery/sources/<name>/run`.

## Credentials in KV

Push targets, upstream issuers and audit sinks take credential references. A
`vault:` reference reads one field of a KV secret at the moment of use:

| Reference | KV version |
| --- | --- |
| `vault:secret/data/certadillo/targets/f5#password` | v2 (note the `data/` segment) |
| `vault:kv/certadillo/targets/f5#password` | v1 |

These reads go to `CERTADILLO_VAULT_ADDR`, with the token from
`CERTADILLO_VAULT_TOKEN_FILE` (or `CERTADILLO_VAULT_TOKEN`), the namespace
from `CERTADILLO_VAULT_NAMESPACE` and the CA bundle from
`CERTADILLO_VAULT_CACERT`. The token file is read again on every call, so the
token Vault Agent or OpenBao Agent renews is picked up without a restart. The
value is never stored, logged or audited; only the reference is.

## Shipped ACL policies

| File | For | Allows |
| --- | --- | --- |
| `deploy/openbao/certadillo-app.hcl` | application token, OpenBao with `policy: cel` | `pki/cel/sign/certadillo-*`, `pki/revoke`, list and read of `pki/certs` and `pki/cert/*`, read of `secret/data/certadillo/targets/*` |
| `deploy/openbao/certadillo-cel-admin.hcl` | `push-cel` | create, read, update and delete of `pki/cel/roles/certadillo-*` |
| `deploy/vault/certadillo-pki.hcl` | application token, `policy: role` (Vault or OpenBao) | `pki/sign/certadillo`, revoke, list and read of certificates, the same KV path |
| `deploy/vault/certadillo-app.hcl` | application token with CA keys in Transit | signing with issuing keys, field encryption |
| `deploy/vault/certadillo-ceremony.hcl` | the key ceremony | creating a new issuing key (see [Key custody](../HSM.md)) |

Adjust the mount, prefix, role name and KV path to your configuration. A token
that combines several uses gets the union of the policies it needs.

## Production

- Run OpenBao or Vault as a real cluster: integrated storage, TLS, auto-unseal,
  audit devices. Never dev mode.
- Make the PKI mount an intermediate, with its CSR signed by your offline root
  (see [Offline root ceremony](26-offline-root.md)), and set `pki/config/urls`
  so certificates carry the AIA and CRL locations clients can reach.
- Give Certadillo its token through Vault Agent or OpenBao Agent (AppRole,
  Kubernetes or cloud auth) writing to a file, and point
  `CERTADILLO_VAULT_TOKEN_FILE` or `token_ref: file:` at it.
- Keep the CEL admin token in the pipeline that runs `push-cel`, not on the
  Certadillo servers.
- Schedule `pki/tidy` on the mount; Certadillo keeps its own record of what it
  issued.
- With `CERTADILLO_EGRESS_ALLOW` set, add the cluster's address to the list.

## How it is tested

`tests/test_vault_openbao.py` starts a real `vault server -dev` and a real
`bao server -dev` and runs the same tests against both: signing in role mode,
revocation, discovery, KV v1 and v2 credential references with token renewal,
an issue-and-revoke round trip through the API with a policy folder routed to
the server, and the shipped ACL policies loaded as they are. On OpenBao it also
pushes the compiled CEL roles and checks that they issue the right key usage,
EKUs and names, that they refuse direct requests the profiles forbid (names
outside the zones, wildcards, long lifetimes, wrong name types, weak keys,
wrong curves, foreign SPIFFE trust domains), that names in the CSR are
ignored, and that the application policy has no path around them.
`tests/test_vault_signer.py` runs the Transit signer tests against either
binary (`CERTADILLO_TEST_VAULT_BIN=bao`). The CI job `secrets-engines` runs
both files once with Vault and once with OpenBao, and fails if a test was
skipped because the binary was missing.
