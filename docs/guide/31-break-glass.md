# Break-glass custodians and the emergency unlock

Some secrets exist only to recover the PKI on its worst day: the HSM PINs and
partition credentials, the offline root's passphrase, the unseal or recovery
shares of Vault or OpenBao. They are split between people, and they fail
quietly. A holder changes jobs, nobody re-splits the secret, and two years
later the quorum cannot be met on the night it is needed.

Certadillo keeps a register of who holds each one, notices when a holder
leaves, and tracks a yearly drill. It never stores the secrets themselves.

## The register

```bash
certadillo break-glass add root-hsm-pin --kind hsm_pin --threshold 2 --protects root-ca --owner pki-team
certadillo break-glass add-custodian root-hsm-pin alice --email alice@bank.example --principal alice --share 1/3
certadillo break-glass add-custodian root-hsm-pin bob --email bob@bank.example --share 2/3
certadillo break-glass add-custodian root-hsm-pin carol --email carol@bank.example --share 3/3
certadillo break-glass list
```

Kinds: `hsm_pin`, `hsm_partition`, `offline_root_passphrase`, `unseal_shares`,
`recovery_shares`, `other`. The threshold is how many holders it takes to
unlock (M of N). The owner is who keeps the register up to date; alerts name
them. Everything is in the audit trail.

The same through the API (`admin` writes; `approver` and `auditor` read):

```bash
curl -s "${A[@]}" -X POST $S/api/v1/break-glass -d '{"name": "openbao-unseal", "kind": "unseal_shares", "threshold": 3, "protects": "openbao-prod"}'
curl -s "${A[@]}" -X POST $S/api/v1/break-glass/openbao-unseal/custodians -d '{"holder": "dave", "email": "dave@bank.example"}'
curl -s "${A[@]}" $S/api/v1/break-glass
```

## When a holder leaves

Certadillo notices in two ways:

- a holder linked to a Certadillo login (`--principal`) counts as gone as soon
  as that login is deactivated;
- the IdP's or HR system's leaver workflow (Entra ID Lifecycle Workflows, Okta
  Workflows, a SailPoint leaver event) calls
  `POST /api/v1/custodians/leavers` with the person's name, email or login.
  The answer lists the shares they held, usually none. Matching ignores case.

```bash
curl -s "${A[@]}" -X POST $S/api/v1/custodians/leavers -d '{"holders": ["bob@bank.example"]}'
```

Either way `CustodianLeft` fires (critical): re-split the secret that week,
then take the holder off the register with
`certadillo break-glass remove-custodian NAME ID` (or `DELETE
/api/v1/break-glass/{name}/custodians/{id}`). `BreakGlassQuorumAtRisk` fires as
a warning when the usable holders only just meet the threshold, and as
critical when they no longer do.

## The emergency-unlock drill

Once a year, the holders who would be called prove they still can unlock:
they meet, unlock (an HSM login with their PED keys or cards, an unseal of a
test Vault from the real shares, opening the offline root's key), and the
result is recorded:

```bash
certadillo break-glass drill root-hsm-pin --participant alice --participant bob --outcome passed
```

A passed drill needs at least the threshold of different current holders
(by name, email or login); anyone else listed is refused. A failed drill is
recorded too, with what went wrong (`--notes`). `EmergencyUnlockDrillDue`
fires when there has been no passed drill for a year, or none in the first
month after the secret was registered.

See the [runbook](../RUNBOOK.md#custodianleft) for each alert.
