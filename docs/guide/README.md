# Certadillo user guide

This guide covers everything a platform team or an application team needs to run Certadillo and get certificates from it. Every command in it was run against a live server while the guide was written.

The same pages, plus interactive 3D walkthroughs of each protocol, are served by a running Certadillo at `/kb`.

The whole guide, with the learning path first, is also one PDF: `certadillo-guide-<version>.pdf` on each [GitHub release](https://github.com/FlavioImbertDomingos/certadillo/releases), or `python scripts/build_pdf.py`.

## Start here

| If you are | Read |
| --- | --- |
| New to Certadillo | [Concepts](01-concepts.md), then [Getting started](02-getting-started.md) |
| An app team that needs certificates | [Onboarding](03-onboarding.md), then the page for your protocol |
| Running the platform | [Administration](15-administration.md), [Alerting and observability](13-alerting-observability.md), the [runbook](../RUNBOOK.md) |
| Learning by doing | The [learning path](../learn/README.md): a hands-on track for each role, tested on every build |

## Protocols

Pick the protocol your client already speaks. They all go through the same onboarding, policy checks and audit trail.

| Page | Use it for |
| --- | --- |
| [REST API and CLI](04-rest-api.md) | Scripts, pipelines, anything you control end to end |
| [ACME](05-acme.md) | Web servers and Kubernetes: certbot, cert-manager, lego, acme.sh, win-acme |
| [EST](06-est.md) | Devices and appliances that support RFC 7030 (ATMs, IoT, newer network gear) |
| [SCEP](07-scep.md) | MDM-managed devices (Intune, Jamf), routers, VPN concentrators, legacy appliances |
| [CMP](18-cmp.md) | Telecom and industrial equipment that speaks RFC 9483 lightweight CMP |
| [SSH certificates](08-ssh.md) | Short-lived user and host certificates for OpenSSH |
| [Workload identity (SPIFFE)](09-workload-identity.md) | Service-to-service mTLS with SPIFFE IDs |
| [Code signing and S/MIME](10-code-signing-smime.md) | Release signing (with dual control) and email certificates |
| [Windows and AD CS](20-windows-adcs.md) | Auditing AD CS templates, smart-card logon certificates, and using AD CS as a backend |

## Operating it

- [Revocation: OCSP and CRL](11-revocation.md)
- [Renewal campaigns: planned early renewal before a mass revocation](19-renewal-campaigns.md)
- [Post-quantum: ML-DSA certificates and the crypto-agility drill](27-post-quantum.md)
- [Offline root ceremony: the root key never on the server](26-offline-root.md)
- [Upstream issuers: Let's Encrypt and other ACME CAs, DigiCert, AWS Private CA, EJBCA](24-upstream-issuers.md)
- [HashiCorp Vault and OpenBao: PKI issuer, CEL backstop, discovery and KV credentials](28-vault-openbao.md)
- [The policy tree: folders with inherited and locked settings](23-policy-tree.md)
- [Push provisioning: install certificates on F5, hosts, Kubernetes and ACM](22-push-provisioning.md)
- [Discovery and inventory](12-discovery-inventory.md)
- [Alerting and observability](13-alerting-observability.md)
- [Audit shipping: signed, tamper-evident copies to a SIEM and S3 Object Lock](25-audit-shipping.md)
- [Automation: CLI, Ansible, PowerShell, CI](14-automation.md)
- [AI agents: Certadillo as read-only MCP tools](29-mcp.md)
- [Renewal paths that depend on themselves](30-self-dependency.md)
- [Break-glass custodians and the emergency unlock](31-break-glass.md)
- [Audit questions and PCI DSS evidence](32-audit-evidence.md)
- [Evaluating an AI agent](33-agent-evaluation.md)
- [Zero-trust access with an external IdP (Entra ID, Vault, OIDC)](21-zero-trust-auth.md)
- [Administration: roles, approvals, CAs, HSM, configuration](15-administration.md)
- [API reference](16-api-reference.md)
- [Troubleshooting and policy errors](17-troubleshooting.md)
