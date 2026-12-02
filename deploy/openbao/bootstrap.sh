#!/bin/sh
# One-shot setup of the lab OpenBao for Certadillo (runs in the openbao image).
# Idempotent: safe to run again against the same server.
set -eu
export BAO_ADDR="${BAO_ADDR:-http://openbao:8200}"
export BAO_TOKEN="${BAO_DEV_ROOT_TOKEN:?set OPENBAO_DEV_ROOT_TOKEN}"
OUT=/openbao/token

i=0
until bao status >/dev/null 2>&1; do
  i=$((i + 1)); [ "$i" -gt 60 ] && { echo "openbao did not come up" >&2; exit 1; }
  sleep 1
done

# PKI: a lab root inside OpenBao. In production the mount holds an
# intermediate signed by your offline root (docs/guide/28-vault-openbao.md).
if ! bao secrets list -format=json | grep -q '"pki/"'; then
  bao secrets enable -max-lease-ttl=87600h pki
  bao write -field=serial_number pki/root/generate/internal \
    common_name="Certadillo Lab OpenBao Root" key_type=ec key_bits=384 ttl=87600h >/dev/null
  bao write pki/config/urls issuing_certificates="$BAO_ADDR/v1/pki/ca" crl_distribution_points="$BAO_ADDR/v1/pki/crl" >/dev/null
fi
# No pki/roles here on purpose: the application token may only use the CEL
# roles that `certadillo issuers push-cel` writes (the openbao-cel service).

# KV v2 for push-provisioning credentials (dev mode already mounts secret/)
bao secrets list -format=json | grep -q '"secret/"' || bao secrets enable -version=2 -path=secret kv
bao kv put -mount=secret certadillo/targets/f5-lab username=certadillo password=lab-only-not-a-secret >/dev/null

bao policy write certadillo-app /openbao/config/certadillo-app.hcl
bao policy write certadillo-cel-admin /openbao/config/certadillo-cel-admin.hcl

umask 077
bao token create -orphan -no-default-policy -policy=certadillo-app -ttl=720h -display-name=certadillo-app \
  -field=token > "$OUT/certadillo"
bao token create -orphan -no-default-policy -policy=certadillo-cel-admin -ttl=24h -display-name=certadillo-cel-admin \
  -field=token > "$OUT/cel-admin"
chown 10001:10001 "$OUT/certadillo" "$OUT/cel-admin"   # the Certadillo image's uid
echo "openbao ready: pki, secret/certadillo/targets, tokens in $OUT"
