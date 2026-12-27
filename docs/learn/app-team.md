# Get and renew certificates for your app

For app teams. About 30 minutes.

Watch it first: [the video](https://github.com/FlavioImbertDomingos/certadillo/releases/download/v0.4.0/certadillo-app-team.mp4) (also in [training-videos](../../training-videos/certadillo-app-team.mp4)).

You own a service that needs TLS. Your PKI team has onboarded your app and given you a key. You will ask for a certificate, read a refusal and fix it, then renew.

Every command below is run by `tests/test_learning_path.py` against a real Certadillo, so it works as written. Start the lab ([setup](00-lab.md)), load the helper with `source docs/learn/lab.sh`, and run each step; or run the whole track with `bash docs/learn/scripts/app-team.sh`.

## Before you start

Someone else has already done this (the lab script does it for you):

- Create the card-auth team
- Onboard the card-auth app
- Find the card-auth onboarding request
- Approve card-auth, as the approver
- Give the app a credential

## Steps

### 1. Make a key and a CSR, with one name too many

The key never leaves your machine; only the CSR is sent.

```bash
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout bad.key -out bad.csr -subj "/CN=auth.cards.lab.internal" -addext "subjectAltName=DNS:auth.cards.lab.internal,DNS:auth.marketing.example"
```

### 2. Ask for the certificate

Certadillo checks every name against your app's scope.

```bash
api -k "$APP_KEY" -e 422 POST /api/v1/certificates csr_pem=@bad.csr
```

<details><summary>Without the helper</summary>

```bash
curl -s -H "X-API-Key: $APP_KEY" -X POST -H 'Content-Type: application/json' -d "$(jq -n --rawfile csr_bad bad.csr '{"csr_pem": $csr_bad}')" $S/api/v1/certificates
```

</details>

Expect `422`. Look at `explanation.steps`: what is wrong, why, the fix, and who can make it; `explanation.csr_command`: a CSR that would pass.

### 3. Make the CSR the refusal suggests

Only the names in your scope, with a key the profile accepts.

```bash
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout ok.key -out ok.csr -subj "/CN=auth.cards.lab.internal" -addext "subjectAltName=DNS:auth.cards.lab.internal"
```

### 4. Ask again

This time every rule passes.

```bash
api -k "$APP_KEY" -e 201 POST /api/v1/certificates csr_pem=@ok.csr
keep CERT_ID '.id'
```

<details><summary>Without the helper</summary>

```bash
curl -s -H "X-API-Key: $APP_KEY" -X POST -H 'Content-Type: application/json' -d "$(jq -n --rawfile csr_ok ok.csr '{"csr_pem": $csr_ok}')" $S/api/v1/certificates
```

</details>

With the CLI:

```bash
certadillo cert request --cn auth.cards.lab.internal --san auth.cards.lab.internal --out ./tls
```

Expect `201`. Look at `pem` is your certificate and `chain_pem` the intermediates to serve with it.

### 5. See your certificates

An app key sees only its own app's certificates.

```bash
api -k "$APP_KEY" GET /api/v1/certificates
```

<details><summary>Without the helper</summary>

```bash
curl -s -H "X-API-Key: $APP_KEY" $S/api/v1/certificates
```

</details>

Expect `200`.

### 6. Make a new key for the renewal

A renewal always gets a new key pair.

```bash
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout renew.key -out renew.csr -subj "/CN=auth.cards.lab.internal" -addext "subjectAltName=DNS:auth.cards.lab.internal"
```

### 7. Renew

The old certificate is marked superseded once the new one is issued.

```bash
api -k "$APP_KEY" -e 201 POST /api/v1/certificates/$CERT_ID/renew csr_pem=@renew.csr
```

<details><summary>Without the helper</summary>

```bash
curl -s -H "X-API-Key: $APP_KEY" -X POST -H 'Content-Type: application/json' -d "$(jq -n --rawfile csr_renew renew.csr '{"csr_pem": $csr_renew}')" $S/api/v1/certificates/$CERT_ID/renew
```

</details>

With the CLI:

```bash
certadillo cert renew-if-due --dir ./tls  # from cron or a systemd timer
```

Expect `201`.

## Check yourself

- [ ] I can read a refusal and know whether I fix it or ask the PKI team
- [ ] My key is made on my host and never sent
- [ ] Renewal runs on a timer, with a new key each time
