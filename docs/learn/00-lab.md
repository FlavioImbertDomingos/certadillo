# Lab setup

The tracks run against a Certadillo of your own, never a production one: they
create teams, apps and certificates. This takes about five minutes.

## Start a lab server

With Python 3.11 or newer:

```bash
git clone https://github.com/FlavioImbertDomingos/certadillo.git && cd certadillo
pip install -e .
export ADMIN_KEY=$(openssl rand -hex 24) APPROVER_KEY=$(openssl rand -hex 24)
CERTADILLO_BOOTSTRAP_ADMIN_KEY=$ADMIN_KEY CERTADILLO_BOOTSTRAP_APPROVER_KEY=$APPROVER_KEY \
  CERTADILLO_DATA_DIR=./lab-data certadillo serve --port 8080 &
export S=http://localhost:8080
```

Or the full stack with PostgreSQL, Prometheus and Grafana: see
[getting started](../guide/02-getting-started.md#option-2-the-full-stack-with-docker).

Two keys exist from the start: an admin (`$ADMIN_KEY`) and an approver
(`$APPROVER_KEY`), so that requests needing a second person can be decided.
The commands also use `jq` and `openssl`.

## Follow a track, or run it

Each track page shows every command with the reason for it. Steps that keep a
value (an app's ID, a key) say so: `Keep id as $APP_ID` means
`export APP_ID=<the id in the answer>` before the next step.

To see a whole track run, against your lab server:

```bash
certadillo lab list
certadillo lab run app-team --server $S
```

`lab run` does the "before you start" part too, and stops at the first step
that does not answer as the guide says.

## Start again

Stop the server and delete `./lab-data`. The next start creates a new root
and issuing CA.
