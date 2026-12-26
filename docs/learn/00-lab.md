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
The commands also use `curl`, `jq` (1.6 or newer) and `openssl`.

## Load the helper

The track pages use a few short commands from `docs/learn/lab.sh`. Load it
once in your shell, after setting `S` and the two keys:

```bash
source docs/learn/lab.sh
api GET /api/v1/cas            # prints HTTP 200 and the answer
```

`api METHOD PATH field=value ...` sends a request with `$ADMIN_KEY` (or
`-k "$OTHER_KEY"`), checks the status (`-e 201` when it should not be 200) and
prints the answer. `field=@file` reads a file, such as a CSR, and
`field:=json` sends a number, a list or an object. `keep APP_ID '.id'` saves
a value from the last answer for the next steps. Each page also shows the
plain curl command under "Without the helper".

## Follow a track, or run it

Each track page shows every command with the reason for it. To run a whole
track, step by step, pausing before each one:

```bash
bash docs/learn/scripts/app-team.sh
```

It does the "before you start" part for you and stops at the first step that
does not answer as the guide says. `LAB_AUTO=1` runs it without pauses. The
scripts are generated from the same steps as the pages, and the build runs
each of them against a live server.

`certadillo lab run app-team --server $S` runs the same steps from Python,
without curl or jq.

## Start again

Stop the server and delete `./lab-data`. The next start creates a new root
and issuing CA.
