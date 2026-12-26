# Helper for the learning path. Load it into your shell once:
#
#   export S=http://localhost:8080 ADMIN_KEY=... APPROVER_KEY=...
#   source docs/learn/lab.sh
#
# Then each step is one short command:
#
#   api POST /api/v1/teams name=web contact_email=web@lab.example
#   api -k "$APP_KEY" -e 422 POST /api/v1/certificates csr_pem=@bad.csr
#   keep APP_ID .id
#
# api [-k KEY] [-e STATUS] METHOD PATH [FIELD...]
#   -k KEY      the API key to use (default $ADMIN_KEY)
#   -e STATUS   the HTTP status you expect; anything else is an error (default 200)
#   name=text   a text field
#   name=@file  a text field read from a file (a CSR or a certificate)
#   name:=json  a number, true/false, a list or an object, as JSON
# It prints the status and the answer, and keeps the answer for `keep`.
#
# keep VAR JQ   saves a value from the last answer, e.g. keep APP_ID .id
# Needs bash, curl, jq and openssl.

: "${S:?set S to your lab server, e.g. export S=http://localhost:8080}"
LAST=""

api() {
  local key="${ADMIN_KEY:-}" want=200
  while [ $# -gt 0 ]; do
    case "$1" in
      -k) key="$2"; shift 2 ;;
      -e) want="$2"; shift 2 ;;
      *) break ;;
    esac
  done
  local method="$1" path="$2"; shift 2
  local args=() filter="{}" i=0 field name value
  for field in "$@"; do
    i=$((i + 1))
    case "$field" in
      *:=*) name="${field%%:=*}"; value="${field#*:=}"; args+=(--argjson "v$i" "$value") ;;
      *=@*) name="${field%%=@*}"; value="${field#*=@}"; args+=(--rawfile "v$i" "$value") ;;
      *=*)  name="${field%%=*}"; value="${field#*=}"; args+=(--arg "v$i" "$value") ;;
      *) echo "api: field '$field' is not name=value, name=@file or name:=json" >&2; return 2 ;;
    esac
    filter="$filter + {\"$name\": \$v$i}"
  done
  local opts=(-s -w '\n%{http_code}' -X "$method" -H "X-API-Key: $key")
  if [ $# -gt 0 ]; then
    local body
    body=$(jq -n "${args[@]}" "$filter") || return 2
    opts+=(-H "Content-Type: application/json" -d "$body")
  fi
  local out status
  out=$(curl "${opts[@]}" "$S$path") || { echo "api: cannot reach $S" >&2; return 2; }
  status="${out##*$'\n'}"
  LAST="${out%$'\n'*}"
  echo "HTTP $status"
  if jq -e . >/dev/null 2>&1 <<<"$LAST"; then jq . <<<"$LAST"; else printf '%s\n' "$LAST"; fi
  if [ "$status" != "$want" ]; then
    echo "expected HTTP $want" >&2
    return 1
  fi
}

keep() {
  local value
  value=$(jq -er "$2" <<<"$LAST") || { echo "keep: $2 is not in the last answer" >&2; return 1; }
  export "$1=$value"
  echo "$1=$value"
}

# step TITLE WHY: shows what comes next and waits for Enter (not with LAB_AUTO=1)
step() {
  printf '\n\033[1m== %s\033[0m\n%s\n' "$1" "$2"
  if [ "${LAB_AUTO:-}" != 1 ] && [ -t 0 ]; then read -r -p "Press Enter to run it. " _; fi
}
