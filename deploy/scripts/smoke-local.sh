#!/usr/bin/env bash
# Local end-to-end check of the PRODUCTION IMAGE against a disposable PostgreSQL 17 that only
# accepts verified TLS 1.3, with the same three-role split as Azure (admin / migrator / app).
# Everything is synthetic and removed afterwards. It touches no Azure resource and no existing
# database; it needs Docker, openssl, curl and bun on the machine running it.
#
#   docker build -t kitty-manager:local .
#   bash deploy/scripts/smoke-local.sh kitty-manager:local
#
# Key material is split by purpose and only PUBLIC certificates reach the application:
#   $WORK/private  CA and server private keys (0700, files 0600): never mounted anywhere
#   $WORK/dbtls    the database server's certificate and key: mounted ONLY into the database container
#   $WORK/pki      public CA certificates (0755, files 0644): the only thing mounted into app/migration
#                  containers, which run as uid 10001
set -euo pipefail

# The operator creates secret files under umask 077. Run the whole test under it so that any file
# that must be readable by uid 10001 has to get its mode explicitly (it cannot rely on the umask).
umask 077

IMAGE="${1:-kitty-manager:local}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
RUN="kittysmoke$$"
NET="${RUN}-net"
export MSYS_NO_PATHCONV=1   # Git Bash on Windows must not rewrite container paths
WORK="$(mktemp -d)"         # mode 0700
PRIV="$WORK/private"; PKI="$WORK/pki"; DBTLS="$WORK/dbtls"
mkdir "$PRIV" "$PKI" "$DBTLS"
chmod 700 "$PRIV" "$DBTLS"
chmod 755 "$PKI"            # public: uid 10001 must be able to traverse it
hostpath() { if command -v cygpath >/dev/null 2>&1; then cygpath -m "$1"; else printf '%s' "$1"; fi; }
PKI_MOUNT="$(hostpath "$PKI")"; DBTLS_MOUNT="$(hostpath "$DBTLS")"
DB_HOST="db.kitty.test"           # the name in the server certificate (and the only valid one)
APP_PORT="${SMOKE_PORT:-3399}"
BOT_TOKEN="123456:TEST-synthetic-token-not-real"
ALLOWED_ID=424242
FS_ERR='EACCES|EPERM|ENOENT|ENOTDIR|EISDIR|Permission denied|No such file'
pass=0; fail=0
ok()   { echo "  ok   $*"; pass=$((pass+1)); }
bad()  { echo "  FAIL $*"; fail=$((fail+1)); }
check(){ if eval "$2"; then ok "$1"; else bad "$1"; fi; }
# expect_fail <description> <regex the output must match> <regex it must NOT match> <command...>
expect_fail() {
  local desc="$1" must="$2" mustnot="$3"; shift 3
  local out rc=0; out="$("$@" 2>&1)" || rc=$?
  if [ "$rc" -ne 0 ] && grep -Eq "$must" <<<"$out" && { [ -z "$mustnot" ] || ! grep -Eq "$mustnot" <<<"$out"; }; then
    ok "$desc"
  else
    bad "$desc (exit $rc; wanted /$must/): $(head -c 400 <<<"$out")"
  fi
}

VOL="${RUN}-permtest"
cleanup() {
  docker rm -f "${RUN}-db" "${RUN}-app" >/dev/null 2>&1 || true
  docker network rm "$NET" >/dev/null 2>&1 || true
  docker volume rm "$VOL" >/dev/null 2>&1 || true
  rm -rf "$WORK"
}
trap cleanup EXIT

rand() { openssl rand -hex 16; }
MIG_PW="$(rand)"; APP_PW="$(rand)"

echo "== TLS material (private CA; server certificate for ${DB_HOST})"
cd "$PRIV"
openssl req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.pem -days 2 -subj "/CN=kitty smoke CA" >/dev/null 2>&1
openssl req -newkey rsa:2048 -nodes -keyout server.key -out server.csr -subj "/CN=${DB_HOST}" >/dev/null 2>&1
printf "subjectAltName=DNS:%s\n" "$DB_HOST" > san.ext
openssl x509 -req -in server.csr -CA ca.pem -CAkey ca.key -CAcreateserial -out server.crt -days 2 -extfile san.ext >/dev/null 2>&1
# a second, unrelated CA: connections verified against it must fail
openssl req -x509 -newkey rsa:2048 -nodes -keyout other.key -out other-ca.pem -days 2 -subj "/CN=some other CA" >/dev/null 2>&1
chmod 600 ./*.key
# Public certificates are published with explicit modes (umask 077 would make them unreadable to uid 10001).
install -m 644 ca.pem "$PKI/ca.pem"
install -m 644 other-ca.pem "$PKI/other-ca.pem"
# The database container gets its own certificate and key, and nothing else.
install -m 644 server.crt "$DBTLS/server.crt"
install -m 600 server.key "$DBTLS/server.key"
cd "$ROOT"

mode() { stat -c '%a' "$1"; }
echo "== key separation"
if [ "$(uname -s)" = Linux ]; then
  check "private keys are 0600 inside a 0700 directory" '[ "$(mode "$PRIV")" = 700 ] && [ "$(mode "$PRIV/ca.key")" = 600 ] && [ "$(mode "$PRIV/server.key")" = 600 ] && [ "$(mode "$PRIV/other.key")" = 600 ]'
  check "public CA directory is 0755 and its certificates 0644" '[ "$(mode "$PKI")" = 755 ] && [ "$(mode "$PKI/ca.pem")" = 644 ] && [ "$(mode "$PKI/other-ca.pem")" = 644 ]'
else
  echo "  skip POSIX mode assertions: this host's filesystem does not keep modes ($(uname -s)); the Linux-semantics checks below use a Docker volume instead"
fi
check "the public CA directory holds only the two CA certificates" '[ "$(ls "$PKI" | sort | tr "\n" " ")" = "ca.pem other-ca.pem " ] && ! grep -rlq "PRIVATE KEY" "$PKI"'
check "the database key is not in the application mount" '[ ! -e "$PKI/server.key" ] && [ ! -e "$PKI/ca.key" ] && [ ! -e "$PKI/other.key" ]'

# Runs as the application's uid, with the application's restrictions and the exact mount used below.
# Exit 11: directory not traversable; 12: file not readable; 13: unreadable content.
cert_preflight() { # <docker -v spec> <directory in container> <file>...
  local mount="$1" dir="$2"; shift 2
  docker run --rm --user 10001:10001 --network none --read-only --cap-drop ALL --security-opt no-new-privileges \
    -v "$mount" --entrypoint sh "$IMAGE" -c '
      dir="$1"; shift
      [ -d "$dir" ] && [ -x "$dir" ] || { echo "directory $dir is not traversable by uid $(id -u)"; exit 11; }
      for f in "$@"; do
        [ -r "$dir/$f" ] || { echo "$dir/$f is not readable by uid $(id -u)"; exit 12; }
        head -c 1 "$dir/$f" >/dev/null 2>&1 || { echo "$dir/$f cannot be read by uid $(id -u)"; exit 13; }
      done' sh "$dir" "$@"
}

echo "== certificate readability preflight (as uid 10001)"
# 1. Prove the preflight itself with REAL Linux permission semantics. A Docker volume lives on the Linux
#    side even under Docker Desktop, unlike a bind mount from a Windows or macOS directory.
docker volume create "$VOL" >/dev/null
docker run --rm --user 0:0 -v "$VOL:/w" --entrypoint sh "$IMAGE" -c '
  mkdir /w/good /w/dir700 /w/file600
  for d in good dir700 file600; do echo x > "/w/$d/ca.pem"; done
  chmod 755 /w/good; chmod 644 /w/good/ca.pem
  chmod 644 /w/dir700/ca.pem; chmod 700 /w/dir700          # what "mktemp -d" produces
  chmod 755 /w/file600; chmod 600 /w/file600/ca.pem        # what umask 077 produces
  chown -R 0:0 /w'
check "preflight passes for a 0755 directory and a 0644 file" 'cert_preflight "$VOL:/w:ro" /w/good ca.pem'
expect_fail "preflight catches a 0700 directory (the CI failure)" 'not traversable' '' cert_preflight "$VOL:/w:ro" /w/dir700 ca.pem
expect_fail "preflight catches a 0600 certificate (umask 077)" 'not readable' '' cert_preflight "$VOL:/w:ro" /w/file600 ca.pem
# 2. The real mount used by every application and migration container below.
if cert_preflight "$PKI_MOUNT:/certs:ro" /certs ca.pem other-ca.pem; then
  ok "the public CA directory is traversable and its certificates readable by uid 10001"
else
  bad "the public CA mount is not readable by uid 10001; stopping before any TLS test can fail for the wrong reason"
  echo; echo "passed=$pass failed=$fail"; exit 1
fi

docker network create "$NET" >/dev/null
echo "== PostgreSQL 17, TLS 1.3 only (receives its own key; the application never sees it)"
docker run -d --name "${RUN}-db" --network "$NET" --network-alias "$DB_HOST" \
  -e POSTGRES_PASSWORD="$(rand)" -v "$DBTLS_MOUNT:/tls:ro" postgres:17-alpine sh -c '
    mkdir -p /ssl && cp /tls/server.crt /tls/server.key /ssl/ && chown postgres /ssl/* && chmod 600 /ssl/server.key
    exec docker-entrypoint.sh postgres -c ssl=on -c ssl_cert_file=/ssl/server.crt -c ssl_key_file=/ssl/server.key -c ssl_min_protocol_version=TLSv1.3' >/dev/null
for _ in $(seq 1 60); do docker exec "${RUN}-db" pg_isready -U postgres >/dev/null 2>&1 && break; sleep 1; done
sleep 2
psql_admin() { docker exec -i "${RUN}-db" psql -U postgres -v ON_ERROR_STOP=1 -q "$@"; }
psql_admin <<SQL
create role kitty_migrator login password '${MIG_PW}';
create role kitty_app login password '${APP_PW}';
create database kitty_manager owner kitty_migrator;
revoke connect on database kitty_manager from public;
grant connect on database kitty_manager to kitty_migrator, kitty_app;
create database kitty_stale owner kitty_migrator;  -- never migrated
grant connect on database kitty_stale to kitty_app;
SQL
for d in kitty_manager kitty_stale; do
psql_admin -d "$d" <<SQL
revoke all on schema public from public;
grant usage, create on schema public to kitty_migrator;
grant usage on schema public to kitty_app;
alter default privileges for role kitty_migrator in schema public grant select, insert, update, delete on tables to kitty_app;
SQL
done

url() { echo "postgres://$1:$2@${DB_HOST}:5432/$3?sslmode=verify-full&sslrootcert=/certs/${4:-ca.pem}"; }
# Application and migration containers see ONLY the public CA directory.
dock() { docker run --rm --network "$NET" -v "$PKI_MOUNT:/certs:ro" "$@"; }
HARDEN=(--read-only --tmpfs /tmp:size=16m --cap-drop ALL --security-opt no-new-privileges --pids-limit 100 --memory 256m --cpus 1)
mig() { dock "${HARDEN[@]}" -e MIGRATION_DATABASE_URL="$1" --entrypoint bun "$IMAGE" scripts/migrate.ts; }
TLS_UNTRUSTED='SELF_SIGNED_CERT_IN_CHAIN|DEPTH_ZERO_SELF_SIGNED_CERT|UNABLE_TO_VERIFY_LEAF_SIGNATURE|UNABLE_TO_GET_ISSUER_CERT'
TLS_HOSTNAME='ERR_TLS_CERT_ALTNAME_INVALID'

echo "== migration (separate one-shot container, migrator credentials)"
expect_fail "migration refuses a URL without verified TLS (config guard)" 'sslmode=verify-full' "$FS_ERR" \
  mig "postgres://kitty_migrator:${MIG_PW}@${DB_HOST}:5432/kitty_manager?sslmode=require"
expect_fail "migration fails TLS verification against an untrusted CA" "$TLS_UNTRUSTED" "$FS_ERR" \
  mig "$(url kitty_migrator "$MIG_PW" kitty_manager other-ca.pem)"
expect_fail "migration fails TLS verification for a host name the certificate does not name" "$TLS_HOSTNAME" "$FS_ERR" \
  mig "postgres://kitty_migrator:${MIG_PW}@${RUN}-db:5432/kitty_manager?sslmode=verify-full&sslrootcert=/certs/ca.pem"
out="$(mig "$(url kitty_migrator "$MIG_PW" kitty_manager)" 2>&1)" && ok "migration succeeds as kitty_migrator on an empty database ($out)" || bad "migration: $out"
out2="$(mig "$(url kitty_migrator "$MIG_PW" kitty_manager)" 2>&1)" && ok "migration is idempotent" || bad "second migration: $out2"
expect_fail "the app role cannot migrate (PostgreSQL 42501 insufficient privilege, past TLS and login)" '42501' "$FS_ERR|SELF_SIGNED|ALTNAME" \
  mig "$(url kitty_app "$APP_PW" kitty_manager)"

app_env=(-e NODE_ENV=production -e PORT=3000 -e BOT_TOKEN="$BOT_TOKEN" -e WEBAPP_URL=https://kitty.example.test -e COOKIE_SECURE=true -e TRUST_PROXY=true -e ALPHA_ACCESS=allowlist -e ALPHA_ALLOWED_TELEGRAM_IDS="$ALLOWED_ID")
# <name> <regex the refusal must contain> <docker args...>: exit code 1, the expected reason, no secret, no filesystem error.
refused() {
  local name="$1" want="$2"; shift 2
  local log rc=0; log="$(dock "${HARDEN[@]}" "$@" "$IMAGE" 2>&1)" || rc=$?
  if [ "$rc" -eq 1 ] && grep -Eq "startup refused: .*($want)" <<<"$log" && ! grep -Eq "$FS_ERR" <<<"$log" && ! grep -q "$APP_PW\|$MIG_PW" <<<"$log"; then
    ok "startup refused: $name"
  else
    bad "startup should refuse ($name) with /$want/, exit 1 (got $rc): $(head -c 300 <<<"$log")"
  fi
}
echo "== startup guards (exit 1, the expected reason, no secret, no filesystem error)"
APPURL="$(url kitty_app "$APP_PW" kitty_manager)"
refused "unverified TLS (sslmode=require)" "sslmode=verify-full" "${app_env[@]}" -e DATABASE_URL="postgres://kitty_app:${APP_PW}@${DB_HOST}:5432/kitty_manager?sslmode=require"
refused "migrator (owner) credentials at runtime" "owns the vault tables" "${app_env[@]}" -e DATABASE_URL="$(url kitty_migrator "$MIG_PW" kitty_manager)"
refused "stale/empty schema" "vaults_protect_keys" "${app_env[@]}" -e DATABASE_URL="$(url kitty_app "$APP_PW" kitty_stale)"
refused "untrusted database CA (TLS chain verification)" "not reachable or not readable \(Error, ($TLS_UNTRUSTED)\)" "${app_env[@]}" -e DATABASE_URL="$(url kitty_app "$APP_PW" kitty_manager other-ca.pem)"
refused "allowlist enabled without ids" "ALPHA_ALLOWED_TELEGRAM_IDS" -e NODE_ENV=production -e PORT=3000 -e BOT_TOKEN="$BOT_TOKEN" -e WEBAPP_URL=https://kitty.example.test -e COOKIE_SECURE=true -e TRUST_PROXY=true -e ALPHA_ACCESS=allowlist -e DATABASE_URL="$APPURL"
refused "allowlist with a username" "not a valid numeric Telegram user id" -e NODE_ENV=production -e PORT=3000 -e BOT_TOKEN="$BOT_TOKEN" -e WEBAPP_URL=https://kitty.example.test -e COOKIE_SECURE=true -e TRUST_PROXY=true -e ALPHA_ACCESS=allowlist -e ALPHA_ALLOWED_TELEGRAM_IDS=@alice -e DATABASE_URL="$APPURL"
refused "insecure cookies" "COOKIE_SECURE" "${app_env[@]}" -e COOKIE_SECURE=false -e DATABASE_URL="$APPURL"
refused "no explicit alpha mode" "ALPHA_ACCESS must be set" -e NODE_ENV=production -e PORT=3000 -e BOT_TOKEN="$BOT_TOKEN" -e WEBAPP_URL=https://kitty.example.test -e COOKIE_SECURE=true -e TRUST_PROXY=true -e DATABASE_URL="$APPURL"

echo "== running application (read-only root, no capabilities, restricted role, verified TLS)"
docker run -d --name "${RUN}-app" --network "$NET" -p "127.0.0.1:${APP_PORT}:3000" -v "$PKI_MOUNT:/certs:ro" "${HARDEN[@]}" \
  "${app_env[@]}" -e DATABASE_URL="$APPURL" "$IMAGE" >/dev/null
BASE="http://127.0.0.1:${APP_PORT}"
for _ in $(seq 1 30); do curl -fsS "$BASE/api/health" >/dev/null 2>&1 && break; sleep 1; done
check "liveness answers" '[ "$(curl -fsS $BASE/api/health)" = "{\"status\":\"ok\"}" ]'
check "readiness reaches the database" '[ "$(curl -fsS $BASE/api/ready)" = "{\"status\":\"ready\"}" ]'
check "container runs as uid 10001" '[ "$(docker exec ${RUN}-app id -u)" = "10001" ]'
check "root filesystem is read-only" '! docker exec ${RUN}-app sh -c "touch /app/x 2>/dev/null"'
check "no capabilities in the process" '[ "$(docker exec ${RUN}-app sh -c "grep CapEff /proc/1/status | tr -d \"\\t \"")" = "CapEff:0000000000000000" ]'
check "the application container sees only public certificates" '[ "$(docker exec ${RUN}-app ls /certs | sort | tr "\n" " ")" = "ca.pem other-ca.pem " ]'
check "no secrets in the startup log" '! docker logs ${RUN}-app 2>&1 | grep -q "$APP_PW\|$BOT_TOKEN"'
# shellcheck disable=SC2034  # used inside the eval-ed checks below
h="$(curl -fsSI -H 'X-Forwarded-Proto: https' "$BASE/")"
check "CSP enforced on the shell" 'grep -qi "^content-security-policy: default-src .none.; script-src .self. https://telegram.org .wasm-unsafe-eval." <<<"$h"'
check "HSTS behind the proxy" 'grep -qi "^strict-transport-security:" <<<"$h"'
check "worker asset served" 'curl -fsS "$BASE/" | grep -q "assets/index-"'

echo "== alpha allowlist over HTTP (initData signed with the synthetic bot token)"
login() { (cd "$ROOT" && BOT_TOKEN="$BOT_TOKEN" BASE="$BASE" ID="$1" bun -e "
import { signInitData } from './tests/helpers/telegram'
const res = await fetch(process.env.BASE + '/api/auth/telegram', { method: 'POST', headers: { 'content-type': 'application/json', 'x-forwarded-for': '203.0.113.' + (1 + Math.floor(Math.random() * 200)) }, body: JSON.stringify({ initData: signInitData({ user: { id: Number(process.env.ID), username: 'allowed' } }) }) })
console.log(res.status, res.headers.get('set-cookie') ? 'cookie' : 'nocookie', await res.text())"); }
r1="$(login "$ALLOWED_ID")"; r2="$(login 777)"
check "allowed id signs in ($r1)" '[[ "$r1" == "200 cookie"* ]]'
check "other id is refused and gets no cookie ($r2)" '[ "$r2" = "403 nocookie {\"error\":\"access_denied\"}" ]'

echo "== resources"
docker stats --no-stream --format '  {{.Name}} mem={{.MemUsage}} cpu={{.CPUPerc}} pids={{.PIDs}}' "${RUN}-app"
echo "== graceful shutdown"
t0=$(date +%s%N); docker stop -t 20 "${RUN}-app" >/dev/null; t1=$(date +%s%N)
code="$(docker inspect -f '{{.State.ExitCode}}' "${RUN}-app")"
check "SIGTERM exits 0 in $(( (t1-t0)/1000000 )) ms (code $code)" '[ "$code" = "0" ]'
docker logs "${RUN}-app" 2>&1 | tail -3 | sed 's/^/  log: /'

echo; echo "passed=$pass failed=$fail"
[ "$fail" -eq 0 ]
