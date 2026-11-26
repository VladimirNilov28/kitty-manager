#!/usr/bin/env bash
# Local end-to-end check of the PRODUCTION IMAGE against a disposable PostgreSQL 17 that only
# accepts verified TLS 1.3, with the same three-role split as Azure (admin / migrator / app).
# Everything is synthetic and removed afterwards. It touches no Azure resource and no existing
# database; it needs Docker, openssl, curl and bun on the machine running it.
#
#   docker build -t kitty-manager:local .
#   bash deploy/scripts/smoke-local.sh kitty-manager:local
set -euo pipefail

IMAGE="${1:-kitty-manager:local}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
RUN="kittysmoke$$"
NET="${RUN}-net"
export MSYS_NO_PATHCONV=1   # Git Bash on Windows must not rewrite container paths
WORK="$(mktemp -d)"
if command -v cygpath >/dev/null 2>&1; then MOUNT="$(cygpath -m "$WORK")"; else MOUNT="$WORK"; fi
DB_HOST="db.kitty.test"           # the name in the server certificate (and the only valid one)
APP_PORT="${SMOKE_PORT:-3399}"
BOT_TOKEN="123456:TEST-synthetic-token-not-real"
ALLOWED_ID=424242
pass=0; fail=0
ok()   { echo "  ok   $*"; pass=$((pass+1)); }
bad()  { echo "  FAIL $*"; fail=$((fail+1)); }
check(){ if eval "$2"; then ok "$1"; else bad "$1"; fi; }

cleanup() {
  docker rm -f "${RUN}-db" "${RUN}-app" >/dev/null 2>&1 || true
  docker network rm "$NET" >/dev/null 2>&1 || true
  rm -rf "$WORK"
}
trap cleanup EXIT

rand() { openssl rand -hex 16; }
MIG_PW="$(rand)"; APP_PW="$(rand)"

echo "== TLS material (private CA; server certificate for ${DB_HOST})"
cd "$WORK"
openssl req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.pem -days 2 -subj "/CN=kitty smoke CA" >/dev/null 2>&1
openssl req -newkey rsa:2048 -nodes -keyout server.key -out server.csr -subj "/CN=${DB_HOST}" >/dev/null 2>&1
printf "subjectAltName=DNS:%s\n" "$DB_HOST" > san.ext
openssl x509 -req -in server.csr -CA ca.pem -CAkey ca.key -CAcreateserial -out server.crt -days 2 -extfile san.ext >/dev/null 2>&1
# a second, unrelated CA: connections verified against it must fail
openssl req -x509 -newkey rsa:2048 -nodes -keyout other.key -out other-ca.pem -days 2 -subj "/CN=some other CA" >/dev/null 2>&1

docker network create "$NET" >/dev/null
echo "== PostgreSQL 17, TLS 1.3 only"
docker run -d --name "${RUN}-db" --network "$NET" --network-alias "$DB_HOST" \
  -e POSTGRES_PASSWORD="$(rand)" -v "$MOUNT:/certs:ro" postgres:17-alpine sh -c '
    mkdir -p /ssl && cp /certs/server.crt /certs/server.key /ssl/ && chown postgres /ssl/* && chmod 600 /ssl/server.key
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
dock() { docker run --rm --network "$NET" -v "$MOUNT:/certs:ro" "$@"; }
HARDEN=(--read-only --tmpfs /tmp:size=16m --cap-drop ALL --security-opt no-new-privileges --pids-limit 100 --memory 256m --cpus 1)

echo "== migration (separate one-shot container, migrator credentials)"
check "migration refuses a URL without verified TLS" \
  '! dock -e MIGRATION_DATABASE_URL="postgres://kitty_migrator:${MIG_PW}@${DB_HOST}:5432/kitty_manager?sslmode=require" --entrypoint bun "$IMAGE" scripts/migrate.ts >/dev/null 2>&1'
check "migration fails against an untrusted CA (chain verification)" \
  '! dock "${HARDEN[@]}" -e MIGRATION_DATABASE_URL="$(url kitty_migrator "$MIG_PW" kitty_manager other-ca.pem)" --entrypoint bun "$IMAGE" scripts/migrate.ts >/dev/null 2>&1'
check "migration fails for a hostname the certificate does not name" \
  '! dock "${HARDEN[@]}" -e MIGRATION_DATABASE_URL="postgres://kitty_migrator:${MIG_PW}@${RUN}-db:5432/kitty_manager?sslmode=verify-full&sslrootcert=/certs/ca.pem" --entrypoint bun "$IMAGE" scripts/migrate.ts >/dev/null 2>&1'
out="$(dock "${HARDEN[@]}" -e MIGRATION_DATABASE_URL="$(url kitty_migrator "$MIG_PW" kitty_manager)" --entrypoint bun "$IMAGE" scripts/migrate.ts 2>&1)" && ok "migration succeeds as kitty_migrator on an empty database ($out)" || bad "migration: $out"
out2="$(dock "${HARDEN[@]}" -e MIGRATION_DATABASE_URL="$(url kitty_migrator "$MIG_PW" kitty_manager)" --entrypoint bun "$IMAGE" scripts/migrate.ts 2>&1)" && ok "migration is idempotent" || bad "second migration: $out2"
check "the app role cannot migrate" \
  '! dock "${HARDEN[@]}" -e MIGRATION_DATABASE_URL="$(url kitty_app "$APP_PW" kitty_manager)" --entrypoint bun "$IMAGE" scripts/migrate.ts >/dev/null 2>&1'

app_env=(-e NODE_ENV=production -e PORT=3000 -e BOT_TOKEN="$BOT_TOKEN" -e WEBAPP_URL=https://kitty.example.test -e COOKIE_SECURE=true -e TRUST_PROXY=true -e ALPHA_ACCESS=allowlist -e ALPHA_ALLOWED_TELEGRAM_IDS="$ALLOWED_ID")
refused() { # name, expected message fragment, extra docker args...
  local name="$1" frag="$2"; shift 2
  local log; log="$(dock "${HARDEN[@]}" "$@" "$IMAGE" 2>&1 || true)"
  if grep -q "$frag" <<<"$log" && ! grep -q "$APP_PW\|$MIG_PW" <<<"$log"; then ok "startup refused: $name"; else bad "startup should refuse: $name -> $(head -c 300 <<<"$log")"; fi
}
echo "== startup guards (the container must exit with a clear message and no secret)"
APPURL="$(url kitty_app "$APP_PW" kitty_manager)"
refused "unverified TLS (sslmode=require)" "sslmode=verify-full" "${app_env[@]}" -e DATABASE_URL="postgres://kitty_app:${APP_PW}@${DB_HOST}:5432/kitty_manager?sslmode=require"
refused "migrator (owner) credentials at runtime" "owns the vault tables" "${app_env[@]}" -e DATABASE_URL="$(url kitty_migrator "$MIG_PW" kitty_manager)"
refused "stale/empty schema" "vaults_protect_keys" "${app_env[@]}" -e DATABASE_URL="$(url kitty_app "$APP_PW" kitty_stale)"
refused "untrusted database CA" "not reachable" "${app_env[@]}" -e DATABASE_URL="$(url kitty_app "$APP_PW" kitty_manager other-ca.pem)"
refused "allowlist enabled without ids" "ALPHA_ALLOWED_TELEGRAM_IDS" -e NODE_ENV=production -e PORT=3000 -e BOT_TOKEN="$BOT_TOKEN" -e WEBAPP_URL=https://kitty.example.test -e COOKIE_SECURE=true -e TRUST_PROXY=true -e ALPHA_ACCESS=allowlist -e DATABASE_URL="$APPURL"
refused "allowlist with a username" "not a valid numeric Telegram user id" -e NODE_ENV=production -e PORT=3000 -e BOT_TOKEN="$BOT_TOKEN" -e WEBAPP_URL=https://kitty.example.test -e COOKIE_SECURE=true -e TRUST_PROXY=true -e ALPHA_ACCESS=allowlist -e ALPHA_ALLOWED_TELEGRAM_IDS=@alice -e DATABASE_URL="$APPURL"
refused "insecure cookies" "COOKIE_SECURE" "${app_env[@]}" -e COOKIE_SECURE=false -e DATABASE_URL="$APPURL"
refused "no explicit alpha mode" "ALPHA_ACCESS must be set" -e NODE_ENV=production -e PORT=3000 -e BOT_TOKEN="$BOT_TOKEN" -e WEBAPP_URL=https://kitty.example.test -e COOKIE_SECURE=true -e TRUST_PROXY=true -e DATABASE_URL="$APPURL"

echo "== running application (read-only root, no capabilities, restricted role, verified TLS)"
docker run -d --name "${RUN}-app" --network "$NET" -p "127.0.0.1:${APP_PORT}:3000" -v "$MOUNT:/certs:ro" "${HARDEN[@]}" \
  "${app_env[@]}" -e DATABASE_URL="$APPURL" "$IMAGE" >/dev/null
BASE="http://127.0.0.1:${APP_PORT}"
for _ in $(seq 1 30); do curl -fsS "$BASE/api/health" >/dev/null 2>&1 && break; sleep 1; done
check "liveness answers" '[ "$(curl -fsS $BASE/api/health)" = "{\"status\":\"ok\"}" ]'
check "readiness reaches the database" '[ "$(curl -fsS $BASE/api/ready)" = "{\"status\":\"ready\"}" ]'
check "container runs as uid 10001" '[ "$(docker exec ${RUN}-app id -u)" = "10001" ]'
check "root filesystem is read-only" '! docker exec ${RUN}-app sh -c "touch /app/x 2>/dev/null"'
check "no capabilities in the process" '[ "$(docker exec ${RUN}-app sh -c "grep CapEff /proc/1/status | tr -d \"\\t \"")" = "CapEff:0000000000000000" ]'
check "no secrets in the startup log" '! docker logs ${RUN}-app 2>&1 | grep -q "$APP_PW\|$BOT_TOKEN"'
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
