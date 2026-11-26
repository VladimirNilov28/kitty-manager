#!/usr/bin/env bash
# Operator-controlled deployment of Kitty Manager on the Azure VM (run as kittyadmin from
# /opt/kitty-manager, or anywhere: it changes into its own project directory).
#
#   scripts/kittyctl.sh migrate  <image@sha256:digest>   run migrations once (MIGRATOR credentials)
#   scripts/kittyctl.sh deploy   <image@sha256:digest>   pull, start, verify; roll back on failure
#   scripts/kittyctl.sh rollback                         redeploy the previous image
#   scripts/kittyctl.sh status | logs [service] | verify-public | check-config
#
# Images are selected ONLY by immutable digest (never a tag such as :latest). The script talks to the
# local Docker daemon and to ACR through the VM's managed identity; no password is read or printed.
# It does not run `down`, never touches volumes and never prints configuration values.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."

ACR_NAME="${ACR_NAME:-acrkittymanager}"
ACR_SUFFIX="${ACR_SUFFIX:-evbzb5dzb2hzgfa0}"   # the registry's hashed login-server suffix
ACR_LOGIN_SERVER="${ACR_NAME}-${ACR_SUFFIX}.azurecr.io"
REPOSITORY="${REPOSITORY:-kitty-manager}"
PUBLIC_HOST="${PUBLIC_HOST:-kitty-manager.swedencentral.cloudapp.azure.com}"
STATE_DIR="./state"
READY_TIMEOUT="${READY_TIMEOUT:-90}"

die() { echo "error: $*" >&2; exit 1; }
say() { echo "== $*"; }

valid_ref() { [[ "$1" =~ ^${ACR_LOGIN_SERVER//./\\.}/${REPOSITORY}@sha256:[0-9a-f]{64}$ ]]; }

need_ref() {
  [[ $# -eq 1 && -n "${1:-}" ]] || die "give the image as ${ACR_LOGIN_SERVER}/${REPOSITORY}@sha256:<digest>"
  valid_ref "$1" || die "image must be ${ACR_LOGIN_SERVER}/${REPOSITORY}@sha256:<64 hex digits> (immutable digest, no tags)"
}

registry_login() {
  say "authenticating to Azure with the VM managed identity and to ACR"
  az login --identity --output none
  az acr login --name "$ACR_NAME" --suffix "$ACR_SUFFIX" >/dev/null
}

# Compose interpolates KITTY_IMAGE in every command, so it is always exported.
use_image() { export KITTY_IMAGE="$1"; }
placeholder_image() { use_image "$(cat "$STATE_DIR/current.image" 2>/dev/null || echo "${ACR_LOGIN_SERVER}/${REPOSITORY}@sha256:$(printf '0%.0s' {1..64})")"; }

file_mode_ok() { [[ "$(stat -c '%a' "$1")" == "600" && "$(stat -c '%U' "$1")" == "$(id -un)" ]]; }

# The CA bundle is PUBLIC and must be readable by the container user (uid 10001), unlike the secret
# env files (mode 600, read only by Compose on the host, never by the container). Created under
# umask 077 a bundle would be 0600 and the application could not read it: check it as that uid.
# Only the one file is mounted; nothing else from certs/ reaches a container.
certs_preflight() {
  local image="$1"
  [[ -s certs/db-ca.pem ]] || die "certs/db-ca.pem is missing (run scripts/fetch-db-ca.sh)"
  grep -q 'BEGIN CERTIFICATE' certs/db-ca.pem || die "certs/db-ca.pem contains no certificate"
  if grep -q 'PRIVATE KEY' certs/db-ca.pem; then die "certs/db-ca.pem contains a private key; it must hold public CA certificates only"; fi
  local mode; mode="$(stat -c '%a' certs/db-ca.pem)"
  [[ "${mode: -1}" =~ [4567] ]] || die "certs/db-ca.pem is mode $mode; it must be world-readable (chmod 644): the container runs as uid 10001"
  docker run --rm --user 10001:10001 --network none --read-only --cap-drop ALL --security-opt no-new-privileges \
    -v "$PWD/certs/db-ca.pem:/certs/db-ca.pem:ro" --entrypoint sh "$image" \
    -c 'test -r /certs/db-ca.pem && head -c 1 /certs/db-ca.pem >/dev/null' \
    || die "uid 10001 cannot read certs/db-ca.pem (check the file mode and run scripts/fetch-db-ca.sh again)"
  say "certs/db-ca.pem is readable by uid 10001"
}

# Presence checks only; values are never printed.
has_value() { grep -Eq "^$2=.+" "$1" && ! grep -Eq "^$2=.*CHANGE_ME" "$1"; }

check_config() {
  say "checking configuration files (values are not printed)"
  [[ -f compose.yaml && -f Caddyfile ]] || die "compose.yaml and Caddyfile must be in $(pwd)"
  [[ -f app.env ]] || die "app.env is missing (copy app.env.example, fill it in)"
  file_mode_ok app.env || die "app.env must be mode 600 and owned by $(id -un): chmod 600 app.env"
  for key in BOT_TOKEN DATABASE_URL WEBAPP_URL ALPHA_ACCESS; do has_value app.env "$key" || die "app.env: $key is missing or still a placeholder"; done
  grep -Eq '^COOKIE_SECURE=true$' app.env || die "app.env: COOKIE_SECURE must be true"
  grep -Eq '^NODE_ENV=production$' app.env || die "app.env: NODE_ENV must be production"
  grep -Eq '^DATABASE_URL=.*sslmode=verify-full' app.env || die "app.env: DATABASE_URL must use sslmode=verify-full"
  grep -Eq '^DATABASE_URL=postgres(ql)?://kitty_app[:@]' app.env || die "app.env: DATABASE_URL must use the restricted runtime role kitty_app"
  if grep -Eq '^ALPHA_ACCESS=allowlist$' app.env; then has_value app.env ALPHA_ALLOWED_TELEGRAM_IDS || die "app.env: ALPHA_ALLOWED_TELEGRAM_IDS is empty"; fi
  [[ -s certs/db-ca.pem ]] || die "certs/db-ca.pem is missing (run scripts/fetch-db-ca.sh)"
  if grep -qs '^MIGRATION_DATABASE_URL' app.env; then die "app.env must not contain migration credentials"; fi
  docker compose config -q || die "docker compose config failed"
  docker volume inspect "${CADDY_DATA_VOLUME:-kitty-manager_caddy_data}" >/dev/null 2>&1 \
    || die "Caddy data volume not found; check 'docker volume ls' and set CADDY_DATA_VOLUME / CADDY_CONFIG_VOLUME in .env"
  # The readability check needs the image; deploy/migrate repeat it after the pull.
  if docker image inspect "$KITTY_IMAGE" >/dev/null 2>&1; then certs_preflight "$KITTY_IMAGE"; else say "image not pulled yet: the uid 10001 certificate check runs after the pull"; fi
  say "configuration looks right"
}

pull_image() {
  say "pulling $1"
  docker pull --quiet "$1" >/dev/null
}

running_image() {
  local id
  id="$(docker compose ps -q app 2>/dev/null | head -n1)"
  [[ -n "$id" ]] && docker inspect --format '{{.Config.Image}}' "$id" 2>/dev/null || true
}

wait_ready() {
  say "waiting for readiness (up to ${READY_TIMEOUT}s)"
  local i
  for ((i = 0; i < READY_TIMEOUT; i += 3)); do
    if docker compose exec -T app bun -e "fetch('http://127.0.0.1:3000/api/ready').then((r) => process.exit(r.ok ? 0 : 1), () => process.exit(1))" >/dev/null 2>&1; then
      return 0
    fi
    sleep 3
  done
  return 1
}

start_stack() {
  # `up` recreates the app container by stopping the old one first, so two Telegram long-polling
  # consumers never overlap (a second one would be refused by Telegram).
  docker compose up -d app
  wait_ready || return 1
  docker compose up -d caddy
}

cmd_migrate() {
  need_ref "$@"; use_image "$1"
  [[ -f migrate.env ]] || die "migrate.env is missing (copy migrate.env.example)"
  file_mode_ok migrate.env || die "migrate.env must be mode 600 and owned by $(id -un)"
  has_value migrate.env MIGRATION_DATABASE_URL || die "migrate.env: MIGRATION_DATABASE_URL is missing or a placeholder"
  [[ -s certs/db-ca.pem ]] || die "certs/db-ca.pem is missing (run scripts/fetch-db-ca.sh)"
  registry_login; pull_image "$1"
  certs_preflight "$1"
  say "running migrations as the migrator role in a one-shot container"
  docker compose --profile tools run --rm --no-deps migrate
  say "migrations finished; deploy next: $0 deploy $1"
}

cmd_deploy() {
  need_ref "$@"
  local ref="$1" previous
  use_image "$ref"
  check_config
  registry_login; pull_image "$ref"
  certs_preflight "$ref"
  previous="$(running_image)"
  mkdir -p "$STATE_DIR"
  if [[ -n "$previous" && "$previous" != "$ref" ]]; then echo "$previous" > "$STATE_DIR/previous.image"; fi

  say "starting $ref"
  if start_stack; then
    echo "$ref" > "$STATE_DIR/current.image"
    say "deployed: $ref"
    cmd_verify_public || echo "warning: public verification failed; see docs/operations.md" >&2
    return 0
  fi

  echo "error: the new version did not become ready; last log lines (secrets are never logged):" >&2
  docker compose logs --tail 40 app >&2 || true
  if [[ -n "$previous" && "$previous" != "$ref" ]] && valid_ref "$previous"; then
    say "rolling back to $previous"
    use_image "$previous"
    if start_stack; then
      echo "$previous" > "$STATE_DIR/current.image"
      die "deployment of $ref failed; previous version restored"
    fi
    die "deployment AND rollback failed; inspect with: $0 logs app"
  fi
  docker compose stop app >/dev/null 2>&1 || true   # no crash loop for a version that cannot start
  die "deployment failed and there is no previous version; the app is stopped (Caddy still serves its current configuration)"
}

cmd_rollback() {
  [[ -s "$STATE_DIR/previous.image" ]] || die "no previous image recorded in $STATE_DIR/previous.image"
  say "database migrations are NOT reverted by a rollback (docs/operations.md)"
  cmd_deploy "$(cat "$STATE_DIR/previous.image")"
}

cmd_status() {
  placeholder_image
  echo "current : $(cat "$STATE_DIR/current.image" 2>/dev/null || echo none)"
  echo "previous: $(cat "$STATE_DIR/previous.image" 2>/dev/null || echo none)"
  docker compose ps
  local ids
  mapfile -t ids < <(docker compose ps -q 2>/dev/null)
  if [[ ${#ids[@]} -gt 0 ]]; then
    docker stats --no-stream --format 'table {{.Name}}\t{{.MemUsage}}\t{{.CPUPerc}}\t{{.PIDs}}' "${ids[@]}" || true
  fi
}

cmd_logs() { placeholder_image; docker compose logs --tail 200 --timestamps "$@"; }

cmd_verify_public() {
  say "checking https://${PUBLIC_HOST}"
  local headers code
  headers="$(curl -fsSI --max-time 15 "https://${PUBLIC_HOST}/")" || { echo "HTTPS request failed" >&2; return 1; }
  grep -qi '^content-security-policy:' <<<"$headers" || { echo "no Content-Security-Policy header" >&2; return 1; }
  grep -qi '^strict-transport-security:' <<<"$headers" || { echo "no Strict-Transport-Security header" >&2; return 1; }
  [[ "$(curl -fsS --max-time 15 "https://${PUBLIC_HOST}/api/ready")" == '{"status":"ready"}' ]] || { echo "/api/ready is not ready" >&2; return 1; }
  code="$(curl -sS -o /dev/null -w '%{http_code}' --max-time 15 "http://${PUBLIC_HOST}/")"
  [[ "$code" == 30[78] ]] || { echo "HTTP did not redirect to HTTPS (got $code)" >&2; return 1; }
  say "public endpoint OK (CSP and HSTS present, ready, HTTP redirects)"
}

case "${1:-}" in
  migrate) shift; cmd_migrate "$@" ;;
  deploy) shift; cmd_deploy "$@" ;;
  rollback) cmd_rollback ;;
  status) cmd_status ;;
  logs) shift; cmd_logs "$@" ;;
  verify-public) cmd_verify_public ;;
  check-config) placeholder_image; check_config ;;
  *) sed -n '2,12p' "$0"; exit 2 ;;
esac
