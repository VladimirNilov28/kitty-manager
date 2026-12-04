# Deployment (Azure VM, controlled alpha)

Kitty Manager is deployed and operational on Azure as a controlled alpha (owner-confirmed, 4 December 2026). This guide documents the infrastructure and deployment procedures. The deployment is confirmed by the owner; individual verification steps retain their historical test status where no execution evidence is recorded.

- **[tested locally]**: verified against disposable local Docker containers.
- **[Azure, untested]**: individual procedure without recorded Azure verification evidence; this does not mean the application is undeployed.

## Overview

```
Internet --443/80--> Caddy (container, automatic HTTPS) --> app:3000 (container, no published port)
                                                              |  verified TLS 1.3 (sslmode=verify-full)
                                                              v
                          Azure Database for PostgreSQL 17 (psql-kitty-manager, private VNet)
Operator --SSH--> VM: scripts/kittyctl.sh pulls an image BY DIGEST from ACR with the VM's managed identity
```

One image serves two roles: the application (`bun src/server/index.ts`) and a one-shot migration
(`bun scripts/migrate.ts`). Migration credentials exist only in `migrate.env` and only in the one-shot
container; the application never receives them.

## Existing infrastructure (not managed here)

| Item | Value |
| --- | --- |
| Region / resource group | Sweden Central / `rg-kitty-manager` |
| VM | `vm-kitty-manager`, Standard B2ats_v2 (2 vCPU, 1 GiB RAM, 2 GiB swap), Ubuntu 24.04, Docker + Compose, UFW, Fail2Ban, unattended upgrades; admin user `kittyadmin` |
| Public endpoint | `https://kitty-manager.swedencentral.cloudapp.azure.com` (active deployment; owner-confirmed) |
| PostgreSQL | Flexible Server 17 `psql-kitty-manager.postgres.database.azure.com:5432`, private VNet integration, database `kitty_manager` |
| Database roles | `kittyadmin` (administrator), `kitty_migrator` (database owner, migrations), `kitty_app` (restricted runtime role) |
| Registry | ACR `acrkittymanager`, login server `acrkittymanager-evbzb5dzb2hzgfa0.azurecr.io` (hashed; never assume `acrkittymanager.azurecr.io`), RBAC + ABAC repository permissions, admin user disabled |
| VM identity | system-assigned managed identity with Container Registry Repository Reader |
| GitHub | `VladimirNilov28/kitty-manager`, OIDC federation for `refs/heads/main` (`docs/ci-cd.md`) |

## Files

| File | Purpose |
| --- | --- |
| `Dockerfile`, `.dockerignore` | Production image (allowlist build context: no `.env`, tests, docs, Git data) |
| `deploy/compose.yaml` | Caddy + app (+ `migrate` under the `tools` profile) |
| `deploy/Caddyfile` | Reverse proxy for the public hostname |
| `deploy/app.env.example`, `deploy/migrate.env.example` | Templates for the two secret files |
| `deploy/scripts/kittyctl.sh` | migrate / deploy / rollback / status / logs / verify-public |
| `deploy/scripts/fetch-db-ca.sh` | Builds the database trust bundle with pinned fingerprints |
| `deploy/scripts/smoke-local.sh` | Local end-to-end check of the image (see "What was tested") |

## Docker image

Multi-stage, linux/amd64:

1. `build`: `bun install --frozen-lockfile`, `bun run build` (Vite) with all dependencies.
2. `prod-deps`: `bun install --frozen-lockfile --production`, then removal of `typescript`,
   `bun-types` and `@types` that Bun installs as optional peers. Contains only `elysia`,
   `drizzle-orm`, `grammy`, `postgres` and their dependencies (no Vite, Svelte, Playwright,
   drizzle-kit, esbuild or libsodium).
3. `runtime`: `oven/bun:1.4.5-slim` pinned by digest, user `kitty` (uid/gid 10001, no home, no shell),
   `NODE_ENV=production`, root-owned read-only application files, the server source
   (`src/server`, `src/shared`, `src/crypto`, run directly by Bun), `dist/`, `drizzle/` and
   `scripts/migrate.ts`. Entrypoint `bun src/server/index.ts`. No build secrets, no ARG/ENV secrets.

The image carries `LICENSE` and `THIRD_PARTY_NOTICES.md` in `/app` (and the notices at `/THIRD_PARTY_NOTICES.txt` for
browsers) and the label `org.opencontainers.image.licenses=PolyForm-Strict-1.0.0`. The Bun runtime and
Debian packages of the base image keep their own license files. The PolyForm Strict License does not permit
distributing the software: keep the registry private and do not publish the image.

**[tested locally]** Result: about 87 MB uncompressed, runs as uid 10001, builds reproducibly (same
asset hashes on repeated builds), works with `--read-only --cap-drop ALL --security-opt
no-new-privileges`. The server is not bundled into a single file because `routes/static.ts` locates
`dist/` relative to its own path; running the TypeScript sources with Bun is the supported path.

Build and inspect:

```sh
docker build --build-arg REVISION=$(git rev-parse HEAD) -t kitty-manager:local .   # [tested locally]
docker image inspect kitty-manager:local --format '{{.Config.User}} {{.Size}}'
```

## Runtime configuration

`deploy/app.env.example` lists every variable the server reads in production:

| Variable | Notes |
| --- | --- |
| `NODE_ENV=production` | enables the production startup guards |
| `PORT` | 3000 (not published) |
| `WEBAPP_URL` | public `https://` URL; allowed Origin for writes |
| `BOT_TOKEN` | from BotFather; never logged |
| `DATABASE_URL` | `kitty_app`, DNS name, `?sslmode=verify-full&sslrootcert=/certs/db-ca.pem` |
| `COOKIE_SECURE=true` | `false` is refused in production |
| `TRUST_PROXY=true` | must be set explicitly (true behind Caddy) |
| `ALPHA_ACCESS`, `ALPHA_ALLOWED_TELEGRAM_IDS` | controlled-alpha allowlist (below) |
| `AUTH_MAX_AGE_SECONDS`, `SESSION_TTL_SECONDS` | optional |

There is no session secret: sessions are random 256-bit tokens whose SHA-256 is stored. Do not add
variables the code does not read. Secrets live only on the VM:

```sh
cd /opt/kitty-manager
cp app.env.example app.env && chmod 600 app.env && chown kittyadmin:kittyadmin app.env
```

`kittyctl.sh` refuses to run if `app.env` is not mode 600 and owned by the invoking user. Do not put
secrets in GitHub variables or workflows. Compose `env_file` rules: no quotes, `$` written `$$`,
percent-encode special characters of the password inside `DATABASE_URL`.

Startup logs name problems but never print values; health responses contain only `{"status":...}`.

### Startup refusals (fail closed)

The server exits with a message and no secret when: a required variable is missing, `DATABASE_URL`
is not `sslmode=verify-full`, `COOKIE_SECURE=false`, `WEBAPP_URL` is not https, `TRUST_PROXY` or
`ALPHA_ACCESS` is unset, an allowlist is empty or contains anything but numeric ids, the schema is
stale, the database cannot be reached or verified, or the database user is a superuser, can create
objects in `public`, or owns the vault tables (`src/server/startup.ts`).

## Database TLS

postgres.js (the driver) treats `sslmode=require|prefer|allow` as "encrypt but **do not verify**"
(`rejectUnauthorized: false`); only `verify-full` verifies the certificate chain **and** the host name.
The server therefore refuses every other `sslmode` in production, and there is no flag to disable
verification. Use the DNS name `psql-kitty-manager.postgres.database.azure.com` (never the private IP;
the certificate names the host).

When `sslrootcert=<file>` is given, the driver trusts only the roots in that file. Microsoft documents
two roots for the service: **DigiCert Global Root G2** and **Microsoft RSA Root CA 2017**
(https://learn.microsoft.com/azure/postgresql/security/security-tls). Build the bundle on the VM:

```sh
cd /opt/kitty-manager && scripts/fetch-db-ca.sh     # [Azure, untested]
```

The script downloads both roots over HTTPS and writes `certs/db-ca.pem` only if each SHA-256
fingerprint equals the pinned value (DigiCert G2 `CB:3C:CB:B7:...:CB:5F`, Microsoft RSA 2017
`C7:41:F7:0F:...:73:E0`; check them against Microsoft's "Azure Certificate Authority details" page).
Do not add intermediates or the server certificate. If Microsoft changes roots, update the script and
rerun it.

### Permissions: public certificates versus secrets

The container runs as **uid 10001**, which is neither the operator nor root, so file modes matter:

| Material | Mode | Who reads it |
| --- | --- | --- |
| `certs/db-ca.pem` (public CA roots) | `0644`, directory `certs/` `0755` | uid 10001, mounted read-only as the single file `/certs/db-ca.pem` |
| `app.env`, `migrate.env` (secrets) | `0600`, owned by the operator | only Docker Compose on the host, which passes the values as environment variables; the container never opens the file |
| CA or server **private keys** | `0600`, `0700` directory | never present on the VM and never mounted into an application or migration container |

The operator creates secret files under `umask 077`. That umask would also turn a freshly created
`certs/db-ca.pem` into `0600` in a `0700` directory, which uid 10001 cannot read (`EACCES: permission
denied, open '/certs/ca.pem'` was exactly the first CI failure of the smoke test, which used `mktemp -d`). Therefore
`fetch-db-ca.sh` sets `umask 022`, then `chmod 755 certs` and `chmod 644 certs/db-ca.pem` explicitly and
verifies the result (the two roots, no private key). `kittyctl.sh check-config`, `deploy` and `migrate` then
run a **readability preflight as uid 10001** (`--read-only --cap-drop ALL`) on exactly the file the containers
mount, and stop with a message naming the file mode when it fails. Do not `chmod 777`.

**[tested locally]** `fetch-db-ca.sh` was run under `umask 077` on Linux semantics (a container filesystem): result
`0755`/`0644`, readable by uid 10001. **Limitation:** on Windows and macOS Docker Desktop a bind mount from the host
does not keep Linux modes, so `smoke-local.sh` proves its preflight with a Docker volume there, and asserts the
real modes only when run on Linux (as in CI). The `kittyctl.sh` preflight has not run on the VM.

**[tested locally]** Verified TLS 1.3 against a private CA with the production image: a matching CA and
host name connect; an unrelated CA (`SELF_SIGNED_CERT_IN_CHAIN`), a wrong host name
(`ERR_TLS_CERT_ALTNAME_INVALID`) and `sslmode=require` are rejected, each for that reason and not for a
filesystem error (the test fails if the output contains `EACCES`, `ENOENT` or `Permission denied`).
**[Azure, untested]** The Azure chain itself (Microsoft roots, the private DNS name) has not been
exercised; if the first connection fails with a certificate error, fix the bundle, do not weaken
verification.

## Database roles and migrations

The roles exist. Once, as `kittyadmin` connected to `kitty_manager` (the tests prove this arrangement
on PostgreSQL 17, `tests/db-roles.test.ts`):

```sql
REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT USAGE, CREATE ON SCHEMA public TO kitty_migrator;
GRANT USAGE ON SCHEMA public TO kitty_app;
ALTER DEFAULT PRIVILEGES FOR ROLE kitty_migrator IN SCHEMA public
  GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO kitty_app;
```

`kitty_app` must not be a superuser, own tables, hold `CREATE` on `public` or be a member of an
administrative role; the server checks this at startup and refuses to run otherwise.

Migrations run only from the one-shot container, with the migrator credentials, never at application
start:

```sh
cd /opt/kitty-manager
cp migrate.env.example migrate.env && chmod 600 migrate.env   # fill in kitty_migrator
scripts/kittyctl.sh migrate <image@sha256:digest>             # [Azure, untested]
```

It uses the single consolidated migration `drizzle/0000_init.sql`, builds an empty PostgreSQL 17
database, is idempotent, verifies the resulting schema (the trigger and columns the server requires)
and exits non-zero on any failure. The deploy step must not run if it fails.
**[tested locally]** empty database, repeat run, refusal without verified TLS, refusal for the app
role.

## Caddy and the proxy trust boundary

`deploy/Caddyfile`: automatic HTTPS and HTTP->HTTPS redirect (defaults), HTTP/1.1 and 2 only (UDP 443
is not published), `reverse_proxy app:3000`, request bodies capped at 160 KB (the API cap is 128 KiB),
static assets compressed and API responses not, `Server` and `Via` headers removed, no access log
(errors only). Caddy adds **no** security headers: the application sends the CSP, HSTS (when it sees
HTTPS), `nosniff`, `Referrer-Policy`, `Permissions-Policy`, `Cache-Control: no-store` for `/api`, so
there is exactly one policy.

Client identity for rate limits: Caddy sets `X-Forwarded-For` to the TCP peer it saw
(`header_up X-Forwarded-For {remote_host}`), replacing anything the client sent. The application,
with `TRUST_PROXY=true`, uses the **last** entry of that header. This is safe only while Caddy is the
sole route to the application: the `app` service has no published port and sits on the private
`edge` network. If a CDN or another proxy is ever placed in front of Caddy, this must be revisited, or
all clients will share one rate-limit bucket (or be spoofable).

**Certificates:** they live in the Docker volume `caddy_data`. The Compose file declares the Caddy
volumes `external`, so Compose fails instead of silently creating empty ones. Find the existing
names first and, if they differ from `kitty-manager_caddy_data` / `kitty-manager_caddy_config`, put
the real names in `/opt/kitty-manager/.env`:

```sh
docker volume ls | grep caddy
printf 'CADDY_DATA_VOLUME=<name>\nCADDY_CONFIG_VOLUME=<name>\n' >> .env
```

Never run `docker compose down -v` or `docker volume rm` on them.

## Initial deployment procedure (operator, on the VM)  [Azure, untested]

Prerequisites: the first image is published (`docs/ci-cd.md`), the bot token exists, the operator's
numeric Telegram id is known (`docs/alpha-testing.md`), the SQL grants above are applied.

1. Back up the current setup (do not delete it):
   ```sh
   cd /opt/kitty-manager && mkdir -p backup-$(date +%F) && cp -a compose.yaml Caddyfile .env backup-$(date +%F)/ 2>/dev/null; docker volume ls | grep caddy
   ```
2. Copy the contents of `deploy/` (`compose.yaml`, `Caddyfile`, the two `*.env.example` files and
   `scripts/`) into `/opt/kitty-manager`, for example from a checkout with
   `scp -r deploy/* kittyadmin@<host>:/opt/kitty-manager/`; then `chmod +x scripts/*.sh`.
3. Create `app.env` and `migrate.env` (mode 600) and run `scripts/fetch-db-ca.sh`.
4. `scripts/kittyctl.sh check-config` — validates files, permissions, TLS mode and the Caddy volumes
   without printing values.
5. `scripts/kittyctl.sh migrate <ref>` — fresh database, migration role.
6. `scripts/kittyctl.sh deploy <ref>` — authenticates with the managed identity, pulls the digest,
   starts the app, waits for `/api/ready`, then (re)starts Caddy, then checks the public endpoint
   (CSP, HSTS, readiness, HTTP redirect). A failing new version is rolled back automatically; a
   first deployment that fails stops the app so it cannot crash-loop.

`<ref>` is `acrkittymanager-evbzb5dzb2hzgfa0.azurecr.io/kitty-manager@sha256:<digest>`, printed by
the publish workflow. Tags such as `latest` are rejected by the script.

Authentication to the registry is `az login --identity` and
`az acr login --name acrkittymanager --suffix evbzb5dzb2hzgfa0` (done by the script).

## Resource limits

VM: 1 GiB RAM, 2 GiB swap. Limits: `app` 256 MiB (no swap), 1 CPU, 100 processes; `caddy` 128 MiB.
Measured locally: about 26 MiB for the container idle, 65 MiB idle and 94-100 MiB after a workload of
1000 imported entries and 300 burst requests (process RSS on the developer machine), so 256 MiB leaves
headroom while stopping a leak from exhausting the VM. These are local figures, not Azure ones:
watch `scripts/kittyctl.sh status` during the alpha and adjust with evidence. The database pool is
10 connections per process.

## Bot (long polling)

grammY runs by **long polling** (`getUpdates`). Telegram allows one consumer per bot token, so exactly
one app instance may run; a second one logs a conflict and its bot stops (the API keeps serving). The
deploy script replaces the container by stopping the old one first, so rollouts do not overlap. To scale
horizontally later, move to webhooks or a single dedicated bot process. Restart behaviour: on SIGTERM the
bot stops, the server drains, the pool closes (tested locally: clean exit 0 in under a second).
The bot only offers the Mini App button; with the alpha allowlist other users get a generic refusal.

## Controlled alpha access

`ALPHA_ACCESS=allowlist` with `ALPHA_ALLOWED_TELEGRAM_IDS=<comma-separated numeric ids>` admits only
those users: after the initData signature is verified the numeric id is checked **before** any user,
session or replay row is written; every later request also re-checks the session's user (tightening or
enabling the list invalidates other users' sessions at once); the bot refuses others. Usernames are
never accepted. An empty or malformed list stops the server. This is a temporary operator control,
not part of the vault's security.

## What was tested, and where

**[tested locally]** (`bash deploy/scripts/smoke-local.sh <image>`, disposable containers): migrations
with a separate role on an empty PostgreSQL 17; verified TLS 1.3; every startup refusal; read-only
root, no capabilities, uid 10001; readiness; CSP and HSTS; allowlist over HTTP; graceful stop. Also
`caddy validate` and `docker compose config`. See `docs/ci-cd.md` for the same checks in CI.

**Not tested** (needs the real environment, or was not run): the Compose project and Caddy at run time
(only `docker compose config` and `caddy validate` were run: not the read-only Caddy container, the
`X-Forwarded-For` replacement, header removal, compression, body cap or the claim that the app port is
unreachable from the host; `operations.md` has a manual checklist for the first deployment),
Azure PostgreSQL certificates and private DNS, the VM
managed identity and ACR pull, the GitHub OIDC login, the Caddy certificate and the public endpoint,
the Telegram bot against the real token, the 1 GiB VM under load, and everything on real phones
(`docs/alpha-testing.md`).
