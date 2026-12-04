# Operations (controlled alpha)

Everything here is run by the operator on the VM from `/opt/kitty-manager` with
`scripts/kittyctl.sh`. The application is deployed and operational on Azure as a controlled alpha (owner-confirmed, 4 December 2026). Individual commands remain **[Azure, untested]** unless execution evidence is recorded.

## Health and readiness

| Endpoint | Meaning | Used by |
| --- | --- | --- |
| `GET /api/health` | liveness: the process answers `{"status":"ok"}` | the container `HEALTHCHECK` (30 s) |
| `GET /api/ready` | readiness: `select 1` on the database within 2 s, else `503 {"status":"unavailable"}` | `kittyctl.sh deploy` and `verify-public` |

Neither returns versions, host names, errors or configuration. The container health check is liveness
only on purpose: a database outage must not make Docker restart a healthy process in a loop.

```sh
scripts/kittyctl.sh status            # current/previous image, containers, memory/CPU
scripts/kittyctl.sh verify-public     # CSP + HSTS present, /api/ready ready, HTTP redirects to HTTPS
curl -fsS https://kitty-manager.swedencentral.cloudapp.azure.com/api/ready
```

## Logs

```sh
scripts/kittyctl.sh logs app          # last 200 lines with timestamps
scripts/kittyctl.sh logs caddy
docker compose logs -f --since 10m app
```

Docker rotates logs (10 MiB x 3 per container). The application logs only: startup refusals (reason,
never values), `auth rejected: <code>` (including `access_denied`), `unhandled error: <ErrorName>`,
bot errors by class, and shutdown. It never logs initData, tokens, cookies, ciphertext, request
bodies or connection strings. Caddy has no access log; to debug temporarily add a `log` block to the
Caddyfile and remove it again (it records URLs).

## Updating

Publish a new image (`docs/ci-cd.md`), then:

```sh
scripts/kittyctl.sh migrate <ref>     # only when the release contains a new migration
scripts/kittyctl.sh deploy  <ref>     # pull by digest, start, wait for /api/ready, verify, auto-rollback on failure
```

The app container is replaced by stopping the old one before starting the new one, so there is never
more than one Telegram long-polling consumer. Expect a short gap (seconds) during the swap.

## Rollback

```sh
scripts/kittyctl.sh rollback          # redeploys state/previous.image
scripts/kittyctl.sh deploy <older-ref>
```

A failed `deploy` rolls back by itself and exits non-zero. **Rollback never reverts the database.** A
migration is applied by `kittyctl.sh migrate` before `deploy`; if a release adds a migration, the
previous image must still work with the new schema (prefer additive changes, and remove a column only
in a later release). The startup check only looks for the markers of the current schema (trigger,
recovery column, no legacy column); it does not compare migration versions, so it cannot tell you that an
older image is incompatible with a newer schema. Until there is a second migration there is nothing to
roll back; the initial deployment uses an empty database.

## Backups and recovery

User data: each user can export an encrypted `.kittybackup` (`docs/backup-format.md`); that is the
supported way to move data between incompatible deployments. Server side: confirm Azure PostgreSQL
automated backup retention in the Azure portal and test one restore into a **new** server before real
users exist (not done). A database snapshot contains only ciphertext, wrapped keys and recovery
envelopes (`docs/threat-model.md`).

## Operational secrets

- **Bot token** (`BOT_TOKEN`): rotate in BotFather, edit `app.env`, `docker compose up -d app`. Never
  paste it in chat or tickets.
- **Database passwords**: change in PostgreSQL, edit `app.env` / `migrate.env`, restart `app`.
- **Files**: `app.env` and `migrate.env` are mode 600, owned by `kittyadmin`, not committed, not in
  the image. Remove `migrate.env` when no migration is pending.
- **Allowlist**: edit `ALPHA_ALLOWED_TELEGRAM_IDS`, `docker compose up -d app`. Removing an id ends
  that user's sessions immediately (checked on every request); their data stays encrypted in the
  database.
- **Revoke every session** (suspected cookie theft): `UPDATE sessions SET revoked_at = now()
  WHERE revoked_at IS NULL;` as `kitty_app` (the role has UPDATE on tables). Users sign in again;
  vaults stay locked without their master password.

## Deployment verification checklist for the parts that were not tested locally

Run after deployment or when verifying the existing installation:

1. `docker compose ps` — only `caddy` lists `0.0.0.0:80->80`, `0.0.0.0:443->443`; `app` shows `3000/tcp` without a host mapping.
2. From another machine: `curl -m 5 http://<vm public ip>:3000/` must fail (also `ss -ltn` on the VM shows nothing on 3000).
3. `curl -sSI https://kitty-manager.swedencentral.cloudapp.azure.com/` — exactly one `Content-Security-Policy`, no `Server` or `Via` header, `Strict-Transport-Security` present; `/api/health` has `Cache-Control: no-store` and no `Content-Encoding`.
4. Rate-limit identity: send 12 `POST /api/auth/telegram` requests with garbage and a varying `X-Forwarded-For`; a `429` must appear (the limit is 10 per minute per real client address).
5. `docker inspect` the containers: read-only root, `CapDrop [ALL]` (Caddy adds only `NET_BIND_SERVICE`), `no-new-privileges`.
6. `docker volume ls` still lists the original Caddy volumes and the certificate was not re-issued (`docker compose logs caddy | grep -i obtain` shows nothing new).
7. `scripts/kittyctl.sh status` while a second person uses the app: note memory of `app` and the VM (`free -m`), swap use.

## Known production limitations

Single instance (rate limits are in memory and reset on restart; one bot poller); no monitoring or
alerting beyond Docker restarts; no automatic image pruning (`docker image prune` is manual);
database rollback is manual; unattended upgrades may reboot the VM (the containers restart by policy);
Telegram Web is unsupported; the server operator can delete, omit or roll back encrypted data
(`docs/threat-model.md`).
