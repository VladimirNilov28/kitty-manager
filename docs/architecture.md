# Architecture

Modular monolith: one Bun package with a Svelte 5 frontend (`src/client`), an Elysia API plus
grammY bot (`src/server`), PostgreSQL via Drizzle, and browser-side crypto (`src/crypto`).

## Multi-user model

Every Telegram user has, independently of all others:
- a vault,
- a master password,
- a randomly generated vault key,
- their own biometric enrollment,
- records that only they can access.

Isolation is enforced server-side: every vault query is scoped by the authenticated user id
(derived from validated initData, never from a client-supplied id), and foreign keys to `users`
back this up in the database.

## Authentication

Implemented in `src/server/auth` and `src/server/routes/auth.ts`.

### Flow

1. The Mini App reads the raw `Telegram.WebApp.initData` string (never `initDataUnsafe`) and
   POSTs it to `POST /api/auth/telegram`.
2. `validateInitData` (`init-data.ts`):
   - parses the query string strictly (malformed encoding, empty keys, duplicate fields and
     payloads over 16 KiB are rejected; `hash`, `auth_date` and `user` are required);
   - recomputes the HMAC-SHA256 per the Telegram documentation (`secret = HMAC("WebAppData",
     bot_token)`, then HMAC over the sorted `key=value` data-check-string) with WebCrypto, using
     `subtle.verify`, which compares in constant time;
   - only after the signature checks out, parses `auth_date` (digits only; rejected if more than
     10 s in the future or older than `AUTH_MAX_AGE_SECONDS`, default 300) and `user.id`
     (positive safe integer, converted to `bigint`).
3. In one database transaction the server (a) consumes the initData signature in
   `auth_replays` (primary key = atomic single use; concurrent replays lose), (b) upserts the
   user with `INSERT ... ON CONFLICT (telegram_id) DO UPDATE`, and (c) creates a session.
4. A 256-bit random session token is returned only in an `HttpOnly; SameSite=Lax; Path=/`
   cookie (`kitty_session`, `Secure` unless `COOKIE_SECURE=false`). PostgreSQL stores only
   its SHA-256. Sessions have a fixed lifetime (`SESSION_TTL_SECONDS`, default 24 h), can be
   revoked, and a new exchange revokes the session the client previously held.
5. `GET /api/auth/me` and every future protected route use the `requireAuth` Elysia plugin
   (`auth/middleware.ts`), which resolves the user exclusively from the session cookie.
   `POST /api/auth/logout` revokes the session and clears the cookie (idempotent).

Telegram ids are stored as PostgreSQL `bigint` (JS `bigint`) and exposed to JSON as strings.
Expired replay and session rows are pruned during each exchange.

### Client behaviour

Because initData is single use, a reload cannot repeat the exchange. The client therefore
calls `/api/auth/me` first and reuses the session only if its Telegram id equals the id in the
launch initData (this comparison is a UX check; the server never trusts it), otherwise it
exchanges the initData. Outside Telegram (empty `initData`) an informational screen is shown;
there is no development bypass.

### Cookie compatibility and limitations

Cookies are first-party for the Mini App origin, which works where Telegram opens the app in
a native webview (iOS, Android, desktop). This has not been verified on real Telegram clients
in this repository. Known risk: Telegram Web (web.telegram.org) embeds Mini Apps in an
iframe, a third-party context where `SameSite=Lax` cookies are not sent and third-party
cookies may be blocked entirely; authentication would then fail there. Supporting it would
need `SameSite=None; Secure` plus explicit CSRF protection, or a non-cookie token scheme,
and is deliberately not implemented yet.

Not yet implemented: session listing, "revoke all sessions", and an Ed25519 (`signature`) validation
path (HMAC with the bot token is used). Rate limiting exists (`docs/vault-api.md`).

## Cryptography

The client-side core is implemented in `src/crypto` (see `docs/cryptography.md` for the full
specification, parameters, formats, measurements and limitations). It is not yet connected to a
UI, API or database table.

- Hierarchy: master password -> Argon2id (default 64 MiB, t=3, p=1; accepted range enforced on
  untrusted input) -> 256-bit KEK -> wraps a random 256-bit DEK -> AES-256-GCM encrypts records
  with a fresh random 96-bit nonce each. Changing the master password re-wraps the DEK only.
- Records are bound to their vault id, record id and format version through authenticated
  additional data; the wrapped key authenticates its KDF header and vault id.
- Formats are versioned binary blobs (base64url), parsed strictly and fail closed.
- The server stores only wrapped keys, ciphertext envelopes, nonces, salts, KDF parameters and
  metadata. It must never receive plaintext passwords, master passwords, or unencrypted vault
  keys. Vault ids used as AAD must come from the authenticated server-side context.
- Module isolation: `src/crypto` depends only on Web Crypto and libsodium (Argon2id, lazily loaded
  chunk); it must not import Telegram, Svelte, Elysia, Bun or Node.js APIs.
- Biometric unlock (Phase 6): a second, device-local envelope of the same DEK under a random
  256-bit secret held in Telegram's biometric token storage; the master password stays the
  mandatory fallback and the only way to enroll or add a device. See `docs/biometrics.md`.
- Write authorization (Phase 6): every vault mutation carries a single-use-challenge signature from
  a per-vault ECDSA key sealed under the DEK, so a Telegram session alone cannot modify or destroy
  data. See `docs/account-takeover-protection.md`.
- Clean architecture (Phase 7): the project has never been deployed, so there is no legacy path. A
  vault is created atomically with its write keys; the write key is immutable; the development
  migrations are consolidated into one (`drizzle/0000_init.sql`), reproducible on an empty
  PostgreSQL. Deployments are meant to be replaceable: portable encrypted backups, not database
  compatibility, carry user data across incompatible versions (`docs/disaster-recovery.md`).
- Recovery key (Phase 7): a second wrapper of the same DEK under an independent 256-bit secret
  (HKDF-SHA-256 + AES-256-GCM); the write key is sealed under the DEK, so recovering the DEK recovers
  write authority. `docs/recovery.md`.
- Portable encrypted backup (Phase 7): a logical export under a separate backup password (Argon2id +
  AES-256-GCM), restorable into any vault through signed batch import. `docs/backup-format.md`.
- Not yet implemented: DEK rotation (design in `docs/key-rotation.md`), rollback protection
  (`docs/data-integrity.md`).
- Passwords are never sent through Telegram chat messages; the bot only opens the Mini App.

## Vault storage

Implemented in `src/server/vault`, `src/server/routes/vault.ts` and tables `vaults` /
`vault_entries` (full contract in `docs/vault-api.md`). Each user has one personal vault holding the
wrapped DEK and encrypted record envelopes, addressed by client-generated random UUIDs that are
also bound into the ciphertext's authenticated data. The server stores and returns opaque blobs: it
validates structure (encoding, versions, size, KDF parameter range) but never decrypts and never
accepts plaintext fields. Every query is scoped by the session-derived owner id, foreign keys and
CHECK constraints enforce the invariants in the database, writes use optimistic concurrency
(revisions) and per-vault row locks, and per-user storage limits and rate limits bound abuse.
Server-managed revisions are not rollback protection against a malicious server.

## Trust boundary

The frontend code and its delivery infrastructure (server, TLS, CDN, build pipeline) are part of
the trusted computing base: whoever can serve the JavaScript can serve code that steals secrets.
Client-side encryption protects data stored on the server; it does not give zero-knowledge
guarantees against a compromised or malicious server.

## Frontend

See `docs/frontend.md`. Three separate client-side states: Telegram authentication (`session`),
vault lock state with decrypted records (`vault`), and non-secret preferences. A dedicated Web
Worker runs Argon2id and AES-GCM and holds the unlocked DEK as a non-extractable key; locking
terminates it. Authentication never unlocks the vault. Records are decrypted in memory, searched
locally, and re-encrypted on save with `expectedRevision`; a 409 opens a conflict view that
never overwrites silently. Auto-lock (default 1 min), lock on backgrounding, session expiry and
account change all reset secret-bearing state. In development the Vite proxy rewrites `Origin` so
the API's CSRF guard accepts proxied requests; production serves client and API from one origin.

## Current state

Implemented: Telegram authentication and sessions, the client-side cryptographic core
(`src/crypto`), the encrypted vault API with storage, concurrency control and rate limiting, and
the password-manager UI (onboarding, unlock, records, generator, settings, master password
rotation, auto-lock).
Biometric unlock (synthetic-host tested; not verified on real devices), signed vault writes, and a
production Content-Security-Policy with security headers (Phase 6).
Recovery key, encrypted backup and import, mandatory vault initialisation with write keys, a
single clean migration, restricted-role operation (Phase 7).
Not implemented: DEK rotation, rollback and omission protection against a malicious server, shared
vaults, PIN unlock (deliberately; see `docs/biometrics.md`), Telegram Web cookie sessions (unsupported,
fails closed), a mechanism that proves the first Telegram login of an account is its legitimate
owner (an attacker who controls an account before its owner creates a vault can create it first).

## Database roles

Three roles are expected: an administrator (creates roles and the database), a migrator (owns the
schema, runs `bun run db:migrate`) and a restricted application role with `SELECT/INSERT/UPDATE/DELETE`
on the tables only. The server never runs migrations and needs no DDL privileges; tested on
PostgreSQL 17 in `tests/db-roles.test.ts` (`docs/disaster-recovery.md`).

## Startup checks (Phase 8)

`bun src/server/index.ts` refuses to start (exit 1, a message naming the problem, never a secret) when
the database does not carry the current schema (missing `vaults_protect_keys` trigger or recovery
column, or a legacy column), and, with `NODE_ENV=production`, when `DATABASE_URL`, `BOT_TOKEN` or an
`https://` `WEBAPP_URL` are missing, `COOKIE_SECURE=false` is set, or the database user is a superuser,
can create objects in `public` or owns the vault tables (`src/server/startup.ts`). The production
container must therefore run as the restricted role. Production also requires `sslmode=verify-full` in
`DATABASE_URL`, an explicit `TRUST_PROXY` and an explicit `ALPHA_ACCESS`, and a malformed alpha allowlist
stops the server.

Other runtime facts: the pool has at most 10 connections (30 s idle, 10 s connect timeout);
`GET /api/health` is liveness and `GET /api/ready` is readiness (database `select 1`, 2 s bound, no
details); SIGTERM stops the bot, drains the HTTP server and closes the pool; the bot uses long polling, so
only one instance may run. Packaging and operation: `docs/deployment.md`, `docs/operations.md`.

## Controlled-alpha access

`ALPHA_ACCESS=allowlist` plus `ALPHA_ALLOWED_TELEGRAM_IDS` (numeric ids) restricts who can use the
deployment: after the initData signature check the id is compared before any row is written
(`403 access_denied`), `resolveSession` re-checks it on every request (so a tightened list ends existing
sessions), and the bot shows others no launch button (`src/server/alpha.ts`). It is an operator control for
the alpha, independent of the vault cryptography; `open` disables it.
