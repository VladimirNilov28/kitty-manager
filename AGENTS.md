# Project conventions

Kitty Manager: multi-user Telegram Mini App password manager. Single package, modular monolith.

## Rules
- Runtime, package manager and test runner: Bun only. No npm, pnpm, Node backend, React, SvelteKit, Tailwind, workspaces.
- Svelte 5 runes (`$state`, `$derived`, `$effect`, `$props`); TypeScript strict everywhere.
- One root `package.json` and `bun.lock`. Do not add sub-packages.
- Keep it simple; add dependencies only when clearly needed.
- TypeScript is pinned to 6.x (`~6.0.3`): svelte-check supports ^5 || ^6 only, not 7.

## Layout and boundaries
- `src/client`: browser only (tsconfig.app.json). Never import from `src/server`.
- `src/server`: Bun only (tsconfig.server.json). Never import from `src/client`.
- `src/crypto`: browser-side crypto. `src/shared`: types/constants usable by both.
- `vite.config.ts` uses tsconfig.node.json; `drizzle.config.ts`, `scripts/` and `tests/` use tsconfig.server.json.
- Tests live in `tests/` and use `bun:test`.

## Security
- The server must never receive plaintext passwords, master passwords, or unencrypted vault keys.
- Never log or return secrets, tokens, initData, or ciphertext in errors.
- Never send passwords through Telegram chat.
- Validate Telegram initData server-side (HMAC, freshness) on every authenticated request.
- Every DB query on vault data must be scoped by the authenticated user id.
- Crypto: AES-256-GCM with unique nonces, Argon2id KDF, CSPRNG keys. No custom primitives.
- `src/crypto` must stay browser-only and framework-free: Web Crypto + libsodium, no Telegram,
  Svelte, Elysia, Bun or Node.js APIs. Never log secrets; never persist plaintext secrets in
  web storage. Change formats only by adding a new version; keep the independent test vectors
  (`tests/vectors`) and the browser checks (`bun run test:e2e`) passing.
- Vault API (`src/server/vault`, `routes/vault.ts`): the server must never decrypt, log or accept
  plaintext secrets; every query takes the owner id from the session and filters by it; never
  address rows by a client id alone; writes use revisions (compare-and-swap) and the per-vault
  row lock; keep request schemas strict. New protected routes use `requireAuth`.
- Client (`src/client`): secrets live only in memory. The unlocked DEK stays in the crypto worker;
  terminate the worker on lock and re-check the `crypto-client` epoch after every `await` that
  touches vault state. Never put passwords, records or error objects into toasts, logs, URLs or web
  storage (only non-secret prefs are persisted). Never use `{@html}`. Hand plain objects (not
  `$state` proxies) to the worker. Authentication must never unlock the vault. Open stored URLs
  only after `normalizeUrl` and a user click.
- UI: Bits UI + Lucide + svelte-sonner only; wrap them in `components/ui`; use the design tokens in
  `styles/tokens.css` (`tests/contrast.test.ts` enforces WCAG AA; update it with palette changes).
  See `docs/frontend.md`.
- Biometrics (`src/client/features/biometrics`, `src/client/services/biometric.ts`,
  `src/crypto/biometric.ts`): a biometric result alone never unlocks; only the worker opening the
  envelope with the Telegram token does. Never send the token, envelope or device id to the server,
  never persist the token, never add an exception to lock-on-background for the native prompt, never
  add a PIN unlock (see `docs/biometrics.md`). Tests use the synthetic host in
  `tests/e2e/telegram-host.ts` and must not claim real-device coverage.
- Vault writes must be signed (write key, single-use challenge; `docs/account-takeover-protection.md`).
  New mutating endpoints need an `op` in `src/crypto/writeauth.ts` and a test with a session-only
  attacker. There is no unsigned write path and no compatibility flag; the write key is immutable and
  a vault is created atomically with it (no first-writer-wins registration). Do not reintroduce
  legacy branches: user data moves between incompatible deployments by encrypted backup.
- Recovery and backup (`src/crypto/recovery.ts`, `backup.ts`, `docs/recovery.md`,
  `docs/backup-format.md`): the recovery key and backup password never leave the client (not in
  requests, URLs, toasts, logs or web storage); recovery envelopes and bulk imports are signed writes
  (`set-recovery`, `import-entries`); validate backup files (size, header, KDF range) before any
  derivation and parse payloads strictly; imports never overwrite or delete; changing formats means a
  new version, with the vectors in `tests/crypto` kept passing.
- Startup (`src/server/startup.ts`): the server refuses to start on a stale schema, and in production on
  missing configuration, `COOKIE_SECURE=false` or non-restricted database credentials; keep these checks
  fail-closed and never print configuration values. Unknown runtime errors are a generic 500.
- License: PolyForm Strict 1.0.0, source-available (not open source). `LICENSE` is the unmodified official
  text (`tests/license.test.ts` pins its hash); never edit it or describe the project as open source or unlicensed in
  docs. After changing dependencies run `bun scripts/third-party-notices.ts` (the test fails when
  `THIRD_PARTY_NOTICES.md` is stale).
- Packaging (`Dockerfile`, `deploy/`, `.github/workflows/`): images are selected by digest only; the runtime
  container gets `app.env` (restricted role) and never migration credentials; database TLS is
  `sslmode=verify-full` only (postgres.js treats `require` as unverified); every GitHub Action is pinned to a
  full commit SHA and only the publish job has `id-token: write`; run `deploy/scripts/smoke-local.sh` after
  changing the image, startup guards or Compose files. Never add real values to `*.env.example`.
- Controlled alpha: `ALPHA_ACCESS`/`ALPHA_ALLOWED_TELEGRAM_IDS` use numeric ids only and fail closed.
- Secret scanning: `.gitleaks.toml` allowlists only `tests/` and `docs/screenshots/` (synthetic data).
- Database: one schema migration set that builds from an empty PostgreSQL; the app runs as a
  restricted role (`tests/db-roles.test.ts`) and never runs migrations itself.
- Security headers/CSP live in `src/server/security/headers.ts`; no `unsafe-inline`/`unsafe-eval`;
  keep `tests/e2e/csp.e2e.ts` (needs a fresh `bun run build`) passing.
- Playwright specs are named `*.e2e.ts` so `bun test` does not run them. App specs
  (`app*.e2e.ts`) need PostgreSQL and use `tests/e2e/server.ts` with synthetic Telegram launches.

## Commands
`bun run check`, `bun run build`, `bun test` (and `bun run test:e2e` for UI/crypto changes) must pass
before finishing a change.
Keep package.json scripts cross-platform (Windows PowerShell, Linux, macOS).
