# Security review (Phase 8)

This is an internal review written by the developers' assistant, not an independent or professional
security audit. It checked the code as if written by someone else, but it can miss things. Treat
documentation and comments as claims that this review tried to verify against the implementation.

Verdict: **CONDITIONAL**. Suitable for a controlled alpha with synthetic data only. Do not store real
passwords in it yet (see "Release blockers").

## Scope and method

Read in full: `src/server/**` (auth, vault, routes, security, startup, schema, migration), `src/crypto/**`,
`src/shared/**`, the crypto worker, the vault store and the biometric, recovery and backup flows,
`src/client/services/**`, the HTTP responses of a production server, the dependency tree and the
repository contents. Methods: line-by-line review, adversarial probes against the real app (hostile
paths, malformed bodies, CORS, floods), measurements on a production server process, mutation checks
of new regression tests (a test is only counted if it fails against the unfixed code), `bun audit`, a
gitleaks scan of everything that would be published, and the full automated suites.

Not done: real-device testing, penetration testing of a deployed instance (nothing is deployed),
review of the Telegram SDK or Telegram's servers, review of libsodium and the browsers.

## Findings

Severity is the practical impact in this threat model (a pre-release, single-instance app). IDs are
used in tests (`tests/security-review.test.ts`, `tests/client/worker.test.ts`).

### Confirmed defects, fixed

| ID | Sev | Where | What was wrong | Evidence | Fix | Regression test |
| --- | --- | --- | --- | --- | --- | --- |
| F-01 | Low | `src/client/workers/crypto.worker.ts:57-90` | A lock arriving while an unlock/recover/create handler was still awaiting (Argon2id) did not stop that handler from installing its key afterwards. The UI terminates the worker on every lock, so this was not reachable through the app; the worker itself did not fail closed. | Test with a lock sent during an unlock: the key was installed after the lock. | A generation counter bumped by every `clearKeys()`; handlers install state only if it is unchanged (`install()`); a superseded attempt never wipes newer state. | `tests/client/worker.test.ts` "a lock that arrives while an unlock is still deriving wins" (mutation-checked: fails without the guard) |
| F-02 | Info | `src/client/services/biometric.ts:178` | The SDK-log token redaction missed JSON with whitespace after the colon. | Code reading. | Whitespace-tolerant pattern. | existing `tests/client/biometric.test.ts` still pass; limits below |
| F-03 | Low | `src/server/routes/static.ts:12-35` | A malformed percent escape (`/%`) made `decodeURIComponent` throw and a NUL byte (`/%00`) reached the filesystem layer: both gave `500`. Path traversal itself was **not** possible (all traversal variants were refused). | Probe output before the fix: `500 /%`, `500 /%00`. | `resolveStaticPath()`: decode in try/catch, refuse NUL and backslash, confine to `dist`. | `tests/security-review.test.ts` "static file serving" |
| F-04 | Low | `src/server/index.ts:84-93` | `onError` mapped only four error codes. The NUL-byte error escaped it and the client received the runtime's own message ("The argument 'path' must be a string ... without null bytes"), a small information leak about the runtime. | Probe output before the fix. | Any real `Error` not otherwise handled becomes the generic `500 internal_error`; the log line keeps only the error name. | "hostile paths never produce ... an error message from the runtime"; "malformed requests get generic bodies" |
| F-06 | Low/Med | `src/server/index.ts:62-70`, `rate-limit.ts` | No per-IP limit on `/api` overall: every request with a session cookie costs a database lookup, so unauthenticated floods could occupy the connection pool (login and per-user limits did not cover them). | Local measurement: 300 concurrent requests with a bogus cookie completed in 203 ms with no limit in place. | `apiIp` limit, 1200 per minute per client IP (generous for carrier NAT); counted before the session lookup. | "unauthenticated request flood" |
| F-07 | Low | `src/server/startup.ts`, `src/server/index.ts` | Production could start with the development database default, `COOKIE_SECURE=false`, a non-https `WEBAPP_URL`, or with superuser/owner database credentials (which could drop the integrity trigger). | Code reading (`env.ts:16`, `24`). | With `NODE_ENV=production` startup refuses on those; messages never contain values. | "production configuration guard"; `tests/db-roles.test.ts` "startup guard accepts the restricted role and refuses owner and administrator" |
| F-08 | Low | `src/server/startup.ts` | A stale database (for example the developer's local one from before the migrations were consolidated) made the app fail later with opaque `500`s. Drizzle did refuse to migrate it, but the server started anyway. | Observed while measuring: `column "recovery_envelope" does not exist` on a 500. | Startup refuses on a missing trigger/column or a legacy column and says to initialise an empty database. | "schema self-check" |
| F-09 | Info | `.gitignore`, `.gitleaks.toml` | Ignore rules did not cover `.env.*` variants, key files, backups, recovery key files, dumps. The scanner flagged six synthetic test fixtures as "keys". | gitleaks run. | Patterns added; allowlist limited to `tests/` and `docs/screenshots/`. | scan result below |
| F-10 | Info | `README.md`, `docs/architecture.md`, `docs/threat-model.md` | Documentation said tests use `kitty_manager_test`, that login rate limiting was "not yet implemented"/"to do". All wrong. | Code reading. | Corrected. | n/a |
| F-11 | Info | `src/client/services/biometric.ts` | The prompt `reason` was not clamped to Telegram's documented 0-128 characters. | Telegram docs. | Clamped. | covered by existing biometric tests |

### Verified, no defect found

* **initData** (`src/server/auth/init-data.ts`): HMAC over the sorted data-check string, constant-time
  verify, hash format, duplicate fields refused, freshness with 10 s future skew, user id validation
  after the signature, single-use claim in the same transaction as the session (replays lose the
  primary-key race). The `signature` (Ed25519) field is part of the checked string, as Telegram requires.
* **Sessions/cookies**: 256-bit tokens, only the SHA-256 stored, fixed 24 h TTL, fresh token on every
  exchange and the previous one revoked (no fixation), `HttpOnly; SameSite=Lax; Path=/; Secure`,
  logout revokes and clears.
* **CSRF/Origin/CORS**: `Sec-Fetch-Site` and `Origin` checks on state-changing requests; there is no CORS
  at all (no allow headers, preflights `404`); tested.
* **Proxy trust**: `X-Forwarded-For` only with `TRUST_PROXY=true`, rightmost entry only;
  `X-Forwarded-Proto` only affects HSTS. See blocker B-3 for the deployment condition.
* **Vault API** (every endpoint): the owner id comes only from the session; every statement filters by
  it; writes verify the signature and consume the single-use challenge in the same transaction under
  the vault row lock, then check the revision (compare-and-swap); the write key is immutable (trigger)
  and no endpoint registers one; recovery and bulk import are signed; strict schemas; no development
  flag disables write authorisation (`grep` for bypass flags: none); no raw SQL with interpolated input.
* **Database**: constraints, trigger and role separation re-checked; the application role passes a full
  workflow, cannot run DDL or touch the trigger (`tests/db-roles.test.ts`).
* **Cryptography** (see below): no defect found.
* **Frontend**: no `{@html}`, `innerHTML`, `eval`; stored URLs are re-validated at open time and shown
  as inert text otherwise (imported `javascript:`/`data:`/`file:` URLs tested); `window.open` uses
  `noopener,noreferrer`; no cross-window messaging; web storage holds only non-secret preferences and
  the (non-secret) biometric enrollment record.
* **Production headers** (real responses): strict CSP without `unsafe-inline`/`unsafe-eval` (only
  `wasm-unsafe-eval` for Argon2id), HSTS behind HTTPS, `nosniff`, `Referrer-Policy: no-referrer`,
  `Permissions-Policy`, `Cross-Origin-Resource-Policy: same-origin`, `Cache-Control: no-store` on `/api`.

### Cryptographic review

Checked against the code, not the comments:

| Item | Result |
| --- | --- |
| Randomness | Only `crypto.getRandomValues` (`random.ts`); no `Math.random` in `src/crypto` or the worker |
| AES-256-GCM | 96-bit random nonce per call, 128-bit tag, nonce length checked, tag failure is one generic error; `sealWithNonce` takes the nonce from its caller, and every production caller passes `generateNonce()` (checked at each call site; the `*With` variants that accept a nonce exist for test vectors) |
| Parsing | Strict canonical base64url (no padding, no non-zero trailing bits), fixed lengths, version and cipher ids checked, sizes bounded before decoding |
| AAD | Fixed-position version/cipher/purpose bytes followed by fixed-length ids (and u16 length prefixes in the signed write message): unambiguous; purposes 1 record, 2 key wrap, 3 biometric, 4 write key, 5 recovery; vault id (and record/telegram/device/enrollment ids) bound |
| Domain separation | AAD purpose byte; HKDF `info` string for recovery; signature domain `kitty-manager/write/v1`; backup has its own magic and header AAD |
| Argon2id | libsodium, 64 MiB t=3 p=1 by default; accepted range 19-128 MiB, t 2-6, p=1 checked before derivation for wrapped keys and backups |
| HKDF | Recovery only, on a uniform 256-bit secret, random salt, vault-bound info; no stretching needed |
| Key reuse | The DEK encrypts records and seals the write key (different AAD purpose, random nonces; far below the 2^32-message random-nonce bound for this data volume). KEKs are per-purpose: master password KEK (random salt), recovery key (HKDF), biometric secret (random, one enrollment), backup key (Argon2id with its own salt). No key serves two wrappers |
| Signatures | ECDSA P-256/SHA-256, raw 64-byte signatures, canonical message with domain, op, vault, record, revision, payload hash, challenge; verification returns false on any problem. ECDSA malleability is irrelevant because every challenge is single-use |
| Non-extractable keys | DEK, KEKs, signing key and biometric/recovery wrapping keys are imported/derived non-extractable. Raw bytes exist briefly in the worker (password verification, rewrap) and are zeroed best-effort |
| Vectors | `tests/vectors/generate_vectors.py` (independent Python implementation) produced the stored vectors; recovery key and envelope vectors were computed independently in Python; the backup test checks the byte layout without using `sealBackup`. The tests call the production modules |

No cryptographic defect was found. Limits that remain: JavaScript strings cannot be wiped; zeroisation is
best-effort; Argon2 output is only as strong as the password; random 96-bit nonces rely on volume
assumptions (fine here, untracked); no independent review of the construction.

## Threat model validation

See `docs/threat-model.md` ("Trust assumptions") for the attacker matrix. Corrections made: no claim
that client-side encryption protects against a malicious frontend, that signatures give freshness, or
that replacing a recovery envelope revokes anything. What the review confirmed:

* A Telegram account or session cannot unlock, decrypt, change keys, change recovery or write; it can
  download ciphertext, wrapped key and recovery envelope (inherent), guess offline, and block writes
  (A-1).
* A database snapshot yields ciphertext and keys that need the master password, the recovery key or the
  device's token.
* An old master password plus an old wrapped key, or an old recovery key plus an old envelope, still
  opens the same DEK (no DEK rotation; `docs/key-rotation.md`).
* A malicious backup file cannot exhaust memory (KDF range, 16 MiB, 2000 records), run code, bring in
  signing keys, enrollments or ids (strict five-field records), or be rendered as markup.

## Biometrics (against Telegram's documentation, read for this phase)

The wrapper matches the documented API: `init` before use, `requestAccess`, `authenticate` returning
`(authenticated, token)`, `updateBiometricToken('')` deleting the token, `openSettings` only from a user
gesture, `deviceId` for matching, 0-128 character reasons (now clamped). A boolean from the native
prompt never unlocks: the token must open the device-local envelope in the worker (AES-GCM with
account, vault, device and enrollment in the AAD); a wrong or empty token opens nothing. Enrollment
re-verifies the master password in the worker. Backgrounding during the native prompt fails closed.
Not verified: that Telegram's token storage behaves per documentation across accounts, reinstalls and
biometric changes; what a real prompt looks like. Checklist: `docs/biometrics.md` ("Real-device
verification") and below.

## Dependencies and supply chain

* `bun audit` (Phase 8): one moderate advisory, GHSA-67mh-4wv8-2f99 (esbuild dev server accepts requests
  from any website), reached only through `drizzle-kit` -> `@esbuild-kit/core-utils` -> esbuild 0.18.20.
  **Resolved in Phase 9** with a targeted `overrides` entry (`esbuild` 0.25.12, the version `drizzle-kit`
  already requires); afterwards `bun audit` reports no vulnerabilities, `drizzle-kit generate` still runs
  ("No schema changes") and the full suites pass. The production image contains no esbuild at all.
* No dependency has lifecycle scripts (`bun pm untrusted`: 0). Lockfile present (`bun.lock`).
* Runtime server dependencies (`dependencies`): `elysia`, `drizzle-orm`, `postgres`, `grammy`. Client libraries
  (`bits-ui`, `@lucide/svelte`, `svelte-sonner`, `libsodium-wrappers-sumo`, the official libsodium.js build and the
  only Argon2id implementation used) are bundled by Vite and are `devDependencies` since Phase 9, so the
  runtime image does not carry them. `grammy` serves only the `/start` bot command; remove it
  if the bot moves elsewhere. Outdated (`bun outdated`): `@lucide/svelte` and `vite` minor; `@types/node` and TypeScript major; TypeScript 7 is
  deliberately not adopted (svelte-check). No uncontrolled upgrades were made.
* The Telegram Mini App SDK is loaded from `telegram.org` at run time, unpinned, no SRI: trusted code
  (accepted limitation L-4).

## Secret scanning and repository hygiene

* gitleaks (Docker image, over a copy of all 270 files that `git ls-files -o --exclude-standard` lists, i.e. what
  would be published; results redacted): 6 findings, all synthetic test passwords or a public NIST
  test-vector key under `tests/`; now allowlisted in `.gitleaks.toml`. No findings outside `tests/`.
* There is no Git history yet (no commits), so nothing can be in history. The ignored local `.env`
  contains a real Telegram bot token and a database password: it is ignored (`git check-ignore`) and was
  neither printed nor committed. **If it is ever committed or shared, rotate the bot token in BotFather
  and the database password.**
* `docs/screenshots`, tests, scripts and examples contain synthetic data only. `.env.example` holds
  development placeholders. Temporary scripts created during this review were deleted.

## Resources (local measurements, not Azure estimates)

Windows host, Bun 1.4.5, production entry `bun src/server/index.ts`, disposable PostgreSQL 17 in Docker.

| Measure | Result |
| --- | --- |
| Time to listen | 0.28-0.33 s |
| Idle RSS | 62-65 MiB |
| After one scripted workload (5 logins, 5 vault creations, 20 challenges, 20 signed 50-entry batch imports = 1000 entries, 10 list pages of 100, 5 vault reads) | 94 MiB; 0.47 s wall |
| After 300 concurrent unauthenticated requests | 99 MiB |
| Latency p50 / p95 in ms: login 49 / 49, create vault 16 / 17, challenge 12 / 27, 50-entry batch 35 / 46, list 100 entries 11 / 16, get vault 5 / 6 | local loopback and local Docker database |
| Client Argon2id 64 MiB t=3 (from the e2e run log) | Chromium 275 ms, Firefox 423 ms; 4x / 6x CPU throttle 1.9 s / 2.5 s; 128 MiB t=6 (the accepted maximum) 1.3 s Chromium, 2.1 s Firefox, 7.7 s / 10.5 s throttled. Real phones unmeasured |
| Bundles | main JS 428 KB (124 KB gzip), crypto worker 553 KB, CSS 33 KB |
| DB pool | postgres.js default (10 connections); not tuned |

For a 2 vCPU / 1 GiB VM with a separate database these figures leave wide margin; Azure latency will add
network time to the database round trips. Password derivation stays on the client by design.

## Tests

Added: `tests/security-review.test.ts` (static paths, error bodies, CORS, flood limit, production
guard, schema check), worker race test, restricted-role guard test, imported-URL test. Existing tests
were reviewed for hidden retries (none: no `retries` in Playwright config), unconditional skips and
mocks that bypass production code. Skips: all 32 are documented in the config/specs: 30 screenshot
generators (3 projects x 10 tests, run with `SCREENSHOTS=1`) and 2 Chromium-only CPU-throttling tests
(Firefox, WebKit). `waitForTimeout` (11 uses) appears only after events to prove that nothing happens.

WebKit biometric failure from the previous phase: **root cause not proven.** The failing run had no
Vite output captured; its symptom (the Settings button detached repeatedly for two minutes) is
consistent with a page reload loop from Vite re-optimising dependencies during a cold start or from the
file watcher reacting to test artefacts, both of which the earlier changes address. Since the changes
(dependency pre-bundling, watcher ignore, readiness check on the app page, Vite output piped to the run
log) two full cold runs passed 311/311 with exactly one optimisation pass logged and no reload. That is
evidence the cause was environmental, not proof. If it recurs, the run log now shows what Vite did.

## Accepted limitations (by design or inherent)

* **L-1 Malicious server/database operator** can delete, omit, roll back data and refuse service
  (`docs/data-integrity.md`).
* **L-2 First initialisation.** Whoever controls a Telegram account before its owner creates a vault
  can create it first.
* **L-3 No DEK rotation:** re-wrapping and replacing recovery material revoke nothing (`docs/key-rotation.md`).
* **L-4 Trusted frontend and Telegram SDK.** A compromised origin or SDK defeats everything; SRI is not
  possible for the SDK.
* **L-5 Offline guessing** against the downloaded wrapped key; strength depends on the master password.
* **L-6 Clipboard.** Copied passwords stay on the clipboard; no automatic clearing.
* **L-7 JavaScript memory** cannot be wiped; screenshots and screen recording are not blocked.
* **A-1 Write denial of service by a session holder.** Up to 32 outstanding challenges per user
  (120 s each) can be requested by any session of that user, so an attacker with a stolen session can
  keep the owner's writes failing with `429 too_many_challenges`. Reads, unlock and existing data are
  unaffected, and nothing can be changed. Tying challenges to sessions does not help (an attacker can
  open several); a stateless challenge scheme would. Not changed in a freeze phase.
* **A-2 Sessions** are bearer cookies valid 24 h, not bound to a device; no session list or "revoke all".
  Sessions per user are not capped; expired rows are purged on each login.
* **A-3 In-memory rate limits** are per process and reset on restart; behind several instances they
  would need a shared store.
* **A-4 Password managers.** Master password fields use `autocomplete=current-password/new-password`;
  a browser may offer to save them (Telegram WebViews generally do not).
* **A-5 `frame-ancestors`** still allows Telegram Web origins although Telegram Web is unsupported.
  If real-device tests show native clients do not frame the app, tighten to `'none'`.
* **A-6 No `Cross-Origin-Opener-Policy`** header (no exploit identified).

## Unsupported environments

Telegram Web (cookie in a third-party iframe), browsers outside Telegram (no initData), Bot API older
than 7.2 for biometrics, any client the synthetic tests cannot represent.

## Release blockers for storing real passwords

* **B-1 Real-device verification** (below) has not been done: biometrics, file download/picker,
  lifecycle locking on iOS and Android.
* **B-2 No independent security review.**
* **B-3 Deployment configuration is not yet reviewed because it does not exist.** The packaging phase must:
  run the app as the restricted database role with only the application port reachable through Caddy
  (`TRUST_PROXY=true` is only safe if clients cannot reach the app directly: otherwise
  `X-Forwarded-For` and `-Proto` are spoofable), set `NODE_ENV=production`, `WEBAPP_URL`, `BOT_TOKEN`,
  keep `.env` out of images and Git, install only production dependencies, and migrate with a separate
  role.
* **B-4 A fresh Azure database means nobody can lose existing data**, but also that the first-account
  race (L-2) is live as soon as the URL is public: restrict who can open the bot during alpha.

None of these is a known exploitable defect in the code; B-1 to B-3 are verification and packaging.

## Real-device verification checklist (short)

1. iOS and Android, current Telegram: open the Mini App; each launch and reload starts locked.
2. Enable biometrics (needs master password); lock; unlock with the native prompt; cancel the prompt;
   deny permission; background the app during the prompt: vault must be locked afterwards.
3. Remove Telegram's stored token (Telegram settings): biometric unlock must fall back to the password.
4. Two Telegram accounts on one device: the second gets no biometric unlock.
5. Change the device's enrolled fingerprint/face: observe whether the token survives; the password must
   always work.
6. Create a backup: does the download start and where does the file go? Restore it with the file picker.
7. Background during Argon2id (backup, import, unlock) and on a low-end phone: no stuck state, locked.
8. Clipboard: copy a password and check what stays behind.
9. Confirm the app is not framed by native clients (A-5).
10. Telegram Web: expect sign-in failure (unsupported).

## Future improvements (not promised)

Stateless write challenges (A-1); authenticated manifests and device checkpoints for rollback
detection; DEK rotation; session list and revoke-all; shared rate-limit store; automatic clipboard
clearing; SRI-like integrity for delivered code; independent audit.

## Phase 9 addendum (packaging)

Changes with a security effect, all covered by tests or the container smoke test
(`deploy/scripts/smoke-local.sh`, 26 checks, run locally on the final image):

* Database TLS: postgres.js treats `sslmode=require` as "encrypt, do not verify". Production now refuses
  anything except `sslmode=verify-full`; the smoke test proves an untrusted CA and a wrong host name fail.
* Production startup also requires an explicit `TRUST_PROXY` and `ALPHA_ACCESS`.
* Controlled-alpha allowlist (numeric Telegram ids): enforced after initData verification and before any
  write, on every session lookup, and in the bot (`tests/alpha-access.test.ts`, mutation-checked).
* Readiness endpoint without details; graceful SIGTERM shutdown.
* The container runs as uid 10001 with a read-only root, no capabilities and no-new-privileges (checked);
  migrations run as a separate role from a one-shot container.
* Gitleaks allowlist narrowed to the exact synthetic fixtures inside `tests/`.
* Dependency advisory resolved (above).

Not verified: Azure-specific behaviour (certificate chain, private DNS, managed identity, OIDC), Caddy at run
time, and anything on real devices. Blocker B-3 (deployment configuration) is now implemented but untested
in Azure.
