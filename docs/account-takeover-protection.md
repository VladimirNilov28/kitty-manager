# Telegram account takeover protection

Goal: complete control of a user's Telegram account must not be enough to read, destroy or lock
away their password vault.

Scope of the claims: they hold against an attacker who has the victim's Telegram account (and so
valid `initData` and API sessions) but not the master password, not an unlocked device and not the
victim's cryptographic keys. They do **not** hold against a compromised operating system or Telegram
client, malicious frontend delivery, XSS in an unlocked app, an attacker who already has the keys, or
a malicious server operator controlling the database. This design has not been independently audited.

## What the attacker can obtain

With a valid session an attacker can call every vault endpoint as the victim. Read access is
inherent: `GET` returns the wrapped DEK, the records' ciphertext and the public write key.

| Attacker goal | Outcome | Why |
| --- | --- | --- |
| Read plaintext | No | Records are AES-256-GCM under the DEK; the DEK is wrapped by an Argon2id KEK or a device-local biometric envelope. The server never holds a key. |
| Unlock in the app | No | Authentication never unlocks. They need the master password, or the victim's device plus a native biometric prompt plus the matching token. |
| Offline password guessing | Possible, costly | They can download the wrapped DEK. Argon2id (64 MiB, t=3 by default) and the password strength rules are the only defence; there are no server-side attempt limits to bypass because the server never sees a password. A weak master password is the weakest link. |
| Enroll their own biometrics | No | Enrollment needs the unlocked vault **and** a fresh master password verification inside the worker; the envelope is device-local and never uploaded. |
| Replace the wrapped DEK | No | `PUT /api/vault/wrapped-key` needs a signature (below). |
| Delete, overwrite or corrupt records, inject ciphertext | No | Same. |
| Overwrite a newer revision | No | The signature covers the expected revision, and the write is a compare-and-swap. |
| Replace, rotate or add a write key | No | The registered key is immutable: no endpoint registers or rotates it, and a database trigger refuses any change. A vault cannot exist without one. |
| Set, replace or remove the recovery envelope | No | `PUT /api/vault/recovery` is a signed write (`set-recovery`); the trigger forbids removing a configured envelope. The attacker can download the envelope; it opens only with the 256-bit recovery key. |
| Bulk-import records | No | `POST /api/vault/entries/batch` is a signed write (`import-entries`) over every id and envelope. |
| Reset the master password / recover the vault | No | Needs the recovery key (to open the envelope) **and** a signed wrapped-key replacement. |
| Exhaust the storage quota | No | Unsigned writes are refused; challenges are capped (32 outstanding, 120 s). Quotas (2000 entries, 16 MiB) apply to signed writes. |
| Make the service unavailable | Partly | They can spend the victim's rate-limit budget; the usual HTTP-flood limits apply. |

Residual cases, stated plainly:

* **No vault yet.** An attacker who controls the account before the victim creates a vault can create
  one with their own password and write key. The victim would then face a locked vault they cannot
  open. The app cannot distinguish this from a forgotten password.
* **First initialisation.** Removing the legacy registration path (below) does not solve this: an
  attacker who controls a Telegram account **before its owner creates a vault** can create the vault
  first, with their own password and keys. The owner would meet a vault they cannot open and cannot
  tell from a forgotten password. This is an account-provisioning problem (nothing proves that the
  first Telegram login is the legitimate owner) and stays open.
* **Server or database compromise.** Whoever controls the database can delete or replace rows
  directly; signatures are checked by the same server. Authenticated mutations are not a defence
  against a malicious server. Revisions are server-managed too, so rollback by a malicious server is
  not prevented either.

## Write authorization

Each vault has an ECDSA P-256 (SHA-256) write key, a standard Web Crypto algorithm available in
Chromium, Firefox and WebKit.

* The public key (SPKI, 91 bytes) is registered with the vault on creation, atomically with it.
* The private key (PKCS#8) is sealed with AES-256-GCM under the DEK (AAD: version, cipher, purpose
  byte, vault id) and stored with the vault. Any device that can unlock the vault can sign; nobody
  else can. In the crypto worker it is a non-extractable `CryptoKey` and is never sent anywhere.
* The server holds only the public key and the sealed private key.

### Signed message (`src/crypto/writeauth.ts`)

```
lp("kitty-manager/write/v1") | lp(op) | lp(vaultId) | lp(recordId or "") |
u32 expectedRevision (0 = none) | SHA-256(payload) | lp(challenge)
```

`lp` is a 16-bit length prefix; integers are big-endian. The domain string separates the signature
from any other use of the key. Operations: `create-entry`, `update-entry`, `delete-entry`,
`replace-wrapped-key`, `set-recovery`, `import-entries`. The payload is the secret-free request
body text (the envelope, the wrapped key, the recovery envelope, or for imports every `id\nenvelope`
in order); for delete it is empty.

### Protocol

1. `POST /api/vault/challenges` returns a random single-use challenge (16 bytes, valid 120 s, at most
   32 outstanding per owner).
2. The client signs the message with the challenge and sends the request with headers
   `X-Kitty-Challenge` and `X-Kitty-Signature` (raw 64-byte IEEE P1363 signature, base64url).
3. In **one database transaction** holding the vault row lock the server consumes the challenge
   (`DELETE ... WHERE owner AND nonce AND not expired`; no row, no write), verifies the signature
   against the registered public key using the vault id from the session and the request's own fields,
   checks the revision, then applies the write. The challenge is consumed even if verification
   fails, so a nonce can never be retried.
4. A request without proof, with a forged or mutated proof, with a foreign, expired or reused
   challenge, or for another vault, record, operation, payload or revision is rejected (`403`), and
   nothing is written.

### Key lifecycle

* **Registration** only at vault creation, atomically with the vault (`POST /api/vault` requires
  `writeKey` and `sealedWriteKey`; both are NOT NULL with length CHECKs). There is no "register later"
  path, no first-writer-wins and no compatibility flag: the legacy registration endpoint, its
  migration state in the client and `REQUIRE_WRITE_AUTH` were removed (Phase 7). Every write
  requires a proof, always.
* **Immutable.** The trigger `vaults_protect_keys` refuses any change to `write_key` or
  `sealed_write_key`, to vault identity and ownership, decreasing revisions, and removal of a recovery
  envelope. A session, or the application's own database role, cannot rotate or replace the key.
* **Master password change** re-wraps the same DEK; the sealed write key stays valid and no re-signing
  is needed.
* **Recovery** restores write authority because the private key is sealed under the DEK and the recovery
  envelope restores the DEK (`docs/recovery.md`). A vault whose registered key does not match the
  sealed one is shown read-only ("blocked"); the client never overwrites it and the server has no
  way to replace it.
* **Rotation of the write key** is not possible by design; it belongs with full DEK rotation
  (`docs/key-rotation.md`).

### Unsupported and incomplete vaults

There is nothing to migrate and nothing silently repaired. A vault row without both keys, with
wrong-length keys or an inconsistent recovery pair cannot be inserted (database constraints, tested by
bypassing the API); `POST /api/vault` without keys returns `400 write_key_required`, malformed keys
`400 invalid_write_key`; an unknown wrapped-key version is refused. The client never generates
replacement keys for an existing vault.

## Audit of the vault API

| Endpoint | Before | Now |
| --- | --- | --- |
| `POST /api/vault` | Any session | Needs `writeKey` + `sealedWriteKey` (validated, registered atomically); one vault per owner. |
| `PUT /api/vault/wrapped-key` | Any session | Signed (`replace-wrapped-key`). |
| `PUT /api/vault/recovery` | n/a | Signed (`set-recovery`), compare-and-swap on `recoveryRevision`, fixed-shape envelope. |
| `POST /api/vault/entries/batch` | n/a | Signed (`import-entries`), all-or-nothing, at most 50 entries, limits apply. |
| `POST /api/vault/entries` | Any session | Signed (`create-entry`). |
| `PUT /api/vault/entries/:id` | Any session | Signed (`update-entry`), revision-bound. |
| `DELETE /api/vault/entries/:id` | Any session | Signed (`delete-entry`), revision-bound. |
| `POST /api/vault/challenges` | n/a | Session only; reveals nothing, capped. |
| `GET` endpoints | Session | Unchanged; read access to ciphertext remains. |

UI restrictions are not security: every protection above is enforced by the server, and the tests
call the API directly with a stolen session.

## Tests

* `tests/write-auth.test.ts` (PostgreSQL): the attacker scenarios in the table above, replay,
  tampering with each signed field, stale revisions, challenge expiry/ownership/exhaustion, key
  database invariants (immutable keys, mandatory keys). `tests/recovery-import-api.test.ts` (PostgreSQL):
  the same attacker for recovery envelopes and bulk import, concurrency and all-or-nothing.
  `tests/db-roles.test.ts`: the whole API under the restricted application role.
* `tests/crypto/writeauth.test.ts`: message encoding, signatures, sealing.
* `tests/e2e/app-biometrics.e2e.ts` ("Telegram account takeover"): a second device with the stolen
  session and its own biometrics cannot unlock, guess, enroll or write; unsigned `PUT`/`DELETE`
  return `403` with the data intact.
* `tests/e2e/app-security.e2e.ts`: a stolen session cannot write while the app can.
* `tests/e2e/app-recovery-backup.e2e.ts`: recovery and backup flows, including that the recovery key
  and backup password never appear in requests, URLs, logs or web storage.
* The existing UI suites run against a server that requires signed writes, so every create, update,
  delete and password change in them is a signed write.

## Content Security Policy and headers

The server sends these with every response (`src/server/security/headers.ts`). The production
build was tested under the enforced policy in Chromium, Firefox and WebKit
(`tests/e2e/csp.e2e.ts`: no violations while creating a vault, adding and unlocking records, and a
test that proves the policy blocks inline scripts and foreign origins).

```
default-src 'none'
script-src 'self' https://telegram.org 'wasm-unsafe-eval'
style-src 'self'
img-src 'self' data:
font-src 'self'
connect-src 'self'
worker-src 'self'
object-src 'none'
base-uri 'none'
form-action 'self'
frame-ancestors https://web.telegram.org https://webk.telegram.org https://webz.telegram.org
upgrade-insecure-requests          (only with COOKIE_SECURE, i.e. HTTPS deployments)
```

* No `unsafe-inline` and no `unsafe-eval`. `wasm-unsafe-eval` is needed by libsodium's WebAssembly
  (Argon2id) and allows WebAssembly compilation only. The crypto worker is a hashed same-origin file.
* No inline styles were needed: Svelte, Bits UI and svelte-sonner work through the CSSOM, which CSP
  does not restrict. `data:` images are allowed for small inline icons.
* `frame-ancestors` lists Telegram Web's origins instead of `'none'`, because Telegram Web embeds
  Mini Apps in an iframe. `X-Frame-Options` is deliberately not sent (it cannot express an
  allowlist). Native Telegram clients use a WebView and are unaffected. The exact set of Telegram
  Web origins is from current knowledge and must be re-checked against real Telegram Web.
* Also sent: `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Permissions-Policy`
  (camera, microphone, geolocation, USB and similar off; clipboard write allowed),
  `Cross-Origin-Resource-Policy: same-origin`. `Cache-Control: no-store` on `/api`; hashed assets
  are `immutable`, `index.html` is `no-cache`.
* `Strict-Transport-Security` is sent only when `COOKIE_SECURE` is on **and** the request was HTTPS
  (or `X-Forwarded-Proto: https` behind `TRUST_PROXY`), never on plain HTTP.
* The Vite dev server does not send this policy; development is not covered. Behind your own
  reverse proxy, do not strip or override these headers.
* Remaining trust: the official Telegram SDK (`https://telegram.org/js/telegram-web-app.js`, not
  versioned, no SRI possible) runs with full page privileges, and so does whoever delivers the
  frontend. A compromise of either defeats every client-side guarantee.

## Telegram Web and the session cookie

The session is an `HttpOnly; SameSite=Lax` cookie. Inside Telegram Web the Mini App runs in a
cross-site iframe, where a `Lax` cookie is not attached to requests, and browsers increasingly
block or partition third-party cookies. Options considered:

* `SameSite=None; Secure` (optionally `Partitioned`) may make the cookie work in some browsers, but
  browsers that block third-party cookies outright would still refuse it, and `None` gives up the
  SameSite CSRF defence, leaving the Origin check and JSON-only bodies.
* A non-cookie bearer token held in memory (re-issued from `initData` at every launch, never
  persisted) avoids cookies, but is readable by any XSS and needs explicit revocation on logout and
  account switch.
* Neither can be validated here: only synthetic fixtures exist, no real Telegram Web and no
  per-browser third-party-cookie matrix.

**Decision: not changed.** The cookie stays `SameSite=Lax`. In an iframe without cookies, sign-in
fails closed (the user sees "can't sign in") and nothing is exposed. Telegram Web is therefore an
unsupported scenario until it can be tested for real. Telegram's native clients use a WebView in
which a first-party cookie works (not verified on real devices either).

## Verification status

Covered by automated tests: signed writes, challenges, database invariants, recovery and import
authorisation, CSP and headers, the biometric flows (against a synthetic Telegram host). Not verified:
real devices (see `biometrics.md`), real Telegram Web, an independent security review, load or abuse
behaviour.
