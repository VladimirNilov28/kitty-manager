# Threat model (initial)

## Assets

Vault contents, master passwords, vault keys, recovery material, Telegram identity binding.

## Trusted computing base

The Telegram client, the frontend bundle, and the infrastructure that builds and serves it
(host, TLS, reverse proxy, CI, dependencies). Compromise of any of these can defeat client-side
encryption. We do not claim zero-knowledge security against a compromised server.

## Threats and mitigations

- Database leak: only ciphertext and wrapped keys are stored; AES-256-GCM and Argon2id (default
  64 MiB, t=3) raise attack cost. Residual: weak master passwords remain brute-forceable offline,
  and the wrapped key gives an attacker unlimited offline guesses.
- Passive server or log observer: the server never receives plaintext secrets; never log request
  bodies, initData, or tokens.
- Malicious or compromised server delivering modified JS: not mitigated by design. Reduce risk
  with pinned dependencies, lockfile review, a small supply chain, deployment integrity, CSP.
- Forged identity: initData HMAC validated server-side (constant-time, WebCrypto) with a
  freshness window (default 300 s, 10 s future skew); the user id is never taken from
  client-supplied fields or `initDataUnsafe`. Implemented and tested with synthetic signed fixtures.
- initData replay: each signature is single use (atomic insert into `auth_replays`, kept until
  it would expire anyway). Residual: an attacker who captures initData within the window
  *before* the legitimate client uses it wins the race; initData is a bearer credential, so
  protect it in transit (TLS) and never log it.
- Session theft: tokens are 256-bit random, delivered in an HttpOnly cookie, stored only as
  SHA-256 in PostgreSQL (a database leak does not yield usable sessions), fixed 24 h lifetime,
  revocable via logout. Residual: no idle timeout, no "revoke all sessions", and a
  compromised frontend/server can still act as the user (see TCB).
- CSRF: SameSite=Lax cookie plus JSON-only POST bodies; no state-changing GET endpoints.
- Brute force / DoS on `/api/auth/telegram`: HMAC verification is cheap and invalid input
  creates no rows; per-IP limits apply (10 logins and 1200 API requests per minute).
- Third-party script: `telegram-web-app.js` is loaded from telegram.org without SRI (it is
  unversioned) and sits inside the TCB; a CSP restricting script sources should be added at
  deployment.
- Cookie delivery inside Telegram Web iframes may fail (third-party cookie context); see
  `docs/architecture.md`.
- Error and log hygiene: auth failures log only a short code; request validation and
  unexpected errors return generic bodies so initData and SQL parameters are not echoed.
- Server-side tampering with stored ciphertext: records are AES-GCM authenticated and bound to
  vault id, record id and version, so modification, cross-record/cross-vault/cross-user
  substitution and wrapped-key header edits are detected (tested). Residual, not mitigated: a
  malicious server can delete, withhold, reorder or roll back to older valid ciphertexts (no
  freshness counters yet).
- Malicious KDF parameters from the server (downgrade or resource exhaustion): parameters are
  validated before derivation against a floor of OWASP's minimum (19 MiB, t=2, p=1) and a ceiling
  of 128 MiB / t=6.
- Password rotation does not rotate the DEK: someone holding both the old wrapped key and old
  password keeps access to existing data. DEK rotation is future work.
- Secrets in browser memory: keys are non-extractable `CryptoKey`s and raw buffers are zeroed, but
  JavaScript cannot guarantee erasure (immutable strings, GC copies, WASM heap); script injection
  while the vault is unlocked can use the keys. See `docs/cryptography.md`.
- Supply chain for crypto: Argon2id comes from `libsodium-wrappers-sumo` (WASM). Pin versions,
  review lockfile changes, and keep the independent test vectors passing.
- Cross-user access (IDOR): every vault query filters by the session-derived owner id; ids from
  the client are never sufficient to address a row, other users' ids are indistinguishable from
  missing ones (identical 404), the vault primary key is per owner so id probing cannot collide,
  composite foreign keys stop an entry from referencing another owner's vault. Cross-user read,
  update, delete, forged-identity and id-reuse tests run against PostgreSQL.
- Lost updates between devices: optimistic concurrency with revisions (409 with the current
  revision). Residual: revisions are server-managed, so a malicious server can still roll back,
  withhold, reorder or delete records undetected; this is not a rollback defence.
- Malformed or hostile payloads: strict schemas (unknown fields rejected, so no plaintext field can
  be smuggled in), canonical encoding, version checks, KDF range check, body and envelope size
  caps, per-vault entry and storage limits enforced under a row lock.
- Abuse and enumeration: in-memory fixed-window rate limits (login by IP, vault by user), generic
  errors, `Cache-Control: no-store`. Residual: limits are per process, weak against distributed
  clients, and `401` floods are not limited; use a reverse proxy/WAF for real protection.
- CSRF on state-changing vault endpoints: SameSite=Lax cookie, JSON-only strict bodies, plus
  `Sec-Fetch-Site`/`Origin` checks on every non-GET `/api` request.
- Server cannot verify ciphertext binding: an envelope stored under the wrong record id is accepted
  and only fails at the client's decryption (tested); clients must treat that as tampering.
- Nonce reuse: unique random nonce per AES-GCM encryption; rotate keys well before nonce limits.
- Stolen unlocked device: auto-lock (default 1 minute of inactivity), lock when the app is
  backgrounded or Telegram deactivates it, manual lock; locking terminates the crypto worker (drops
  the DEK) and clears decrypted state. Optional biometric unlock is device-local and described in `docs/biometrics.md`.
- Secret exposure in the UI: passwords are masked by default and rendered only on request; toasts
  and errors use fixed strings; no secret goes to web storage, URLs, logs or requests (asserted by
  unit and browser tests). Residual: JavaScript cannot guarantee memory zeroization; the
  clipboard keeps copied passwords until replaced and other apps may read it; screenshots, screen
  recording and shoulder surfing are not prevented; a compromised page can use the unlocked key.
- Late async results after lock/account change: every await re-checks a lock epoch and responses
  from a terminated worker are ignored, so stale results cannot repopulate or unlock a vault.
- UI injection: no `{@html}`; stored website values are only opened after re-validation as
  http(s) (javascript:, data:, intent: etc. are refused) and only on an explicit click.
- Third-party code in the client: the Telegram script `telegram-web-app.js` (required) and the UI
  libraries Bits UI, Lucide and svelte-sonner (bundled and version-locked). No analytics, web fonts
  or external favicons are loaded. No Content-Security-Policy is set yet.
- Conflicting edits between devices: the UI shows both versions and requires an explicit choice;
  it prevents accidental lost updates, not rollback by a malicious server.
- Master password rotation: the same DEK is re-wrapped; anyone who obtained the old wrapped key and
  old password can still open it. DEK rotation is future work.
- Lost master password: encrypted recovery mechanism (to be designed); no server-side backdoor.
- Leaks via Telegram chat: secrets are never sent through bot messages.
- Bot token compromise: lets an attacker forge valid initData; keep it in env only, rotate on exposure.

## Telegram account takeover (Phase 6)

Assumption: an attacker has full control of the victim's Telegram account (valid `initData`, API
sessions, access from another device) but not the master password and not the victim's device.
Details, audit and tests: `docs/account-takeover-protection.md`; biometric design: `docs/biometrics.md`.

- Unlock: authentication never unlocks. Needs the master password, or the victim's device with a
  native prompt, the matching Telegram token and the local envelope.
- Destructive writes (wrapped DEK replacement, record create/update/delete, recovery envelope
  replacement, bulk import; the write key itself is immutable and no endpoint can replace it):
  refused without a signature from the vault's write key, which only an unlocked vault can produce;
  single-use challenges stop replay; signatures bind operation, vault, record, revision and payload.
- Offline guessing of the master password remains possible with a downloaded wrapped DEK; Argon2id
  and a strong password are the defence. Hence no PIN fallback.
- Biometric enrollment by the attacker: needs the master password inside the worker.
- Recovery: the recovery key is independent of Telegram, the master password and devices; a session
  can download the recovery envelope (useless without the 256-bit key) but cannot set, replace or
  remove it, and cannot recover or reset anything. `docs/recovery.md`.
- Backup: encrypted on the device under a separate password; the server never sees it or its password;
  import needs the unlocked vault and signed writes. `docs/backup-format.md`.
- Residual: there is no legacy registration path any more (removed in Phase 7), but an attacker
  controlling the account before onboarding can still create a vault the victim cannot open (no way
  to prove first-login ownership); an old recovery key or master password plus an old copy of the
  encrypted key still opens the same DEK because rotation never changes it (`docs/key-rotation.md`);
  a malicious server or database owner can still delete, omit or roll back data
  (`docs/data-integrity.md`); the Telegram SDK and frontend delivery
  are trusted; the SDK logs events (the app redacts the biometric token from those lines) and keeps
  `initData` in `sessionStorage`; Telegram Web (cookie in a third-party iframe) is unsupported.
- CSP and headers: see `docs/account-takeover-protection.md`; they reduce XSS and framing risk but do
  not protect against a compromised frontend source or Telegram script.

## Trust assumptions (validated in Phase 8; `docs/security-review.md`)

Client-side encryption protects stored data from a passive database or log reader. It does **not**
protect against anything that can run code in the unlocked app:

- **Delivered frontend.** Whoever can serve the JavaScript (the server operator, a compromised build,
  a compromised dependency, the Telegram SDK) can capture the master password, recovery key, backup
  password and decrypted records. CSP narrows injection; it does not defend against a malicious
  origin. The Telegram SDK (`https://telegram.org/js/telegram-web-app.js`) is unversioned, cannot use
  SRI and is trusted.
- **Telegram client and operating system.** They see the screen, clipboard and keyboard input and
  hold the biometric token store; a compromised device or client defeats the model.
- **Browser/WebView.** Same-origin isolation, Web Crypto and Web Workers behave as specified.
- **Server and database operator.** Cannot read records, but can delete, omit or roll back data and
  refuse service, and can serve malicious code (above). Signatures and AAD do not give freshness.
- **JavaScript memory.** Zeroisation is best-effort; strings cannot be wiped.

Attacker matrix, in short: Telegram account or stolen session: no decryption, unlock, key change or
write (signed writes), but offline guessing against the downloaded wrapped key, write denial of
service by exhausting challenges, and first-initialisation takeover; database snapshot: ciphertext
only; old master password or old recovery envelope with an old key: still opens the same DEK
(rewrapping is not revocation); malicious backup file: bounded, authenticated, strictly validated,
inert; stolen enrolled device: biometrics plus Telegram token plus local envelope; without the unlock
prompt only the master password works.

## Out of scope for now

Malware on user devices, Telegram platform compromise, physical coercion.
