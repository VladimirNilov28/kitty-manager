# Biometric unlock

Status: implemented and tested against a **synthetic** Telegram host. **Not verified on a real
device.** Section "Real-device verification" lists what has to be checked by hand before anyone
relies on it.

Biometrics are a convenience for unlocking on a device that already knows the vault. They never
replace the master password, never authenticate a new device, and never recover anything.

## Telegram authentication is not vault authentication

| Layer | Proves | Gives access to |
| --- | --- | --- |
| Telegram `initData` (HMAC, freshness) | Telegram says this is user N | Creating an API session |
| API session (`kitty_session` cookie) | The request belongs to user N | Ciphertext of user N's vault; signed writes only |
| Master password (Argon2id) | Knowledge of the secret | The DEK, in the crypto worker |
| Biometric envelope + Telegram token | This device, this account, this enrollment, plus a native prompt | The DEK, in the crypto worker |
| Write key signature | Possession of the unlocked vault | Mutations (see `account-takeover-protection.md`) |

A fresh launch, a reload, a new session or a successful Telegram login always starts **locked**.
There is no "remember unlocked vault".

## Key hierarchy

```
master password -> Argon2id -> KEK -> wrapped DEK (server) -> AES-256-GCM records     (unchanged)

CSPRNG 256-bit biometric secret ("token", one per enrollment)
   |-> stored through BiometricManager.updateBiometricToken (Telegram secure storage)
   '-> AES-256-GCM key -> biometric envelope = the same DEK, wrapped again (this device only)
```

* The secret is random. Nothing is derived from biometric measurements, Telegram ids or device ids.
* Every enrollment generates a new secret and a new envelope; re-enrolling invalidates the old one.
* The DEK stays a non-extractable `CryptoKey` inside the crypto worker. Enrollment re-verifies the
  master password **inside the worker**, wraps the DEK there, and returns only the token and the
  envelope. Unlock opens the envelope in the worker; the DEK never reaches the main thread.

### Envelope (version 1, 62 bytes, unpadded base64url = 83 characters)

```
[0] version 0x01  [1] cipher 0x01 (AES-256-GCM)  [2..13] 96-bit random nonce
[14..61] ciphertext of the 32-byte DEK || 128-bit tag
AAD = version | cipher | 0x03 (purpose: biometric) | lp(vaultId) | lp(telegramId) | lp(deviceId) | lp(enrollmentId)
```

`lp` is a 16-bit length prefix, so field boundaries are unambiguous. An envelope opens only for the
exact vault, Telegram account, device id and enrollment it was created for, and only with the token
it was created with. Every failure (wrong token, other account/vault/device/enrollment, tampering,
bad length or version) is the same `decryption_failed` error. See `src/crypto/biometric.ts`
and `tests/crypto/biometric.test.ts`.

## What Telegram documents (and what it does not)

Source: <https://core.telegram.org/bots/webapps#biometricmanager> (Bot API 7.2 and newer), plus the
official SDK file `telegram-web-app.js` read directly.

Documented:

* `BiometricManager`: `init`, `isInited`, `isBiometricAvailable`, `biometricType` (`finger`, `face`,
  `unknown`), `isAccessRequested`, `isAccessGranted`, `isBiometricTokenSaved`, `deviceId`,
  `requestAccess`, `authenticate` (callback receives success and the stored token),
  `updateBiometricToken` (an empty string deletes the token), `openSettings`; events
  `biometricManagerUpdated`, `biometricAuthRequested`, `biometricTokenUpdated`.
* The token is stored by Telegram "securely" on the device; `deviceId` identifies the device.
* From the SDK source: the token must be a string of at most 1024 characters (ours has 43); methods
  throw when called before `init`, without granted access, or while an access request is open.

**Not documented, and therefore not assumed:**

* Per-platform support (iOS, Android, desktop, Telegram Web). The app feature-detects
  (`BiometricManager` present, Bot API 7.2+, `isBiometricAvailable`) and shows "not supported" otherwise.
* Whether the OS passcode can be used instead of biometrics, and whether the app can tell Face ID
  from a fallback. A success callback is **not** treated as proof of a particular mechanism, so the UI
  uses the least specific accurate label (`Face ID`/`Touch ID` on Apple platforms where Telegram
  reports `face`/`finger`, `Face unlock`/`Fingerprint` elsewhere, `Biometric unlock` for `unknown`).
* What happens to the token when the OS biometric enrollment changes, or when permission is
  revoked. The app treats a missing token or revoked access as "not enrolled" and fails closed.
* Whether the token slot is per Telegram account. It is assumed to be **one slot per bot per
  device, shared by every Telegram account on that device** (the conservative reading). Enrollment
  therefore refuses to overwrite a token this account did not create unless the user confirms, and
  the account binding lives in the envelope, not in Telegram.
* The meaning and stability of `deviceId` across reinstalls or backup restores. It is bound into the
  envelope; if it changes, the enrollment is reported invalid and the password is required.

DeviceStorage and SecureStorage (Bot API 9.0, read in the same documentation) were evaluated and
**not** used for the secret. DeviceStorage is plain local storage. SecureStorage is Keychain (iOS) or
Keystore (Android) backed and encrypted at rest, but the documentation describes no biometric or
user-presence gate: the Mini App can read a value back with `getItem` at any time, including a
compromised page. That is no better than the biometric envelope sitting in the browser, so it cannot be
the second factor. Only `BiometricManager.authenticate` ties retrieval of the secret to a native
prompt. (SecureStorage could hold non-secret enrollment metadata in future; that would not change
the guarantees.)

## Enrollment protocol

Preconditions: authenticated session, existing vault, unlocked, `BiometricManager` available and
access granted (requested if needed), and a working local store.

1. User opens Settings and chooses "Enable", reads the consent text, enters the master password.
2. Worker verifies the password against the wrapped DEK (Argon2id). Wrong password: stop. No native
   prompt, nothing written.
3. Worker generates the 256-bit secret and the enrollment id and wraps the DEK. It returns the
   token and the envelope.
4. Native biometric confirmation (`authenticate`). Cancel: stop, nothing written.
5. A `pending` record `{ v, state, telegramId, vaultId, deviceId, enrollmentId, envelope }` is stored.
6. `updateBiometricToken(token)`. Failure: remove the record (and the token if it was empty before).
7. The record is promoted to `active` and read back; the token slot is checked. Any mismatch removes
   both and reports failure.

At every `await` the vault generation and signed-in account are re-checked; if the vault was locked,
the user signed out or switched account, the attempt is rolled back. A `pending` record never
unlocks. If the app dies between steps 5 and 7 the leftover record is `pending`, so it is unusable
and the UI shows "needs attention".

## Unlock protocol

1. The unlock screen shows "Unlock with Face ID" only when status is `enrolled`: capability and
   permission present, an `active` record for this Telegram id, vault id and device id, and a token
   present in Telegram.
2. The user taps it (never automatic). `authenticate` shows the native prompt.
3. The token is handed straight to the worker together with the envelope and context. The worker
   decodes it strictly (exactly 32 bytes), opens the envelope and imports the DEK as non-extractable.
4. Only then does the vault become unlocked. A `true` from the native prompt with no token, or with
   a token that does not open the envelope, leaves the vault locked and marks the enrollment invalid
   for this session. The master password form is always one tap away.

## Locking and the native prompt

* Defaults: auto-lock after **1 minute** of inactivity; lock when the app is backgrounded. Stored
  preferences are versioned: an unversioned stored `5 minutes` (the old default, indistinguishable
  from a choice) is migrated to 1 minute; deliberate choices of 15 or 30 minutes and an explicit
  version-2 choice of 5 are kept.
* Manual lock, sign out, account switch, session expiry and password change lock immediately and
  terminate the worker.
* Every lock bumps a lifecycle generation. A biometric result, worker reply or API response that
  belongs to an older generation is discarded, and its token dropped.
* **No exception is made for the native prompt.** Backgrounding while the prompt is open invalidates
  the pending attempt even though the vault is already locked, so a prompt that completes in the
  background cannot unlock. If a real platform deactivates the Mini App every time the prompt opens,
  unlock would fail closed and need a retry. That is the intended failure mode; whether any
  platform does this is a real-device check. A narrowly scoped exception should only be added after
  observing it, and must never cover an unlocked vault.

## Storage and isolation

* Browser storage keeps one record per Telegram account under `kitty.bio.v1.<telegramId>`, containing
  only non-secret metadata and the envelope (useless without the token). The key includes the Telegram
  id because an origin's storage is not account isolation; the same ids are bound into the AAD, so a
  record copied between accounts or vaults cannot open.
* The token exists only in Telegram's storage and, for the duration of one call, in a local
  variable on the main thread. JavaScript gives no way to wipe strings, so this is minimised, not
  eliminated.
* Telegram's SDK writes every event it sends and receives to `console.log`, including the token.
  The app redacts the `token` field of exactly those lines (`redactTelegramSdkLogs`); the SDK still
  holds the string in its own memory. The SDK also keeps `initParams` (including `initData`) in
  `sessionStorage`. Both are part of the trust placed in Telegram's script.
* Nothing biometric is sent to the server: no token, no envelope, no device id, no biometric result.
* Other devices are independent: each has its own token, envelope and enrollment id. There is no
  synchronisation. Disabling on one device does not affect another, and cannot remove it.

## Disabling, replacing, rotating

* **Turn off**: the local record is deleted first (the unlock path closes immediately), then
  `updateBiometricToken('')` is requested. The result of both steps is reported. If the token could
  not be deleted, it is useless without the envelope.
* **Replace** (re-enroll): requires the master password again; new secret, new envelope.
* **Master password change**: this device's enrollment is turned off and must be re-created. Note
  that the password change re-wraps the same DEK; other devices' envelopes still open that DEK.
  Local invalidation does not revoke other devices or already-extracted keys.
* **Permission revoked / token deleted / device id changed**: status becomes denied or invalid; the
  password works.

## Why there is no PIN

A short PIN must not protect anything the server can hand out. The wrapped DEK is downloadable by
anyone with a Telegram session, so a numeric PIN guarding a second envelope would let an attacker
with a stolen Telegram account guess it offline in seconds, bypassing every server rate limit.
A local PIN is only acceptable if combined with a high-entropy device-bound secret **and**
hardware- or OS-enforced attempt limits. Telegram's API offers neither (no attempt counter, no
documented hardware backing for tokens), and JavaScript counters in localStorage or IndexedDB are
trivially reset. So no PIN is implemented. The strong master password, Argon2id-derived as before,
remains the only fallback and the only way to enroll a new device. No Telegram-based reset exists.

## Telegram Web and other clients

Biometrics are expected to be unavailable in Telegram Web and some desktop builds; the app then
shows "Not supported here" and keeps the password flow. This is unrelated to the cookie issue below.

## Tests and their limits

* `tests/crypto/biometric.test.ts`: envelope round trip, independence of enrollments, wrong key,
  modified nonce/ciphertext/tag, bad length/version, cross-account/vault/device/enrollment, binding.
* `tests/client/biometric.test.ts`: enrollment record parsing and isolation, fail-closed storage,
  `BiometricService` against a fake SDK (unsupported, timeouts, throwing SDK, empty token), log redaction.
* `tests/e2e/app-biometrics.e2e.ts` (Chromium, Firefox, WebKit, mobile projects): the real, unmodified
  Telegram SDK runs against `tests/e2e/telegram-host.ts`, a synthetic implementation of Telegram's
  native `web_app_biometry_*` events. Covers capability states, permission denial and revocation,
  enrollment (wrong password, cancel, token failure, lock during enrollment), unlock, wrong token,
  late callbacks after backgrounding and account switch, two accounts and two devices, disabling,
  re-enrolling, password rotation, device id change, leakage checks, and a stolen-session scenario.

**These prove the app's protocol handling and cryptographic binding. They do not prove that a real
Face ID or fingerprint prompt works, that Telegram stores the token as hoped, or how a real client
behaves on revocation or OS re-enrollment.**

## Real-device verification (not done)

On an iPhone and an Android phone with a current Telegram, against a deployment with HTTPS:

1. `isBiometricAvailable`, `biometricType` and `deviceId` as expected; unsupported on a device
   without enrolled biometrics.
2. Permission prompt; denial; revoking later in system settings (what `isAccessGranted` reports;
   whether `biometricManagerUpdated` fires).
3. Enrollment; unlock; cancelling the prompt; failing it repeatedly (does it fall back to the OS
   passcode, and does the callback still succeed?).
4. Does the Mini App become inactive/hidden while the prompt is open? (If yes, unlock fails closed;
   decide on a justified exception only then.)
5. Add or remove a fingerprint/face in system settings: is the token deleted or still returned?
6. Two Telegram accounts on one device: one token slot or two? Confirm the replace warning appears.
7. Reinstall Telegram or restore a backup: does `deviceId` change; is the token kept?
8. Desktop and Telegram Web: confirm "not supported" behaviour.
9. Token size and `updateBiometricToken` failure handling.

## Recovery and biometric enrollments (Phase 7)

Recovering with the recovery key (`docs/recovery.md`) and changing the master password both turn off
**this device's** biometric enrollment, which must be created again with the master password.
Neither changes the DEK, so other devices' biometric envelopes keep opening it until they are
removed on those devices; there is no remote revocation. Backups never contain biometric data and a
restore does not enroll anything.
