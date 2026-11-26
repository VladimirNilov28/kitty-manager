# Recovery key

Status: implemented (Phase 7). Code: `src/crypto/recovery.ts`, worker ops `recoverySetup` and `recover`,
`src/client/features/recovery/*`, `PUT /api/vault/recovery`.

## What recovery has to restore

A vault is usable only with the DEK **and** the write-authorisation key:

| Material | Where it lives | Recovered by the recovery key? |
| --- | --- | --- |
| DEK (decrypts records) | wrapped by the master-password KEK (`wrappedKey`), by the biometric secret (device only), and now by the recovery key (`recoveryEnvelope`) | yes, it is the payload of the recovery envelope |
| Write key (signs mutations) | private half sealed under the DEK (`sealedWriteKey`), public half registered (`writeKey`) | yes, indirectly: opening it needs only the DEK |
| Vault id, record ids, revisions | server | not needed, never change |
| Master password | the user's head | replaced by a new one |
| Biometric enrollment | one device | no, invalidated (see below) |

Because the write key is sealed under the DEK, a design that only returned the DEK would already
restore write authority; the recovery tests verify this explicitly (a recovered client opens the
sealed key and the result equals the registered public key).

## Cryptography

```
R  = 256 bits from the CSPRNG, generated in the crypto worker, shown once
K  = HKDF-SHA-256(ikm = R, salt = 16 random bytes, info = "kitty-manager/recovery-wrap/v1" | vaultId)
E  = AES-256-GCM(K, fresh 96-bit nonce, DEK, AAD = version | cipher | purpose 5 | vaultId | salt)
```

* No password stretching: R is uniformly random, Argon2id would add nothing to 256 bits.
* Independent of the master password, its KEK, biometric secrets, backup passwords, Telegram id and
  device id. Each enrollment draws a new R.
* Domain separation: HKDF info string, AAD purpose byte 5 (record 1, key-wrap 2, biometric 3,
  write-key 4), vault id in both. A recovery envelope cannot be opened as a biometric or
  master-password envelope and vice versa (tested), nor in another vault.
* Envelope v1: 78 bytes, 104 base64url characters:
  `[0] 0x01 version, [1] 0x01 AES-256-GCM, [2..17] salt, [18..29] nonce, [30..77] ciphertext(32) || tag(16)`.
  Fixed length, so the server validates the shape without decrypting; it stores `recovery_envelope`
  and a `recovery_revision` counter.

### Text form of the key

`KRK1-XXXX-XXXX-...` : prefix `KRK1` (format and version) and 14 groups of 4 base32 characters
(RFC 4648 alphabet, A-Z and 2-7). Payload = `0x01 | R | first 2 bytes of SHA-256(0x01 | R)` = 35 bytes =
56 characters, no padding. Input is forgiving about case, spaces, hyphens and line breaks, and
nothing else. The 16-bit checksum detects typing mistakes (every single-character substitution and
adjacent swap in the tests; a random error slips through with probability 2^-16). **It is not
authentication**: the real check is the AES-GCM tag of the envelope. A key with the wrong prefix,
length or alphabet, or an unknown version, is refused before anything is derived.

## Setup (Settings > Security)

1. Fresh master password verification inside the worker (`recoverySetup` unwraps the DEK from the
   server's current wrapped key; a stolen session or an unlocked phone without the password fails).
2. The worker generates R, builds the envelope and proves it opens to the DEK that is unlocked now.
3. The key is shown once, with Copy and Download (both explicit, never automatic).
4. "I saved it", then the user types the key again. Only a correct re-entry continues.
5. `PUT /api/vault/recovery` with `{ envelope, expectedRevision }`, signed (`set-recovery`) with the
   write key. Only after the server accepted is recovery shown as "Set up".

Interrupted setup is safe by construction: nothing is stored before step 5, so cancelling, locking,
backgrounding, losing the connection or closing the app leaves the previous state (no recovery, or the
previous key) untouched. Locking wipes the dialog state.

The raw key never reaches the server, a URL, a toast, the console, web storage or Telegram. The
recovery-key text file is an intentional, user-initiated exception.

## Recovery (locked screen)

1. Telegram authentication (session) gets the user to the lock screen; it unlocks nothing.
2. The client fetches the vault (including `recoveryEnvelope`), parses the key (shape, version,
   checksum) and the worker opens the envelope with HKDF + AES-GCM. A wrong key, a modified or
   foreign envelope all fail with the same generic error and **change nothing on the server**.
3. The worker opens `sealedWriteKey` with the recovered DEK, checks it matches the registered public
   key (otherwise `invalid_vault`, fail closed), and wraps the DEK under a **new** master password
   (fresh salt, Argon2id).
4. The wrapped-key replacement is a signed write (`replace-wrapped-key`, compare-and-swap on
   `wrappedKeyRevision`). Only if it succeeds is the vault unlocked; any failure resets the worker and
   leaves the server as it was.
5. The biometric enrollment of this device is turned off and must be created again.

Failure handling: incorrect or malformed keys, typos, unsupported versions, corrupted envelopes,
network loss (nothing changed), concurrent changes (409: nothing replaced, state refreshed), session
expiry and locking (the worker is reset; late results are discarded by the epoch check).

## Limits (what this does not do)

* **Other devices.** Recovery re-wraps the same DEK. Other devices' biometric enrollments keep
  working until removed there, because the DEK did not change. There is no remote revocation.
* **Replacing the recovery key** replaces the server's envelope. It cannot erase copies: anyone who
  kept the old key *and* an old copy of the old envelope (for example from a database backup) can
  still obtain the DEK, because the DEK never changed. Only DEK rotation would revoke that
  (`docs/key-rotation.md`). Same for master password rotation.
* **Possession of the key plus the encrypted vault material is enough** to open the vault; the key
  must be stored like the master password. Losing both the master password and the recovery key means
  the data cannot be recovered (the server holds no escrow; there is no administrator recovery, no
  Telegram, SMS or email recovery).
* Stealing a session cannot set, replace or remove the envelope (signed write; the database trigger
  also refuses removing one). It can **download** the envelope (it is part of the vault payload);
  that is useless without a 256-bit key.
* Not audited; the HKDF and AES-GCM usage is standard, nothing here is a new primitive.
