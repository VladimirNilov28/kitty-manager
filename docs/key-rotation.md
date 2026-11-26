# Key rotation

## What exists today

| Operation | What changes | What does **not** change |
| --- | --- | --- |
| Master password change | `wrappedKey` (new salt, nonce, KEK) | the DEK, record ciphertext, recovery envelope, biometric envelopes, write key |
| Recovery (with the recovery key) | `wrappedKey` (new password) | same as above |
| Recovery envelope replacement | `recoveryEnvelope` (new independent secret) | the DEK, everything else |
| Biometric re-enrollment | device envelope and Telegram token | the DEK |
| Backup | nothing | n/a |

All of these **re-wrap the same DEK**. Therefore:

* Re-wrapping does not invalidate keys, envelopes or ciphertext someone obtained earlier. Anyone who
  once held the old password and an old copy of the old wrapped key, or the old recovery key and an
  old copy of its envelope, can still derive the DEK and read everything encrypted under it,
  including records written later (they share the DEK).
* Historical ciphertext (old snapshots, old backups under the old DEK) cannot be protected
  retroactively.
* Distinguish: **replacement** (the server's current copy changes), **rotation of a wrapping secret**
  (new password or recovery key) and **DEK rotation** (all ciphertext re-encrypted under a new key).
  Only DEK rotation is cryptographic revocation. The UI says so wherever it matters.

## Why full DEK rotation is not implemented

It is a multi-party, multi-object change: every record, the wrapped key, the recovery envelope, every
device's biometric envelope and the sealed write key depend on the DEK. Doing it safely requires:

1. Unlock, generate DEK' and re-encrypt every record (new nonce, AAD unchanged except for the key).
2. Seal the write key under DEK' (the signing key itself can stay, or be replaced; replacing it needs a
   new registration path, which currently does not exist by design).
3. New wrapped key for the master password, new recovery envelope (new recovery key advised), and
   invalidation of all biometric envelopes (they wrap the old DEK).
4. Apply everything **atomically** on the server in one transaction guarded by a rotation epoch, so a
   device never sees records under DEK' with a wrapper for DEK (or vice versa).
5. Other devices, offline edits and in-flight writes made under DEK must be rejected (epoch check) and
   re-based; interrupted rotations must be resumable or fully rolled back.
6. Old backups stay readable only with their backup password (they hold plaintext, not the DEK), so
   they are unaffected; old database snapshots become undecryptable for new data but remain
   decryptable for old data.

Partial rotation (some records under DEK, some under DEK') would be dangerous and a rotation control
that merely re-wraps would be misleading, so neither exists. The design above fits the current
formats (record envelope version 1, `format_version` columns) by adding a new version rather than
changing existing ones.

## Proposed versioned design (reserved for a dedicated hardening phase)

* Server: `vaults.key_epoch integer` (starts at 1). Every entry stores `key_epoch`. All keyed objects
  (wrapped key, recovery envelope, sealed write key, record envelopes) carry the epoch in their AAD.
* New signed op `rotate-dek` with payload = hash of the full new state (records, wrapped key,
  recovery envelope, sealed write key); one transaction under the vault row lock, compare-and-swap on
  `key_epoch`. Size is bounded by the 2000-record limit; the batch endpoint is the template.
* Clients that see a higher epoch than their unlocked key lock and ask for the master password again;
  biometric envelopes carry the epoch and stop opening.
* Prerequisite for meaningful revocation: manifest/rollback protection (`docs/data-integrity.md`),
  because a malicious server can keep serving the pre-rotation snapshot.

Because there are no production users, the key architecture was kept simple on purpose (single DEK,
immutable write key, one wrapper per purpose) so that this change stays additive.
