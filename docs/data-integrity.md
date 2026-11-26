# Data integrity and rollback

What the design guarantees against a malicious or compromised server/database, and what it does not.
Authenticated encryption is **not** freshness.

## Guaranteed (and tested)

| Attack | Protection |
| --- | --- |
| Modify a record's ciphertext | AES-GCM tag: decryption fails; the UI marks the record unreadable |
| Swap ciphertext between records, vaults or users | AAD = vault id + record id (+ version); a swapped envelope fails to decrypt |
| Replace the wrapped key or recovery envelope with another user's | AAD contains the vault id; opening fails |
| Forge or alter a write (record, wrapped key, recovery envelope, import batch) | server requires a signature by the vault's write key over operation, vault, record, revision, payload and a single-use challenge; the key is not obtainable from a session or the database |
| Replay a signed write | challenges are single-use, 120 s, consumed atomically |
| Reuse a stale revision | compare-and-swap on record, wrapped-key and recovery revisions (409) |
| Replace the registered write key | `vaults_protect_keys` trigger: immutable; no endpoint registers or rotates it; a vault cannot exist without it (NOT NULL + length checks) |
| Remove a configured recovery envelope, lower a revision, move a vault between owners | same trigger |
| Modify a backup file | header is AAD, ciphertext is authenticated; any change fails to open |

A malicious server operator can already do **none** of these without being detected at decryption, or
being refused by the vault's own checks in the client (a registered write key that does not match the
key sealed under the DEK makes the client go read-only).

## Not guaranteed

A server (or anyone who can write the database) can still:

* **Roll back**: restore an older, valid snapshot of records, wrapped key or recovery envelope. Every
  old ciphertext was legitimately authenticated, so it decrypts. Revisions are assigned by the server
  and are not authenticated by the client, so they do not detect this.
* **Omit or delete** records, or present an older subset. A missing record cannot be told from a
  never-created one.
* **Replay a record's older version** (same record id, earlier ciphertext) to a client.
* Refuse service or delete everything.

Do not read "encrypted and signed" as protection against these. Portable encrypted backups limit the
damage of loss and deletion (restore into a fresh deployment) but do not prove freshness and cannot
detect rollback.

## What could be done without a new trusted service (not implemented)

1. **Authenticated manifest**: the client signs (or MACs under a DEK-derived key) a manifest of
   `(record id, revision, hash of envelope)` plus a manifest counter, stored with the vault. Detects
   omission and per-record rollback relative to the latest manifest the client has seen.
2. **Device-local checkpoint**: each device remembers the highest manifest counter it saw (in a
   non-secret store) and refuses to go backwards. Detects rollback after the first visit on that
   device; does not help a brand-new device, and a manifest the server controls can be rolled back as a
   whole until a device has seen a newer one.
3. **Append-only, hash-chained history** of signed mutations. Strongest, but a large change; the
   existing signed mutations are a natural base (they already bind op, record, revision and payload).

Each still leaves the new-device and whole-history cases open without an external witness. None is a
proprietary ledger; all would use the existing Web Crypto signature and hash primitives. A dedicated
hardening phase should choose between them. Until then rollback by a malicious server remains a
**known residual risk**.

## Ordering of concurrent changes

Writes are serialised per vault by a row lock. Import batches are single transactions. Recovery and
wrapped-key replacement use their own revisions, so two devices cannot silently overwrite each other.
