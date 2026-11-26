# Encrypted backup format (`.kittybackup`, version 1)

Status: implemented (Phase 7). Container: `src/crypto/backup.ts`. Logical content:
`src/client/features/backup/payload.ts`. Import planning: `src/client/features/backup/plan.ts`.

A backup is a **logical** export of the user's records, protected by a separate **backup password**.
It is the supported way to move data between deployments, including from-scratch ones. It is not a
database dump and carries no key, id or session of the deployment it came from.

## Container

```
password --Argon2id(salt, memory, iterations, p=1)--> 32-byte key --AES-256-GCM(nonce, AAD = header)--> ciphertext || tag

file = header (48 bytes) || ciphertext || 16-byte tag

header:
  [0..7]    "KITTYBKP"
  [8]       format version = 1
  [9]       KDF id = 1 (Argon2id, version 0x13)
  [10]      cipher id = 1 (AES-256-GCM)
  [11..14]  memory cost in KiB (u32, big endian)
  [15..18]  iterations (u32)
  [19]      parallelism (u8, must be 1)
  [20..35]  salt (16 random bytes, fresh per backup)
  [36..47]  nonce (12 random bytes, fresh per backup)
```

* The whole header is the AAD, so changing any header byte (including the KDF cost) fails
  authentication. Format, version and KDF are validated **before** any key derivation.
* Creation parameters: Argon2id 64 MiB, t = 3, p = 1 (same as new vaults). Accepted on import: memory
  19 to 128 MiB, iterations 2 to 6, p = 1, so a hostile file cannot make a device allocate gigabytes
  or run for minutes, and cannot downgrade the work factor below the floor.
* Independent keys: only the backup password and the random salt go into the key. No DEK, master
  password KEK, biometric secret or write key is involved, and restoring does not need the original
  vault's recovery envelope.
* Limits: payload 16 MiB (checked on the file size first), 2000 records, field lengths as in the
  vault (title 200, username 200, password 1024, URL 2048, notes 10 000 characters).
* Extension `.kittybackup`. The app proposes `kitty-backup-YYYY-MM-DD.kittybackup`: the date only, no
  user, vault or record information.

### Unavoidable plaintext

Magic, version, KDF identifiers and cost, salt, nonce and the **approximate size** of the file. The
size reveals roughly how much data the vault holds. Encryption does not hide it. Nothing else is
readable without the password: no titles, usernames, passwords, URLs, notes, counts or timestamps.

## Payload (inside the encryption)

```json
{ "format": "kitty-manager-backup", "v": 1, "createdAt": "<ISO 8601>",
  "records": [ { "title": "", "username": "", "password": "", "url": "", "notes": "" } ] }
```

Exactly these keys; the parser is strict (unknown or missing keys, wrong types, too long, empty
title, too many records, invalid UTF-8, an unknown `v` all reject the **whole** file). `createdAt` is
inside the authenticated part. Strings stay inert text: nothing is evaluated, nothing is rendered as
HTML. Not exported: vault id, record ids, revisions, DEK, wrapped keys, write keys, biometric or
recovery data, sessions, Telegram ids.

## Creating

From an unlocked vault with all records decrypted: a worker op (`backupSeal`) runs Argon2id and
AES-GCM; the UI then **verifies** the result by opening it again with the same password and comparing
the payload, before saying "created". The user downloads the file explicitly (Blob URL, local only).
Passwords are cleared after use; no plaintext file is ever written; nothing goes to the server or to
Telegram.

## Restoring

1. The user picks a file (size checked before reading) and types the password.
2. The worker (`backupOpen`) validates the header, derives, authenticates and decrypts. Wrong password
   and any modification are indistinguishable by design; a non-backup file gives "not a supported
   backup".
3. The payload is parsed strictly (above). Nothing is trusted because it decrypted.
4. **Preview** against the current vault: new / identical (skipped) / similar (same title and
   username, other content; user picks "keep both", the default, or "skip") / repeated inside the
   backup (skipped). Nothing is ever overwritten or deleted.
5. On confirmation each record is encrypted under **this** vault's DEK with a new random record id
   (AAD binds vault and record), and sent in signed batches (`POST /api/vault/entries/batch`, op
   `import-entries`, one single-use challenge per batch, at most 50 entries per batch, signature
   over every id and envelope in order). A batch is atomic on the server; the whole import is not.

### Partial failure and retries

A batch either lands entirely or not at all. If the outcome of a request is unknown (network loss),
the client lists the server's entries to see whether the batch's ids exist before doing anything else,
so a retry never creates duplicates; "Retry remaining" then sends only what is missing. The
limit (2000 records per vault), a read-only vault (write-key mismatch) and authorisation failures stop
the import and report exactly how many records were stored. Locking, backgrounding, logout, account
switch or session expiry cancel the import, wipe the decrypted backup, and keep whatever was stored.

## Destination vault

Any vault with independent keys: another deployment, another Telegram account, a brand-new vault. A
new vault needs only a master password (onboarding generates DEK, wrapped key, write key atomically);
then restore. Biometric enrollment, recovery key and master password are **not** restored; set them up
again.

## Telegram Mini App file handling

Implementation: client-side Blob download (`<a download>`) and `<input type="file">`; nothing is
uploaded. Telegram documents (core.telegram.org/bots/webapps, read for this phase) a native
`WebApp.downloadFile({ url, file_name }, callback)` since Bot API 8.0: it takes the **HTTPS URL** of a
file, which Telegram then offers to download, and asks for `Content-Disposition: attachment` and
`Access-Control-Allow-Origin: https://web.telegram.org` on the response. Serving a backup through it
would mean temporarily hosting the (already encrypted) file on the server, with access control, expiry
and deletion: a separate design decision that is **not** implemented. A `blob:` URL is not an HTTPS URL
the Telegram client can fetch on its own (our inference from the documented parameter type, untested).
No documented Mini App API opens a local file picker; the standard `<input type="file">` is used.
Status by evidence:

| Claim | Basis |
| --- | --- |
| Blob download and file picker work in Chromium, Firefox, WebKit | tested (Playwright) |
| Same in the Telegram desktop/iOS/Android WebViews | **not verified**; WebView download and picker behaviour differs per platform and OS version |
| `downloadFile` exists (Bot API 8.0+, HTTPS URL) | documented; deliberately not used |

The UI says plainly that if the download does not start, the backup should be created in a browser or
another Telegram client. A real-device test list is in `docs/disaster-recovery.md`.

## Not claimed

A backup does not prove freshness (it may be old), does not prevent deletion or rollback on the
server, and is only as strong as the backup password (Argon2id slows guessing; it cannot rescue a weak
password). No independent review.
