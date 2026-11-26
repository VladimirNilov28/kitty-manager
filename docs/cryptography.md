# Cryptography

Status: the client-side cryptographic core (`src/crypto`) is implemented and tested. It is not
yet wired into any UI, API or database table (Phase 3 scope). It runs in the browser; the server
never imports it and never sees plaintext passwords, master passwords or unwrapped keys.

Constraints on `src/crypto`: standard Web Crypto API plus one Argon2id library; no Telegram,
Svelte, Elysia, Bun or Node.js APIs; no custom primitives.

## Key hierarchy

```
master password
   |  NFKC normalise, UTF-8, Argon2id(salt 128 bit, m, t, p=1)
   v
KEK  (256-bit, non-extractable AES-GCM CryptoKey, never stored, never sent)
   |  AES-256-GCM wrap (random 96-bit nonce, AAD binds vault id + KDF header)
   v
DEK  (256-bit, from the platform CSPRNG, one per vault/user)
   |  AES-256-GCM (fresh random 96-bit nonce per record, AAD binds vault id + record id + version)
   v
vault records
```

- The server stores only the wrapped DEK (a public blob with KDF parameters and salt) and record
  envelopes. Every vault gets an independent random DEK and salt, so two users with identical
  master passwords share nothing.
- Changing the master password re-wraps the same DEK under a new KEK; records are untouched.

## Algorithms and parameters

| Item | Choice |
| --- | --- |
| KDF | Argon2id v1.3 (0x13), 32-byte output |
| Default cost | m = 64 MiB, t = 3, p = 1 |
| Accepted range (untrusted input) | m 19 456 KiB - 131 072 KiB, t 2 - 6, p = 1 |
| Salt | 16 random bytes per wrapped key (fresh on creation and on every rotation) |
| AEAD | AES-256-GCM, 96-bit random nonce, 128-bit tag |
| Plaintext limit | 1 MiB per record |
| Password normalisation | NFKC, then UTF-8 |
| Random source | `crypto.getRandomValues` only |

Parameter rationale:
- OWASP's Password Storage Cheat Sheet lists Argon2id with at least 19 MiB, t = 2, p = 1 as the
  minimum configuration. That is the enforced floor: a malicious server cannot make a client
  derive with weaker settings.
- The default 64 MiB / t = 3 is a deliberate step above the minimum (more memory-hardness against
  offline attacks) that still fits a mobile webview. The 128 MiB / t = 6 ceiling stops a hostile
  server from making a client allocate unbounded memory or spin for a long time.
- libsodium's Argon2id has a fixed single lane, so p = 1 is the only accepted value (it is still
  stored in the format for explicitness).
- `memoryKiB * 1024` is passed to libsodium as `memlimit`, `iterations` as `opslimit`.

Measured timings (one derivation, median, headless Playwright on the Windows development machine;
see `tests/e2e/crypto.e2e.ts`):

| Environment | 19 MiB, t=2 | 64 MiB, t=3 (default) | 128 MiB, t=6 (ceiling) |
| --- | --- | --- | --- |
| Chromium 159 | 29 ms | 206 ms | 679 ms |
| Firefox 159 | 37 ms | 178 ms | 912 ms |
| WebKit (Playwright build) | 29 ms | 164 ms | 680 ms |
| Chromium, 4x CPU throttle | 124 ms | 731 ms | 3.6 s |
| Chromium, 6x CPU throttle | 309 ms | 1.5 s | 6.0 s |

These are desktop numbers. CPU throttling is only a rough proxy for a low-end phone: it does not
model memory bandwidth, memory pressure or thermal limits. **Mobile performance and the 64 MiB
allocation have not been tested on real iOS/Android Telegram webviews.** Before shipping, measure
on real devices and lower the default if needed (it must stay at or above the floor).
`crypto_pwhash` is synchronous and blocks its thread, so the UI phase must call it from a Web
Worker.

## Argon2id library selection

| Library | Findings |
| --- | --- |
| `@noble/hashes` (argon2) | Pure JS, tiny. Its own README states Argon2 is *not* covered by the Cure53 audit and says Argon2 "can't be fast in JS", recommending scrypt. Measured 1130 ms vs 167 ms at 64 MiB / t=3 (6.8x slower), which also weakens the defender relative to GPU/ASIC attackers. |
| `hash-wasm` | Fast WASM, supports secret/AD, active. No independent audit that I could find, 2 MB package. |
| `argon2-browser` | Last release 2022, unmaintained. Rejected. |
| `libsodium-wrappers-sumo` 0.8.4 | Official WebAssembly build of libsodium, which uses the Argon2 reference C implementation; maintained (release April 2026); fastest in the benchmark (167 ms vs 192 ms hash-wasm). libsodium is widely reviewed and has been reported as independently audited; I did not verify the scope of that audit or whether it covers the Argon2 code or this WASM build. |

Selected: `libsodium-wrappers-sumo`. Cost: a 534 kB (189 kB gzip) chunk, loaded lazily on the first
key derivation only, and a fixed single lane. The three candidates produced identical output in a
benchmark, and our output matches the independent reference (below). Argon2id is the only thing
the library is used for; AES-GCM, randomness and hashing come from Web Crypto.

## Serialization formats

Both formats are binary, big-endian, and transported as unpadded base64url. Decoding is strict:
exact alphabet, no padding, canonical encoding only (non-zero trailing bits are rejected), size cap
checked before decoding, exact length for wrapped keys, version and algorithm ids checked, KDF
parameters validated before any derivation. Unknown versions are rejected, never guessed.

Record envelope (v1):

```
[0] version 0x01  [1] cipher 0x01 (AES-256-GCM)  [2..13] nonce  [14..] ciphertext || 16-byte tag
```

Wrapped vault key (v1), exactly 89 bytes:

```
[0] version 0x01  [1] KDF 0x01 (Argon2id)  [2] Argon2 version 0x13
[3..6] memory KiB (u32)  [7..10] iterations (u32)  [11] parallelism (u8)
[12..27] salt  [28] cipher 0x01  [29..40] nonce  [41..88] encrypted DEK (32) || tag (16)
```

Authenticated additional data (length-prefixed, so boundaries are unambiguous):

```
record:      version | cipher | 0x01 | u16 len | vaultId | u16 len | recordId
wrapped key: version | cipher | 0x02 | u16 len | vaultId | header bytes [0..40]
```

- A record only decrypts for the exact vault id, record id and format version it was created for.
  Swapping ciphertexts between records, vaults or users fails authentication.
- The purpose byte stops a record envelope from being used as a wrapped key and vice versa.
- The wrapped-key header (KDF parameters, salt, nonce) is authenticated, so tampering with them is
  detected even though they are stored unencrypted.
- Vault and record ids are caller-supplied strings (1-255 UTF-8 bytes). The authenticated user's
  vault id must come from the server's session-derived data, not from the client.

## Nonces

Every encryption draws a fresh 96-bit nonce from the CSPRNG; nonces are never derived, cached or
reused. With random nonces NIST SP 800-38D limits a single key to about 2^32 invocations; a
vault's DEK is far below that for any realistic number of records and edits, but DEK rotation
(below) should be added before supporting heavy automated writes.

## Verification

- Known-answer tests: NIST/McGrew-Viega AES-256-GCM test cases 15 and 16; Argon2id and both
  formats checked against vectors produced by an independent implementation
  (`tests/vectors/generate_vectors.py`: argon2-cffi reference C code, OpenSSL AES-GCM, formats
  re-implemented from this document); AES-GCM also compared with Node.js crypto.
- Behavioural tests (`tests/crypto/*.test.ts`): round trips, wrong password, every byte of an
  envelope flipped, nonce/tag changes, wrong or swapped AAD, cross-record and cross-vault
  substitution, independent users, key wrapping, rotation, strict parsing, unsupported versions,
  invalid/excessive KDF parameters, password generator constraints and uniformity. I checked that
  deliberately breaking the AAD or the parameter validation makes tests fail.
- Browser verification (`bun run test:e2e`, Playwright): the same checks plus the vectors run in
  Chromium, Firefox and WebKit, and the production Vite bundle was exercised in Chromium.
  This covers desktop engines; Telegram's iOS/Android webviews are not covered.

## Key lifecycle

1. Create: generate DEK (CSPRNG), salt, nonce; derive KEK; wrap; return the wrapped blob and a
   non-extractable DEK `CryptoKey`.
2. Unlock: parse and validate the blob, derive the KEK, unwrap (authenticates password, vault id
   and header), import the DEK as non-extractable. The KEK is non-extractable and goes out of
   scope immediately.
3. Use: encrypt/decrypt records with the DEK key object. Hold it in memory only while the vault is
   unlocked; drop the reference on lock, logout or timeout (the UI phase must implement auto-lock).
4. Rotate password: see below.
5. Lock: discard all `CryptoKey` references. Nothing is written to localStorage, sessionStorage,
   IndexedDB or cookies by this module, and nothing is logged.

## Master password rotation

`changeMasterPassword` unwraps the DEK with the current password (so it also proves knowledge of
it), derives a new KEK with a fresh salt and nonce (optionally with higher KDF cost), and wraps the
same DEK. Only the wrapped-key blob changes; the caller must replace it atomically on the server.

Limitation: the DEK does not change. Anyone who obtained the old wrapped key **and** the old
password can still unwrap the DEK and read every record, so rotation does not repair a compromised
password for data an attacker already holds. Full DEK rotation (generate a new DEK, re-encrypt all
records) is intentionally not part of this phase.

## Recovery

There is no server-side recovery, no administrator backdoor, and no Telegram, SMS or email recovery.
An **optional recovery key** (Phase 7, `src/crypto/recovery.ts`, `docs/recovery.md`) wraps the same DEK
a second time: 256-bit CSPRNG secret -> HKDF-SHA-256 (random salt, vault-bound info) -> AES-256-GCM
(purpose byte `0x05`, vault id in the AAD), 78-byte envelope. Without it a forgotten master password
makes the vault permanently unreadable.

## Biometric envelope and write key (Phase 6)

Two additions use the existing AES-256-GCM implementation; the formats above are unchanged.

* Biometric envelope (`src/crypto/biometric.ts`): the same DEK wrapped under a fresh random 256-bit
  secret held in Telegram's biometric token storage. 62 bytes: version, cipher, 96-bit nonce,
  ciphertext+tag. AAD: `version | cipher | 0x03 | lp(vaultId) | lp(telegramId) | lp(deviceId) |
  lp(enrollmentId)`. Nothing is derived from biometrics or identifiers. Details and limits:
  `docs/biometrics.md`.
* Write key (`src/crypto/writeauth.ts`): ECDSA P-256 key pair, private half sealed under the DEK
  (purpose byte `0x04`, AAD includes the vault id), public half registered with the server. Signs a
  canonical message per mutation with a server-issued single-use challenge. Details:
  `docs/account-takeover-protection.md`.
* Recovery envelope (Phase 7): see above and `docs/recovery.md`; the recovery key text form is
  `KRK1-` plus 14 base32 groups with a 16-bit typo checksum (not authentication).
* Backup container (Phase 7, `src/crypto/backup.ts`, `docs/backup-format.md`): Argon2id from a
  user-chosen backup password (fresh 16-byte salt, header cost fields) -> AES-256-GCM, header as AAD.
  It shares no key with the vault. Purpose bytes remain: record 1, key-wrap 2, biometric 3,
  write-key 4, recovery 5; backups use their own `KITTYBKP` header instead of a purpose byte.
* Password rotation re-wraps the DEK only: the write key stays valid, other devices' biometric
  envelopes still open the same DEK, and only this device's enrollment is invalidated.

## Password generator

`generatePassword` uses rejection sampling over 32-bit CSPRNG draws (no modulo bias) and an
unbiased Fisher-Yates shuffle. Every enabled class (lowercase, uppercase, digits, symbols) appears
at least once; length 8-128 (default 20); optional removal of look-alike characters.

## JavaScript memory limitations

- JavaScript strings are immutable and cannot be wiped: the master password string, decrypted
  plaintext strings and any string derived from them stay in memory until garbage collected.
- Raw key material (`Uint8Array`s) is overwritten with zeros after use, but the engine may have
  copied it (JIT, GC compaction), and the libsodium WebAssembly heap receives a copy of the
  password and Argon2 working memory that this module cannot guarantee to scrub.
- `CryptoKey` objects marked non-extractable keep key bytes out of script reach, but any script
  running in the page can still call `encrypt`/`decrypt` with them while the vault is unlocked.
- Zeroization is therefore best-effort and does not defend against an attacker who can read the
  browser process memory or run script in the page.

## Remaining security risks

- The web frontend and its delivery are in the trusted computing base: a compromised server, CDN,
  build or dependency (including `telegram-web-app.js`) can ship JavaScript that steals the master
  password. This design does not provide zero-knowledge security against such an attacker.
- A malicious server cannot read records, but it can withhold, delete, reorder or **roll back**
  ciphertexts to earlier valid versions: AAD binds identity, not freshness. No authenticated manifest
  or integrity chain exists yet (`docs/data-integrity.md`).
- A server-held wrapped key allows unlimited offline guessing; security rests on master password
  strength and the Argon2id cost. No minimum password policy is enforced by the core.
- No DEK rotation (design only, `docs/key-rotation.md`): re-wrapping, recovery key replacement and
  password changes never revoke previously obtained key material.
- Argon2 timing on real mobile webviews and memory behaviour at 64 MiB are unmeasured.
- Nonce collisions are negligible for random 96-bit nonces at expected volumes but are not tracked.
- Side channels (timing, cache) in the WebAssembly Argon2 and the browser's AES are out of scope.
