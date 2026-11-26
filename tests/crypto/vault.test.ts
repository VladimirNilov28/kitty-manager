import { describe, expect, test } from 'bun:test'
import {
  CryptoError,
  type CryptoErrorCode,
  DEFAULT_KDF_PARAMS,
  KDF_LIMITS,
  changeMasterPassword,
  createVault,
  decryptRecord,
  encryptRecord,
  unlockVault,
  validateKdfParams,
} from '../../src/crypto'
import { fromBase64Url, toBase64Url } from '../../src/crypto/encoding'
import { bytesOf, flipBit, setByte, setUint32, TEST_LIMITS, TEST_OPTIONS, TEST_PARAMS } from './helpers'

const VAULT = '3f2b8c1e-0000-4000-8000-000000000001'
const ctx = { vaultId: VAULT, recordId: 'record-1' }
const text = (b: Uint8Array) => new TextDecoder().decode(b)

async function rejectsWith(promise: Promise<unknown>, code: CryptoErrorCode) {
  const err = await promise.then(
    () => undefined,
    (e: unknown) => e,
  )
  expect(err).toBeInstanceOf(CryptoError)
  expect((err as CryptoError).code).toBe(code)
}

describe('records', () => {
  test('encrypt/decrypt round trip, including empty and binary payloads', async () => {
    const { key } = await createVault('pw-1', VAULT, TEST_OPTIONS)
    for (const plain of [bytesOf('hello'), new Uint8Array(0), crypto.getRandomValues(new Uint8Array(5000))]) {
      expect(await decryptRecord(key, ctx, await encryptRecord(key, ctx, plain))).toEqual(plain)
    }
  })

  test('every encryption uses a fresh nonce and produces different ciphertext', async () => {
    const { key } = await createVault('pw-1', VAULT, TEST_OPTIONS)
    const nonces = new Set<string>()
    const envelopes = new Set<string>()
    for (let i = 0; i < 500; i++) {
      const envelope = await encryptRecord(key, ctx, bytesOf('same plaintext'))
      envelopes.add(envelope)
      nonces.add(toBase64Url(fromBase64Url(envelope, 1 << 21).slice(2, 14)))
    }
    expect(nonces.size).toBe(500)
    expect(envelopes.size).toBe(500)
  })

  test('envelope has the documented layout', async () => {
    const { key } = await createVault('pw-1', VAULT, TEST_OPTIONS)
    const bytes = fromBase64Url(await encryptRecord(key, ctx, bytesOf('abc')), 1 << 21)
    expect(bytes[0]).toBe(1) // version
    expect(bytes[1]).toBe(1) // AES-256-GCM
    expect(bytes.length).toBe(2 + 12 + 3 + 16)
  })

  test('any modified byte (version, nonce, ciphertext, tag) is rejected', async () => {
    const { key } = await createVault('pw-1', VAULT, TEST_OPTIONS)
    const envelope = await encryptRecord(key, ctx, bytesOf('secret data'))
    const length = fromBase64Url(envelope, 1 << 21).length
    const codes = new Set<string>()
    for (let i = 0; i < length; i++) {
      const err = await decryptRecord(key, ctx, flipBit(envelope, i)).then(
        () => undefined,
        (e: unknown) => e,
      )
      expect(err).toBeInstanceOf(CryptoError)
      codes.add((err as CryptoError).code)
    }
    // Bytes 0-1 are version/cipher ids; every other byte must fail authentication.
    expect([...codes].sort()).toEqual(['decryption_failed', 'unsupported_version'])
  })

  test('modified nonce and tag specifically fail authentication', async () => {
    const { key } = await createVault('pw-1', VAULT, TEST_OPTIONS)
    const envelope = await encryptRecord(key, ctx, bytesOf('secret data'))
    await rejectsWith(decryptRecord(key, ctx, flipBit(envelope, 5)), 'decryption_failed') // nonce
    const last = fromBase64Url(envelope, 1 << 21).length - 1
    await rejectsWith(decryptRecord(key, ctx, flipBit(envelope, last)), 'decryption_failed') // tag
  })

  test('truncated or extended ciphertext is rejected', async () => {
    const { key } = await createVault('pw-1', VAULT, TEST_OPTIONS)
    const bytes = fromBase64Url(await encryptRecord(key, ctx, bytesOf('secret data')), 1 << 21)
    await rejectsWith(decryptRecord(key, ctx, toBase64Url(bytes.slice(0, bytes.length - 1))), 'decryption_failed')
    await rejectsWith(decryptRecord(key, ctx, toBase64Url(new Uint8Array([...bytes, 0]))), 'decryption_failed')
    await rejectsWith(decryptRecord(key, ctx, toBase64Url(bytes.slice(0, 20))), 'invalid_format')
  })

  test('wrong additional data is rejected: vault id, record id, and swapped fields', async () => {
    const { key } = await createVault('pw-1', VAULT, TEST_OPTIONS)
    const envelope = await encryptRecord(key, ctx, bytesOf('secret'))
    await rejectsWith(decryptRecord(key, { ...ctx, vaultId: 'other' }, envelope), 'decryption_failed')
    await rejectsWith(decryptRecord(key, { ...ctx, recordId: 'record-2' }, envelope), 'decryption_failed')
    await rejectsWith(decryptRecord(key, { vaultId: ctx.recordId, recordId: ctx.vaultId }, envelope), 'decryption_failed')
  })

  test('cross-record and cross-vault ciphertext substitution fails', async () => {
    const { key } = await createVault('pw-1', VAULT, TEST_OPTIONS)
    const a = await encryptRecord(key, { vaultId: VAULT, recordId: 'a' }, bytesOf('record A'))
    const b = await encryptRecord(key, { vaultId: VAULT, recordId: 'b' }, bytesOf('record B'))
    // Server swaps the ciphertexts of two records of the same vault.
    await rejectsWith(decryptRecord(key, { vaultId: VAULT, recordId: 'a' }, b), 'decryption_failed')
    await rejectsWith(decryptRecord(key, { vaultId: VAULT, recordId: 'b' }, a), 'decryption_failed')
    // Even under the very same key, a record moved into another vault fails (AAD binds vault).
    await rejectsWith(decryptRecord(key, { vaultId: 'vault-2', recordId: 'a' }, a), 'decryption_failed')
  })

  test('a record envelope is never accepted as a wrapped key', async () => {
    const { key } = await createVault('pw-1', VAULT, TEST_OPTIONS)
    const envelope = await encryptRecord(key, ctx, new Uint8Array(32))
    await rejectsWith(unlockVault('pw-1', VAULT, envelope, { kdfLimits: TEST_LIMITS }), 'invalid_format')
  })

  test('rejects oversized plaintext and invalid ids', async () => {
    const { key } = await createVault('pw-1', VAULT, TEST_OPTIONS)
    await rejectsWith(encryptRecord(key, ctx, new Uint8Array(1024 * 1024 + 1)), 'invalid_argument')
    await rejectsWith(encryptRecord(key, { vaultId: '', recordId: 'r' }, bytesOf('x')), 'invalid_argument')
    await rejectsWith(encryptRecord(key, { vaultId: 'v', recordId: 'x'.repeat(256) }, bytesOf('x')), 'invalid_argument')
  })
})

describe('serialization is strict', () => {
  test('malformed envelopes are rejected', async () => {
    const { key } = await createVault('pw-1', VAULT, TEST_OPTIONS)
    const good = await encryptRecord(key, ctx, bytesOf('x'))
    const bad: unknown[] = [
      '',
      'AAAA',
      good + '=',
      good + '!',
      good.replace(/.$/, '+'),
      `${good} `,
      good.slice(0, -1),
      'x'.repeat(2_000_000),
      123,
      null,
      undefined,
      {},
    ]
    for (const input of bad) {
      const err = await decryptRecord(key, ctx, input as string).then(
        () => undefined,
        (e: unknown) => e,
      )
      expect(err).toBeInstanceOf(CryptoError)
    }
  })

  test('non-canonical base64url (non-zero trailing bits) is rejected', async () => {
    const { key } = await createVault('pw-1', VAULT, TEST_OPTIONS)
    const good = await encryptRecord(key, ctx, bytesOf('x')) // 14+1+16 = 31 bytes -> 42 chars, 4 spare bits
    const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_'
    const last = alphabet[(alphabet.indexOf(good.at(-1)!) + 1) % 64]!
    await rejectsWith(decryptRecord(key, ctx, good.slice(0, -1) + last), 'invalid_format')
  })

  test('unsupported versions and ciphers are rejected, not guessed', async () => {
    const { key, wrappedKey } = await createVault('pw-1', VAULT, TEST_OPTIONS)
    const envelope = await encryptRecord(key, ctx, bytesOf('x'))
    await rejectsWith(decryptRecord(key, ctx, setByte(envelope, 0, 2)), 'unsupported_version')
    await rejectsWith(decryptRecord(key, ctx, setByte(envelope, 1, 2)), 'unsupported_version')
    const opts = { kdfLimits: TEST_LIMITS }
    await rejectsWith(unlockVault('pw-1', VAULT, setByte(wrappedKey, 0, 2), opts), 'unsupported_version')
    await rejectsWith(unlockVault('pw-1', VAULT, setByte(wrappedKey, 1, 2), opts), 'unsupported_version') // KDF id
    await rejectsWith(unlockVault('pw-1', VAULT, setByte(wrappedKey, 2, 0x10), opts), 'unsupported_version') // Argon2 v1.0
    await rejectsWith(unlockVault('pw-1', VAULT, setByte(wrappedKey, 28, 2), opts), 'unsupported_version') // cipher
  })

  test('wrapped key must have the exact length', async () => {
    const { wrappedKey } = await createVault('pw-1', VAULT, TEST_OPTIONS)
    const bytes = fromBase64Url(wrappedKey, 1 << 10)
    expect(bytes.length).toBe(89)
    const opts = { kdfLimits: TEST_LIMITS }
    await rejectsWith(unlockVault('pw-1', VAULT, toBase64Url(bytes.slice(0, 88)), opts), 'invalid_format')
    await rejectsWith(unlockVault('pw-1', VAULT, toBase64Url(new Uint8Array([...bytes, 0])), opts), 'invalid_format')
  })
})

describe('KDF parameters', () => {
  test('defaults satisfy the limits and exceed the OWASP minimum (19 MiB, t=2, p=1)', () => {
    expect(() => validateKdfParams(DEFAULT_KDF_PARAMS)).not.toThrow()
    expect(DEFAULT_KDF_PARAMS.memoryKiB).toBeGreaterThanOrEqual(19 * 1024)
    expect(DEFAULT_KDF_PARAMS.iterations).toBeGreaterThanOrEqual(2)
  })

  test('invalid or excessive parameters are rejected', () => {
    const ok = { memoryKiB: 19456, iterations: 2, parallelism: 1 }
    const bad: unknown[] = [
      null,
      undefined,
      'x',
      {},
      { ...ok, memoryKiB: 19455 }, // below OWASP floor
      { ...ok, memoryKiB: 128 * 1024 + 1 }, // above ceiling
      { ...ok, memoryKiB: 2 ** 32 - 1 },
      { ...ok, iterations: 1 },
      { ...ok, iterations: 7 },
      { ...ok, iterations: 2 ** 32 - 1 },
      { ...ok, parallelism: 0 },
      { ...ok, parallelism: 2 },
      { ...ok, memoryKiB: 19456.5 },
      { ...ok, memoryKiB: '19456' },
      { ...ok, iterations: NaN },
      { ...ok, iterations: Infinity },
    ]
    for (const params of bad) {
      expect(() => validateKdfParams(params)).toThrow(CryptoError)
    }
    expect(() => validateKdfParams(ok)).not.toThrow()
    expect(() => validateKdfParams({ ...ok, memoryKiB: 128 * 1024, iterations: 6 })).not.toThrow()
  })

  test('hostile parameters inside a wrapped key are refused before any derivation', async () => {
    const { wrappedKey } = await createVault('pw-1', VAULT, TEST_OPTIONS)
    // The default (production) limits reject the cheap test parameters themselves ...
    await rejectsWith(unlockVault('pw-1', VAULT, wrappedKey), 'invalid_kdf_params')
    // ... and a server cannot request huge memory or time even with permissive limits.
    const started = performance.now()
    await rejectsWith(unlockVault('pw-1', VAULT, setUint32(wrappedKey, 3, 0xffffffff), { kdfLimits: KDF_LIMITS }), 'invalid_kdf_params')
    await rejectsWith(unlockVault('pw-1', VAULT, setUint32(wrappedKey, 3, 4 * 1024 * 1024), { kdfLimits: TEST_LIMITS }), 'invalid_kdf_params')
    await rejectsWith(unlockVault('pw-1', VAULT, setUint32(wrappedKey, 7, 1000), { kdfLimits: TEST_LIMITS }), 'invalid_kdf_params')
    await rejectsWith(unlockVault('pw-1', VAULT, setByte(wrappedKey, 11, 4), { kdfLimits: TEST_LIMITS }), 'invalid_kdf_params')
    expect(performance.now() - started).toBeLessThan(500)
  })

  test('createVault refuses parameters outside the limits', async () => {
    await rejectsWith(createVault('pw-1', VAULT, { kdfParams: TEST_PARAMS }), 'invalid_kdf_params')
  })

  test('parameters inside the range but altered after wrapping fail authentication', async () => {
    const { wrappedKey } = await createVault('pw-1', VAULT, TEST_OPTIONS)
    // memory 8 KiB -> 9 KiB: still valid, but the header is authenticated (and the KEK differs).
    await rejectsWith(
      unlockVault('pw-1', VAULT, setUint32(wrappedKey, 3, 9), { kdfLimits: TEST_LIMITS }),
      'decryption_failed',
    )
  })
})

describe('key hierarchy', () => {
  test('unlock with the right password; wrong passwords fail closed', async () => {
    const { key, wrappedKey } = await createVault('correct horse', VAULT, TEST_OPTIONS)
    const envelope = await encryptRecord(key, ctx, bytesOf('payload'))
    const unlocked = await unlockVault('correct horse', VAULT, wrappedKey, { kdfLimits: TEST_LIMITS })
    expect(text(await decryptRecord(unlocked, ctx, envelope))).toBe('payload')
    for (const wrong of ['correct horse ', 'Correct horse', 'x', 'correct hors']) {
      await rejectsWith(unlockVault(wrong, VAULT, wrappedKey, { kdfLimits: TEST_LIMITS }), 'decryption_failed')
    }
    await rejectsWith(unlockVault('', VAULT, wrappedKey, { kdfLimits: TEST_LIMITS }), 'invalid_argument')
  })

  test('passwords are NFKC-normalised', async () => {
    const composed = '\u00e9clair' // é
    const decomposed = 'e\u0301clair' // e + combining acute
    const { wrappedKey } = await createVault(composed, VAULT, TEST_OPTIONS)
    await expect(unlockVault(decomposed, VAULT, wrappedKey, { kdfLimits: TEST_LIMITS })).resolves.toBeDefined()
  })

  test('vault keys are non-extractable AES-256-GCM keys', async () => {
    const { key, wrappedKey } = await createVault('pw-1', VAULT, TEST_OPTIONS)
    const unlocked = await unlockVault('pw-1', VAULT, wrappedKey, { kdfLimits: TEST_LIMITS })
    for (const k of [key, unlocked]) {
      expect(k.extractable).toBe(false)
      expect((k.algorithm as { name: string; length: number }).name).toBe('AES-GCM')
      expect((k.algorithm as { name: string; length: number }).length).toBe(256)
      expect([...k.usages].sort()).toEqual(['decrypt', 'encrypt'])
      await expect(crypto.subtle.exportKey('raw', k)).rejects.toThrow()
    }
  })

  test('different users get independent keys, salts and wrapped keys, even with the same password', async () => {
    const alice = await createVault('same password', 'vault-alice', TEST_OPTIONS)
    const bob = await createVault('same password', 'vault-bob', TEST_OPTIONS)
    expect(alice.wrappedKey).not.toBe(bob.wrappedKey)
    const salt = (w: string) => toBase64Url(fromBase64Url(w, 1024).slice(12, 28))
    expect(salt(alice.wrappedKey)).not.toBe(salt(bob.wrappedKey))

    const secret = await encryptRecord(alice.key, { vaultId: 'vault-alice', recordId: 'r' }, bytesOf('alice only'))
    // Bob's key cannot read Alice's record, even if the server lies about the ids.
    await rejectsWith(decryptRecord(bob.key, { vaultId: 'vault-alice', recordId: 'r' }, secret), 'decryption_failed')
    // Alice's wrapped key cannot be unlocked as Bob's vault.
    await rejectsWith(unlockVault('same password', 'vault-bob', alice.wrappedKey, { kdfLimits: TEST_LIMITS }), 'decryption_failed')
  })

  test('creating a vault twice never repeats a wrapped key', async () => {
    const seen = new Set<string>()
    for (let i = 0; i < 5; i++) seen.add((await createVault('pw-1', VAULT, TEST_OPTIONS)).wrappedKey)
    expect(seen.size).toBe(5)
  })

  test('a tampered wrapped key never unlocks', async () => {
    const { wrappedKey } = await createVault('pw-1', VAULT, TEST_OPTIONS)
    for (const index of [12, 28, 30, 41, 60, 88]) {
      // salt, cipher id, nonce, ciphertext, ciphertext, tag
      const err = await unlockVault('pw-1', VAULT, flipBit(wrappedKey, index), { kdfLimits: TEST_LIMITS }).then(
        () => undefined,
        (e: unknown) => e,
      )
      expect(err).toBeInstanceOf(CryptoError)
    }
  })
})

describe('master password rotation', () => {
  test('re-wraps the same DEK: old records stay readable, old password stops working', async () => {
    const { key, wrappedKey } = await createVault('old password', VAULT, TEST_OPTIONS)
    const envelope = await encryptRecord(key, ctx, bytesOf('survives rotation'))

    const rotated = await changeMasterPassword(
      { currentPassword: 'old password', newPassword: 'new password', vaultId: VAULT, wrappedKey },
      TEST_OPTIONS,
    )
    expect(rotated).not.toBe(wrappedKey)

    const unlocked = await unlockVault('new password', VAULT, rotated, { kdfLimits: TEST_LIMITS })
    // The record was NOT re-encrypted, yet the unlocked key (same DEK) still decrypts it.
    expect(text(await decryptRecord(unlocked, ctx, envelope))).toBe('survives rotation')
    await rejectsWith(unlockVault('old password', VAULT, rotated, { kdfLimits: TEST_LIMITS }), 'decryption_failed')
  })

  test('uses a fresh salt and nonce and can raise the KDF cost', async () => {
    const { wrappedKey } = await createVault('old', VAULT, TEST_OPTIONS)
    const rotated = await changeMasterPassword(
      { currentPassword: 'old', newPassword: 'new', vaultId: VAULT, wrappedKey },
      { kdfLimits: TEST_LIMITS, kdfParams: { memoryKiB: 16, iterations: 2, parallelism: 1 } },
    )
    const a = fromBase64Url(wrappedKey, 1024)
    const b = fromBase64Url(rotated, 1024)
    expect(toBase64Url(a.slice(12, 28))).not.toBe(toBase64Url(b.slice(12, 28))) // salt
    expect(toBase64Url(a.slice(29, 41))).not.toBe(toBase64Url(b.slice(29, 41))) // nonce
    expect(new DataView(b.buffer).getUint32(3)).toBe(16)
    expect(new DataView(b.buffer).getUint32(7)).toBe(2)
  })

  test('requires the current password and the right vault', async () => {
    const { wrappedKey } = await createVault('old', VAULT, TEST_OPTIONS)
    await rejectsWith(
      changeMasterPassword({ currentPassword: 'wrong', newPassword: 'new', vaultId: VAULT, wrappedKey }, TEST_OPTIONS),
      'decryption_failed',
    )
    await rejectsWith(
      changeMasterPassword({ currentPassword: 'old', newPassword: 'new', vaultId: 'other', wrappedKey }, TEST_OPTIONS),
      'decryption_failed',
    )
    await rejectsWith(
      changeMasterPassword({ currentPassword: 'old', newPassword: '', vaultId: VAULT, wrappedKey }, TEST_OPTIONS),
      'invalid_argument',
    )
  })
})

describe('production parameters', () => {
  test('create, unlock and rotate with the default Argon2id cost', async () => {
    const started = performance.now()
    const { key, wrappedKey } = await createVault('production password', VAULT)
    const envelope = await encryptRecord(key, ctx, bytesOf('prod'))
    const unlocked = await unlockVault('production password', VAULT, wrappedKey)
    expect(text(await decryptRecord(unlocked, ctx, envelope))).toBe('prod')
    const view = new DataView(fromBase64Url(wrappedKey, 1024).buffer)
    expect(view.getUint32(3)).toBe(65536)
    expect(view.getUint32(7)).toBe(3)
    console.log(`[crypto] 2 Argon2id derivations at default cost + checks: ${(performance.now() - started).toFixed(0)} ms (Bun)`)
  })
})
