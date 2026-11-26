import { describe, expect, test } from 'bun:test'
import { createVault, decryptRecord, encryptRecord, unwrapDek } from '../../src/crypto'
import { importAesKey } from '../../src/crypto/aead'
import { fromBase64Url, toBase64Url } from '../../src/crypto/encoding'
import { CryptoError } from '../../src/crypto/errors'
import {
  RECOVERY_ENVELOPE_LENGTH,
  decodeRecoveryEnvelope,
  encodeRecoveryKey,
  generateRecoverySecret,
  parseRecoveryKey,
  sealRecoveryEnvelope,
  unwrapDekForRecovery,
  wrapDekForRecovery,
} from '../../src/crypto/recovery'
import { bytesOf, flipBit, hex, setByte, TEST_LIMITS, TEST_OPTIONS } from './helpers'

const VAULT = '11111111-1111-4111-8111-111111111111'
const code = async (p: Promise<unknown>) => ((await p.then(() => null, (e: unknown) => e)) as CryptoError | null)?.code

// Independent vector: computed with Python (hashlib/hmac HKDF-SHA-256, `cryptography` AES-GCM, base32).
const VECTOR = {
  secret: Uint8Array.from({ length: 32 }, (_, i) => i),
  dek: Uint8Array.from({ length: 32 }, (_, i) => 32 + i),
  salt: Uint8Array.from({ length: 16 }, (_, i) => 100 + i),
  nonce: Uint8Array.from({ length: 12 }, (_, i) => 200 + i),
  text: 'KRK1-AEAA-CAQD-AQCQ-MBYI-BEFA-WDAN-BYHR-AEIS-CMKB-KFQX-DAMR-UGY4-DUPB-6SIR',
  envelope: 'AQFkZWZnaGlqa2xtbm9wcXJzyMnKy8zNzs_Q0dLTF_Ov_uzZdbdnbwfwTW_FHFgnTW8WVZ5QSd-JJd1v-xzEgQ95Wwb9yr3Pung-2I8F',
}

describe('recovery key text', () => {
  test('matches the independent vector and round trips', async () => {
    expect(await encodeRecoveryKey(VECTOR.secret)).toBe(VECTOR.text)
    expect(hex(await parseRecoveryKey(VECTOR.text))).toBe(hex(VECTOR.secret))
  })

  test('is 256-bit CSPRNG output, formatted as 14 groups, never repeated', async () => {
    const seen = new Set<string>()
    for (let i = 0; i < 50; i++) {
      const secret = generateRecoverySecret()
      expect(secret).toHaveLength(32)
      const text = await encodeRecoveryKey(secret)
      expect(text).toMatch(/^KRK1(-[A-Z2-7]{4}){14}$/)
      expect(hex(await parseRecoveryKey(text))).toBe(hex(secret))
      seen.add(text)
    }
    expect(seen.size).toBe(50)
  })

  test('forgives case, spaces, hyphens and line breaks, nothing else', async () => {
    const messy = VECTOR.text.toLowerCase().replaceAll('-', ' ') + '\n'
    expect(hex(await parseRecoveryKey(messy))).toBe(hex(VECTOR.secret))
    expect(hex(await parseRecoveryKey(VECTOR.text.replaceAll('-', '')))).toBe(hex(VECTOR.secret))
  })

  test('rejects malformed input with a specific code, before anything is derived', async () => {
    const body = VECTOR.text.replaceAll('-', '').slice(4)
    expect(await code(parseRecoveryKey(''))).toBe('invalid_format')
    expect(await code(parseRecoveryKey(42))).toBe('invalid_format')
    expect(await code(parseRecoveryKey('x'.repeat(300)))).toBe('invalid_format')
    expect(await code(parseRecoveryKey('KRK1' + body.slice(0, -1)))).toBe('invalid_format') // too short
    expect(await code(parseRecoveryKey('KRK1' + body + 'A'))).toBe('invalid_format') // too long
    expect(await code(parseRecoveryKey('KRK1' + body.slice(0, -1) + '1'))).toBe('invalid_format') // not in the alphabet
    expect(await code(parseRecoveryKey('ABCD' + body))).toBe('invalid_format') // wrong prefix
    expect(await code(parseRecoveryKey('KRK2' + body))).toBe('unsupported_version')
    expect(await code(parseRecoveryKey('KRK9' + body))).toBe('unsupported_version')
  })

  test('the checksum catches typing mistakes (and is only a checksum)', async () => {
    const chars = VECTOR.text.replaceAll('-', '').slice(4)
    const codes: Record<string, number> = {}
    for (let i = 0; i < chars.length; i++) {
      const wrong = chars[i] === 'A' ? 'B' : 'A'
      const typo = 'KRK1' + chars.slice(0, i) + wrong + chars.slice(i + 1)
      const result = String(await code(parseRecoveryKey(typo)))
      codes[result] = (codes[result] ?? 0) + 1
    }
    // Every single-character substitution is detected: by the checksum, or (the two characters that
    // carry the version byte) as an unsupported version. None is accepted.
    expect(codes).toEqual({ invalid_checksum: 54, unsupported_version: 2 })
    // Swapping two adjacent characters is detected too.
    expect(await code(parseRecoveryKey('KRK1' + chars.slice(0, 20) + chars[21] + chars[20] + chars.slice(22)))).toBe('invalid_checksum')
  })
})

describe('recovery envelope', () => {
  test('matches the independent vector byte for byte', async () => {
    const envelope = await sealRecoveryEnvelope(VECTOR.dek, VECTOR.secret, VAULT, VECTOR.salt, VECTOR.nonce)
    expect(envelope).toBe(VECTOR.envelope)
    expect(fromBase64Url(envelope, 128)).toHaveLength(RECOVERY_ENVELOPE_LENGTH)
    expect(hex(await unwrapDekForRecovery(VECTOR.secret, VAULT, VECTOR.envelope))).toBe(hex(VECTOR.dek))
  })

  test('wraps the very DEK of the vault, independent of the master password', async () => {
    const { wrappedKey, key } = await createVault('first password', VAULT, TEST_OPTIONS)
    const dek = await unwrapDek('first password', VAULT, wrappedKey, TEST_LIMITS)
    const secret = generateRecoverySecret()
    const envelope = await wrapDekForRecovery(dek, secret, VAULT)
    const ctx = { vaultId: VAULT, recordId: 'r1' }
    const sealed = await encryptRecord(key, ctx, bytesOf('payload'))
    const recovered = await importAesKey(await unwrapDekForRecovery(secret, VAULT, envelope))
    expect(hex(await decryptRecord(recovered, ctx, sealed))).toBe(hex(bytesOf('payload')))
    expect(recovered.extractable).toBe(false)
  })

  test('fresh salt and nonce per envelope; independent secrets per enrollment', async () => {
    const dek = new Uint8Array(32).fill(7)
    const secret = generateRecoverySecret()
    const a = decodeRecoveryEnvelope(await wrapDekForRecovery(dek, secret, VAULT))
    const b = decodeRecoveryEnvelope(await wrapDekForRecovery(dek, secret, VAULT))
    expect(hex(a.salt)).not.toBe(hex(b.salt))
    expect(hex(a.nonce)).not.toBe(hex(b.nonce))
    expect(hex(a.sealed)).not.toBe(hex(b.sealed))
    expect(hex(generateRecoverySecret())).not.toBe(hex(generateRecoverySecret()))
  })

  test('a wrong key, another vault, or any modification fails closed with the same error', async () => {
    const dek = new Uint8Array(32).fill(9)
    const secret = generateRecoverySecret()
    const envelope = await wrapDekForRecovery(dek, secret, VAULT)
    expect(await code(unwrapDekForRecovery(generateRecoverySecret(), VAULT, envelope))).toBe('decryption_failed')
    expect(await code(unwrapDekForRecovery(secret, '22222222-2222-4222-8222-222222222222', envelope))).toBe('decryption_failed') // cross-vault
    // every byte of salt, nonce, ciphertext and tag is authenticated (bit flips at several positions)
    for (const index of [2, 17, 18, 29, 30, 45, 62, 77]) {
      expect([index, await code(unwrapDekForRecovery(secret, VAULT, flipBit(envelope, index)))]).toEqual([index, 'decryption_failed'])
    }
  })

  test('rejects invalid formats and unsupported versions before any key derivation', async () => {
    const secret = generateRecoverySecret()
    const envelope = await wrapDekForRecovery(new Uint8Array(32), secret, VAULT)
    expect(await code(unwrapDekForRecovery(secret, VAULT, setByte(envelope, 0, 2)))).toBe('unsupported_version')
    expect(await code(unwrapDekForRecovery(secret, VAULT, setByte(envelope, 1, 2)))).toBe('unsupported_version')
    expect(await code(unwrapDekForRecovery(secret, VAULT, toBase64Url(new Uint8Array(77))))).toBe('invalid_format')
    expect(await code(unwrapDekForRecovery(secret, VAULT, envelope + 'AAAA'))).toBe('invalid_format')
    expect(await code(unwrapDekForRecovery(secret, VAULT, 'not base64!'))).toBe('invalid_format')
    expect(await code(unwrapDekForRecovery(secret, VAULT, null))).toBe('invalid_format')
    expect(await code(unwrapDekForRecovery(new Uint8Array(31), VAULT, envelope))).toBe('invalid_argument')
  })

  test('is domain separated from the biometric and master-password envelopes', async () => {
    // Same 32-byte secret used as a biometric token cannot open a recovery envelope, and vice versa.
    const { unwrapDekForBiometric, wrapDekForBiometric } = await import('../../src/crypto/biometric')
    const secret = generateRecoverySecret()
    const ctx = { vaultId: VAULT, telegramId: '1', deviceId: 'd', enrollmentId: 'e' }
    const recovery = await wrapDekForRecovery(new Uint8Array(32), secret, VAULT)
    const biometric = await wrapDekForBiometric(new Uint8Array(32), secret, ctx)
    await expect(unwrapDekForBiometric(secret, ctx, recovery)).rejects.toThrow()
    await expect(unwrapDekForRecovery(secret, VAULT, biometric)).rejects.toThrow()
  })
})
