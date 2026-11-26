import { describe, expect, test } from 'bun:test'
import { createVault, decryptRecord, encryptRecord, unwrapDek } from '../../src/crypto'
import {
  BIOMETRIC_ENVELOPE_LENGTH,
  generateBiometricSecret,
  secretToToken,
  sealBiometricEnvelope,
  tokenToSecret,
  unwrapDekForBiometric,
  wrapDekForBiometric,
  type BiometricContext,
} from '../../src/crypto/biometric'
import { biometricAad } from '../../src/crypto/format'
import { fromBase64Url } from '../../src/crypto/encoding'
import { bytesOf, flipBit, hex, setByte, TEST_LIMITS, TEST_OPTIONS } from './helpers'

const ctx: BiometricContext = { vaultId: crypto.randomUUID(), telegramId: '777000111', deviceId: 'device-A', enrollmentId: crypto.randomUUID() }
const PASSWORD = 'synthetic master password'

async function fixture(c = ctx) {
  const { wrappedKey, key } = await createVault(PASSWORD, c.vaultId, TEST_OPTIONS)
  const dek = await unwrapDek(PASSWORD, c.vaultId, wrappedKey, TEST_LIMITS)
  const secret = generateBiometricSecret()
  const envelope = await wrapDekForBiometric(dek, secret, c)
  return { key, dek, secret, envelope }
}

/** The unwrapped key must be the same DEK: decrypt a record the original key encrypted. */
async function sameDek(original: CryptoKey, candidate: CryptoKey): Promise<boolean> {
  const probe = { vaultId: ctx.vaultId, recordId: 'probe' }
  const sealed = await encryptRecord(original, probe, bytesOf('probe'))
  try {
    return hex(await decryptRecord(candidate, probe, sealed)) === hex(bytesOf('probe'))
  } catch {
    return false
  }
}

describe('biometric envelope', () => {
  test('round trips and yields the same DEK as a non-extractable key', async () => {
    const { key, secret, envelope } = await fixture()
    expect(fromBase64Url(envelope, 100).length).toBe(BIOMETRIC_ENVELOPE_LENGTH)
    const unwrapped = await unwrapDekForBiometric(secret, ctx, envelope)
    expect(unwrapped.extractable).toBe(false)
    expect(await sameDek(key, unwrapped)).toBe(true)
  })

  test('secret and token: 256-bit, canonical, strictly parsed', () => {
    const secret = generateBiometricSecret()
    expect(secret.length).toBe(32)
    const token = secretToToken(secret)
    expect(token).toHaveLength(43)
    expect(hex(tokenToSecret(token))).toBe(hex(secret))
    for (const bad of ['', 'short', token + 'A', token.slice(0, 42), token.replace(/.$/, '='), 5, null]) {
      expect(() => tokenToSecret(bad)).toThrow()
    }
  })

  test('every enrollment has independent key material and a fresh nonce', async () => {
    const { dek } = await fixture()
    const a = generateBiometricSecret()
    const b = generateBiometricSecret()
    expect(hex(a)).not.toBe(hex(b))
    const e1 = await wrapDekForBiometric(dek, a, ctx)
    const e2 = await wrapDekForBiometric(dek, a, ctx)
    expect(e1).not.toBe(e2) // fresh random nonce each time
    expect(fromBase64Url(e1, 100).slice(2, 14)).not.toEqual(fromBase64Url(e2, 100).slice(2, 14))
  })

  test('a wrong biometric secret never opens the envelope', async () => {
    const { envelope } = await fixture()
    await expect(unwrapDekForBiometric(generateBiometricSecret(), ctx, envelope)).rejects.toMatchObject({ code: 'decryption_failed' })
  })

  test('context mismatch: other user, vault, device or enrollment', async () => {
    const { secret, envelope } = await fixture()
    const others: Partial<BiometricContext>[] = [
      { telegramId: '777000112' },
      { vaultId: crypto.randomUUID() },
      { deviceId: 'device-B' },
      { deviceId: '' },
      { enrollmentId: crypto.randomUUID() },
    ]
    for (const other of others) {
      await expect(unwrapDekForBiometric(secret, { ...ctx, ...other }, envelope), JSON.stringify(Object.keys(other))).rejects.toMatchObject({
        code: 'decryption_failed',
      })
    }
  })

  test('tampering with any byte of the envelope is detected (header, nonce, ciphertext, tag)', async () => {
    const { secret, envelope } = await fixture()
    for (let index = 0; index < BIOMETRIC_ENVELOPE_LENGTH; index++) {
      await expect(unwrapDekForBiometric(secret, ctx, flipBit(envelope, index)), `byte ${index}`).rejects.toThrow()
    }
  })

  test('format errors and unsupported versions are rejected', async () => {
    const { secret, envelope } = await fixture()
    await expect(unwrapDekForBiometric(secret, ctx, setByte(envelope, 0, 2))).rejects.toMatchObject({ code: 'unsupported_version' })
    await expect(unwrapDekForBiometric(secret, ctx, setByte(envelope, 1, 9))).rejects.toMatchObject({ code: 'unsupported_version' })
    for (const bad of ['', 'AAAA', envelope.slice(0, -4), envelope + 'AAAA', 12, undefined]) {
      await expect(unwrapDekForBiometric(secret, ctx, bad)).rejects.toThrow()
    }
  })

  test('purpose separation: a biometric envelope is not valid under another purpose AAD', async () => {
    const { secret, dek } = await fixture()
    const nonce = new Uint8Array(12).fill(7)
    const a = await sealBiometricEnvelope(dek, secret, ctx, nonce)
    const b = await sealBiometricEnvelope(dek, secret, { ...ctx, deviceId: 'x' }, nonce)
    expect(a).not.toBe(b) // same key and nonce, different context: different tag
  })

  test('AAD layout is unambiguous', () => {
    const aad = (c: BiometricContext) => hex(biometricAad(c))
    // moving a byte between adjacent fields must change the AAD
    expect(aad({ ...ctx, telegramId: '12', deviceId: '3' })).not.toBe(aad({ ...ctx, telegramId: '1', deviceId: '23' }))
    expect(aad(ctx).startsWith('010103')).toBe(true) // version | cipher | purpose 3
  })

  test('cross-user substitution: B cannot open A\'s envelope even with A\'s secret and B\'s context', async () => {
    const { secret, envelope } = await fixture()
    const b: BiometricContext = { ...ctx, telegramId: '999' }
    await expect(unwrapDekForBiometric(secret, b, envelope)).rejects.toThrow()
  })
})
