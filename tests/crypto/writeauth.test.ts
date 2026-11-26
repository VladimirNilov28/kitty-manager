import { describe, expect, test } from 'bun:test'
import { createVault } from '../../src/crypto'
import { toBase64Url } from '../../src/crypto/encoding'
import { flipBit, hex, TEST_OPTIONS } from './helpers'
import {
  WRITE_KEY_SPKI_LENGTH,
  checkWritePublicKey,
  generateWriteKey,
  openWriteKey,
  sealWriteKey,
  signWrite,
  verifyWrite,
  writeMessage,
  type WriteFields,
} from '../../src/crypto/writeauth'

const vaultId = crypto.randomUUID()
const base: WriteFields = {
  op: 'update-entry',
  vaultId,
  recordId: crypto.randomUUID(),
  expectedRevision: 3,
  payload: 'ZW52ZWxvcGU',
  challenge: 'challenge-1',
}

async function setup() {
  const { key: dek } = await createVault('pw', vaultId, TEST_OPTIONS)
  const generated = await generateWriteKey()
  const sealed = await sealWriteKey(dek, vaultId, generated)
  const opened = await openWriteKey(dek, vaultId, sealed)
  return { dek, generated, sealed, opened, publicKey: toBase64Url(generated.spki) }
}

describe('write key', () => {
  test('P-256 SPKI of the expected size; sealed key opens only under the same DEK and vault', async () => {
    const { dek, generated, sealed, opened } = await setup()
    expect(generated.spki.length).toBe(WRITE_KEY_SPKI_LENGTH)
    expect(hex(opened.spki)).toBe(hex(generated.spki))
    expect(opened.signingKey.extractable).toBe(false)
    const { key: otherDek } = await createVault('pw', vaultId, TEST_OPTIONS)
    await expect(openWriteKey(otherDek, vaultId, sealed)).rejects.toThrow()
    await expect(openWriteKey(dek, crypto.randomUUID(), sealed)).rejects.toThrow()
    await expect(openWriteKey(dek, vaultId, flipBit(sealed, 20))).rejects.toThrow()
  })

  test('public key structure check', async () => {
    const { publicKey } = await setup()
    expect(await checkWritePublicKey(publicKey)).toBe(true)
    for (const bad of ['', 'AAAA', publicKey.slice(0, -2), flipBit(publicKey, 30), 7, null]) expect(await checkWritePublicKey(bad)).toBe(false)
  })
})

describe('write signatures', () => {
  test('valid signature verifies', async () => {
    const { opened, publicKey } = await setup()
    const sig = await signWrite(opened.signingKey, base)
    expect(await verifyWrite(publicKey, base, sig)).toBe(true)
  })

  test('every signed field is bound', async () => {
    const { opened, publicKey } = await setup()
    const sig = await signWrite(opened.signingKey, base)
    const variants: Partial<WriteFields>[] = [
      { op: 'delete-entry' },
      { vaultId: crypto.randomUUID() },
      { recordId: crypto.randomUUID() },
      { expectedRevision: 4 },
      { payload: 'b3RoZXI' },
      { challenge: 'challenge-2' },
    ]
    for (const v of variants) expect(await verifyWrite(publicKey, { ...base, ...v }, sig), JSON.stringify(Object.keys(v))).toBe(false)
  })

  test('a signature by another key, or a corrupted or malformed one, is rejected', async () => {
    const a = await setup()
    const b = await setup()
    const sig = await signWrite(a.opened.signingKey, base)
    expect(await verifyWrite(b.publicKey, base, sig)).toBe(false)
    expect(await verifyWrite(a.publicKey, base, flipBit(sig, 5))).toBe(false)
    for (const bad of ['', 'AAAA', sig + 'AA', sig.slice(0, -4), 5, null, undefined]) expect(await verifyWrite(a.publicKey, base, bad)).toBe(false)
    expect(await verifyWrite('garbage', base, sig)).toBe(false)
  })

  test('message encoding is unambiguous across fields', async () => {
    const m1 = await writeMessage({ ...base, vaultId: 'ab', recordId: 'c' })
    const m2 = await writeMessage({ ...base, vaultId: 'a', recordId: 'bc' })
    expect(hex(m1)).not.toBe(hex(m2))
    await expect(writeMessage({ ...base, expectedRevision: -1 })).rejects.toThrow()
    await expect(writeMessage({ ...base, expectedRevision: 1.5 })).rejects.toThrow()
    await expect(writeMessage({ ...base, op: 'drop-tables' as never })).rejects.toThrow()
  })

  test('domain separation: message starts with the versioned domain string', async () => {
    const message = await writeMessage(base)
    const length = (message[0]! << 8) | message[1]!
    expect(new TextDecoder().decode(message.slice(2, 2 + length))).toBe('kitty-manager/write/v1')
  })
})
