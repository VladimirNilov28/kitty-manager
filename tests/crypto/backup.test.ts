import { describe, expect, test } from 'bun:test'
import { NONCE_LENGTH } from '../../src/crypto/aead'
import {
  BACKUP_HEADER_LENGTH,
  BACKUP_MAGIC,
  MAX_BACKUP_FILE_BYTES,
  MAX_BACKUP_PAYLOAD_BYTES,
  openBackup,
  parseBackupHeader,
  sealBackup,
  sealBackupWith,
} from '../../src/crypto/backup'
import { CryptoError } from '../../src/crypto/errors'
import { deriveKek, KDF_LIMITS } from '../../src/crypto/kdf'
import { generateNonce, generateSalt } from '../../src/crypto/random'
import { bytesOf, hex, TEST_LIMITS, TEST_PARAMS } from './helpers'

const PASSWORD = 'a synthetic backup password'
const OPTIONS = { kdfParams: TEST_PARAMS, kdfLimits: TEST_LIMITS }
const payload = bytesOf(JSON.stringify({ format: 'kitty-manager-backup', v: 1, records: [{ title: 'Mailbox', password: 'synthetic-secret-1' }] }))
const code = async (p: Promise<unknown>) => ((await p.then(() => null, (e: unknown) => e)) as CryptoError | null)?.code

async function sealed(): Promise<Uint8Array<ArrayBuffer>> {
  return sealBackup(PASSWORD, payload, OPTIONS)
}

describe('backup container', () => {
  test('round trips and keeps the payload confidential', async () => {
    const file = await sealed()
    expect(hex(await openBackup(PASSWORD, file, { kdfLimits: TEST_LIMITS }))).toBe(hex(payload))
    const text = new TextDecoder('latin1').decode(file)
    for (const secret of ['Mailbox', 'synthetic-secret-1', PASSWORD, 'records', 'title']) expect(text).not.toContain(secret)
    expect(text.startsWith(BACKUP_MAGIC)).toBe(true)
  })

  test('the layout is exactly as documented, verified independently of sealBackup', async () => {
    const file = await sealed()
    const view = new DataView(file.buffer)
    expect(file.length).toBe(BACKUP_HEADER_LENGTH + payload.length + 16)
    expect(new TextDecoder().decode(file.slice(0, 8))).toBe('KITTYBKP')
    expect([file[8], file[9], file[10]]).toEqual([1, 1, 1])
    expect([view.getUint32(11), view.getUint32(15), file[19]]).toEqual([TEST_PARAMS.memoryKiB, TEST_PARAMS.iterations, 1])
    // Decrypt by hand: Argon2id key from the header salt, AES-256-GCM with the header as AAD.
    const salt = file.slice(20, 36)
    const nonce = file.slice(36, 36 + NONCE_LENGTH)
    expect(nonce).toHaveLength(12)
    const key = await deriveKek(PASSWORD, salt, TEST_PARAMS, TEST_LIMITS)
    const plain = new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: nonce, additionalData: file.slice(0, 48), tagLength: 128 }, key, file.slice(48)))
    expect(hex(plain)).toBe(hex(payload))
  })

  test('fresh salt and nonce for every backup, so equal inputs give different files', async () => {
    const [a, b] = [await sealed(), await sealed()]
    expect(hex(a.slice(20, 36))).not.toBe(hex(b.slice(20, 36)))
    expect(hex(a.slice(36, 48))).not.toBe(hex(b.slice(36, 48)))
    expect(hex(a.slice(48))).not.toBe(hex(b.slice(48)))
  })

  test('is deterministic given salt and nonce (so the layout test above is reproducible)', async () => {
    const header = { kdf: TEST_PARAMS, salt: generateSalt(), nonce: generateNonce() }
    expect(hex(await sealBackupWith(PASSWORD, payload, header, TEST_LIMITS))).toBe(hex(await sealBackupWith(PASSWORD, payload, header, TEST_LIMITS)))
  })

  test('a wrong password and any modification are the same failure', async () => {
    const file = await sealed()
    expect(await code(openBackup('wrong password', file, { kdfLimits: TEST_LIMITS }))).toBe('decryption_failed')
    // header metadata (KDF cost fields are authenticated: changing memory/iterations changes the key AND the AAD),
    // salt, nonce, ciphertext and tag: flipping any byte fails
    for (const index of [8, 9, 10, 14, 18, 20, 35, 36, 47, 48, 60, file.length - 1]) {
      const copy = file.slice()
      copy[index] = copy[index]! ^ 0x01
      const failure = await code(openBackup(PASSWORD, copy, { kdfLimits: TEST_LIMITS }))
      expect([index, failure === 'decryption_failed' || failure === 'unsupported_version' || failure === 'invalid_kdf_params' || failure === 'invalid_format']).toEqual([index, true])
    }
    const truncated = file.slice(0, file.length - 1)
    expect(await code(openBackup(PASSWORD, truncated, { kdfLimits: TEST_LIMITS }))).toBe('decryption_failed')
    const appended = new Uint8Array(file.length + 1)
    appended.set(file)
    expect(await code(openBackup(PASSWORD, appended, { kdfLimits: TEST_LIMITS }))).toBe('decryption_failed')
  })

  test('swapping the authenticated header between two backups fails', async () => {
    const [a, b] = [await sealed(), await sealBackup('another password', payload, OPTIONS)]
    const franken = new Uint8Array(a.length)
    franken.set(b.slice(0, 48))
    franken.set(a.slice(48), 48)
    expect(await code(openBackup(PASSWORD, franken, { kdfLimits: TEST_LIMITS }))).toBe('decryption_failed')
  })
})

describe('untrusted input: validated before any key derivation', () => {
  const headerOf = (file: Uint8Array<ArrayBuffer>, edit: (view: DataView, bytes: Uint8Array) => void) => {
    const copy = file.slice()
    edit(new DataView(copy.buffer), copy)
    return copy
  }

  test('format, version and algorithm ids', async () => {
    const file = await sealed()
    expect(() => parseBackupHeader(new Uint8Array(10))).toThrow(CryptoError)
    expect(() => parseBackupHeader('not bytes')).toThrow(CryptoError)
    expect(() => parseBackupHeader(headerOf(file, (_, b) => (b[0] = 0x58)), TEST_LIMITS)).toThrow(/not a Kitty/)
    for (const [index, value] of [[8, 2], [8, 0], [9, 2], [10, 2], [10, 0]] as const) {
      let error: unknown
      try {
        parseBackupHeader(headerOf(file, (_, b) => (b[index] = value)), TEST_LIMITS)
      } catch (e) {
        error = e
      }
      expect([index, (error as CryptoError).code]).toEqual([index, 'unsupported_version'])
    }
  })

  test('KDF cost outside the accepted range is refused without running Argon2id', async () => {
    const file = await sealed()
    const started = performance.now()
    for (const edit of [
      (v: DataView) => v.setUint32(11, 0xffffffff), // 4 TiB of memory
      (v: DataView) => v.setUint32(11, 512 * 1024), // above the 128 MiB ceiling
      (v: DataView) => v.setUint32(11, 1024), // below the floor
      (v: DataView) => v.setUint32(15, 1000), // iterations
      (v: DataView) => v.setUint32(15, 0),
      (_: DataView, b: Uint8Array) => (b[19] = 4), // parallelism
    ]) {
      const bad = headerOf(file, edit)
      expect(await code(openBackup(PASSWORD, bad))).toBe('invalid_kdf_params') // production limits
    }
    expect(performance.now() - started).toBeLessThan(500)
    // Production limits reject the cheap test parameters outright: nobody can downgrade the work factor.
    expect(await code(openBackup(PASSWORD, file))).toBe('invalid_kdf_params')
    expect(KDF_LIMITS.maxMemoryKiB).toBe(128 * 1024)
  })

  test('size limits apply before anything else', async () => {
    expect(await code(openBackup(PASSWORD, new Uint8Array(MAX_BACKUP_FILE_BYTES + 1)))).toBe('invalid_format')
    expect(await code(openBackup(PASSWORD, new Uint8Array(BACKUP_HEADER_LENGTH + 15)))).toBe('invalid_format')
    expect(await code(openBackup(PASSWORD, new Uint8Array(0)))).toBe('invalid_format')
    expect(await code(sealBackup(PASSWORD, new Uint8Array(0), OPTIONS))).toBe('invalid_argument')
    expect(await code(sealBackup(PASSWORD, new Uint8Array(MAX_BACKUP_PAYLOAD_BYTES + 1), OPTIONS))).toBe('invalid_argument')
  })

  test('encryption itself refuses KDF parameters outside the limits', async () => {
    expect(await code(sealBackup(PASSWORD, payload, { kdfParams: { memoryKiB: 8, iterations: 1, parallelism: 1 } }))).toBe('invalid_kdf_params')
    expect(await code(sealBackup(PASSWORD, payload, { kdfParams: { memoryKiB: 1 << 20, iterations: 3, parallelism: 1 }, kdfLimits: TEST_LIMITS }))).toBe('invalid_kdf_params')
  })
})
