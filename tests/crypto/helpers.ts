import { fromBase64Url, toBase64Url } from '../../src/crypto/encoding'
import type { KdfLimits, KdfParams } from '../../src/crypto/kdf'

export const hex = (bytes: Uint8Array): string => Buffer.from(bytes).toString('hex')
export const fromHex = (text: string): Uint8Array<ArrayBuffer> => new Uint8Array(Buffer.from(text, 'hex'))

/**
 * Deliberately cheap Argon2id settings so the suite stays fast. They are only usable because
 * tests pass TEST_LIMITS; production code uses KDF_LIMITS, which rejects them (tested).
 */
export const TEST_LIMITS: KdfLimits = {
  minMemoryKiB: 8,
  maxMemoryKiB: 1024,
  minIterations: 1,
  maxIterations: 4,
}
export const TEST_PARAMS: KdfParams = { memoryKiB: 8, iterations: 1, parallelism: 1 }
export const TEST_OPTIONS = { kdfParams: TEST_PARAMS, kdfLimits: TEST_LIMITS }

/** Returns a copy of a base64url blob with one bit flipped at `index`. */
export function flipBit(blob: string, index: number): string {
  const bytes = fromBase64Url(blob, 1 << 21)
  bytes[index] = bytes[index]! ^ 0x01
  return toBase64Url(bytes)
}

/** Returns a copy of a base64url blob with the byte at `index` replaced. */
export function setByte(blob: string, index: number, value: number): string {
  const bytes = fromBase64Url(blob, 1 << 21)
  bytes[index] = value
  return toBase64Url(bytes)
}

export function setUint32(blob: string, index: number, value: number): string {
  const bytes = fromBase64Url(blob, 1 << 21)
  new DataView(bytes.buffer).setUint32(index, value)
  return toBase64Url(bytes)
}

export const bytesOf = (text: string): Uint8Array<ArrayBuffer> => new TextEncoder().encode(text)
