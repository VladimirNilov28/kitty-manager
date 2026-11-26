import { CryptoError, type Bytes } from './errors'

/** Unpadded base64url (RFC 4648 section 5) encoding. */
export function toBase64Url(bytes: Uint8Array): string {
  let binary = ''
  for (let i = 0; i < bytes.length; i += 0x8000) {
    binary += String.fromCharCode(...bytes.subarray(i, i + 0x8000))
  }
  return btoa(binary).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '')
}

/**
 * Strict base64url decoding: alphabet and length are checked, padding is rejected, and the
 * input must be the canonical encoding of the decoded bytes (no non-zero trailing bits).
 * The size cap is enforced before any decoding work.
 */
export function fromBase64Url(text: unknown, maxBytes: number): Bytes {
  if (typeof text !== 'string' || text.length > Math.ceil((maxBytes * 4) / 3)) {
    throw new CryptoError('invalid_format', 'malformed encoding')
  }
  if (!/^[A-Za-z0-9_-]*$/.test(text) || text.length % 4 === 1) {
    throw new CryptoError('invalid_format', 'malformed encoding')
  }
  const base64 = text.replaceAll('-', '+').replaceAll('_', '/') + '='.repeat((4 - (text.length % 4)) % 4)
  const binary = atob(base64)
  const bytes = new Uint8Array(binary.length)
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i)
  if (toBase64Url(bytes) !== text) throw new CryptoError('invalid_format', 'non-canonical encoding')
  return bytes
}
