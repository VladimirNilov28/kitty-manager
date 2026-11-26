import { CryptoError, type Bytes } from './errors'

export const NONCE_LENGTH = 12
export const TAG_LENGTH = 16
export const KEY_LENGTH = 32

function checkNonce(nonce: Uint8Array): void {
  if (nonce.length !== NONCE_LENGTH) {
    throw new CryptoError('invalid_argument', 'nonce must be 96 bits')
  }
}

/**
 * AES-256-GCM encryption with a caller-supplied nonce (output is ciphertext || 128-bit tag).
 * Internal: production callers must obtain the nonce from `generateNonce()` for every call.
 * Exposed to tests so NIST known-answer vectors can run through the production code path.
 */
export async function sealWithNonce(
  key: CryptoKey,
  nonce: Bytes,
  plaintext: Bytes,
  aad: Bytes,
): Promise<Bytes> {
  checkNonce(nonce)
  const sealed = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: nonce, additionalData: aad, tagLength: TAG_LENGTH * 8 },
    key,
    plaintext,
  )
  return new Uint8Array(sealed)
}

/** AES-256-GCM decryption + authentication. Any failure is reported identically (fail closed). */
export async function open(key: CryptoKey, nonce: Bytes, sealed: Bytes, aad: Bytes): Promise<Bytes> {
  checkNonce(nonce)
  if (sealed.length < TAG_LENGTH) throw new CryptoError('invalid_format', 'ciphertext too short')
  try {
    const plain = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: nonce, additionalData: aad, tagLength: TAG_LENGTH * 8 },
      key,
      sealed,
    )
    return new Uint8Array(plain)
  } catch {
    throw new CryptoError('decryption_failed', 'authentication failed')
  }
}

/** Imports 32 raw bytes as a non-extractable AES-256-GCM key. */
export function importAesKey(raw: Bytes): Promise<CryptoKey> {
  if (raw.length !== KEY_LENGTH) throw new CryptoError('invalid_argument', 'key must be 256 bits')
  return crypto.subtle.importKey('raw', raw, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt'])
}
