import { CryptoError, type Bytes } from './errors'

// getRandomValues rejects requests above 65536 bytes.
const MAX_CHUNK = 65536

/** Cryptographically secure random bytes from the platform CSPRNG (Web Crypto). */
export function randomBytes(length: number): Bytes {
  if (!Number.isSafeInteger(length) || length < 0) {
    throw new CryptoError('invalid_argument', 'length must be a non-negative integer')
  }
  const out = new Uint8Array(length)
  for (let offset = 0; offset < length; offset += MAX_CHUNK) {
    crypto.getRandomValues(out.subarray(offset, Math.min(offset + MAX_CHUNK, length)))
  }
  return out
}

/** Fresh 128-bit salt for Argon2id. */
export function generateSalt(): Bytes {
  return randomBytes(16)
}

/** Fresh 96-bit AES-GCM nonce. Call once per encryption; never cache or reuse. */
export function generateNonce(): Bytes {
  return randomBytes(12)
}

/** Uniform random 32-bit unsigned integer. */
export function randomUint32(): number {
  return crypto.getRandomValues(new Uint32Array(1))[0]!
}
