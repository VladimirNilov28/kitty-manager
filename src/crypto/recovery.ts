// Recovery key: an optional, independent way to unwrap the DEK when the master password is lost.
//
//   CSPRNG 256-bit recovery secret R (generated on the client, shown once to the user)
//     -> HKDF-SHA-256(salt = random 16 bytes, info = domain | vaultId) -> AES-256-GCM key
//     -> recovery envelope = the same DEK, wrapped again (stored on the server, useless without R)
//
// R is uniformly random, so no password stretching is applied (Argon2id would add nothing to a
// 256-bit secret). R is independent of the master password, its KEK, biometric secrets, backup
// passwords, Telegram ids and device ids. Because the write-authorisation key is sealed under the
// DEK, recovering the DEK also recovers the ability to sign writes (docs/recovery.md).
//
// Envelope (version 1), fixed length 78 bytes, transported as unpadded base64url (104 characters):
//   [0] version 0x01  [1] cipher 0x01 (AES-256-GCM)  [2..17] HKDF salt  [18..29] nonce
//   [30..77] ciphertext of the 32-byte DEK || 128-bit tag
//   AAD = version | cipher | 0x05 | lp(vaultId) | salt
//
// Text form of R (human readable, typo-detecting):
//   "KRK1-" + 14 groups of 4 base32 characters (RFC 4648 alphabet A-Z 2-7), separated by "-".
//   payload = 0x01 | R (32 bytes) | checksum (first 2 bytes of SHA-256(0x01 | R)) = 35 bytes = 56 characters.
// The checksum only detects typing mistakes (a random error slips through with probability 2^-16);
// it provides no authentication. Authenticity comes from the AES-GCM tag of the envelope.

import { KEY_LENGTH, NONCE_LENGTH, TAG_LENGTH, open, sealWithNonce } from './aead'
import { fromBase64Url, toBase64Url } from './encoding'
import { CryptoError, type Bytes } from './errors'
import { CIPHER_AES_256_GCM, FORMAT_VERSION, recoveryAad, recoveryInfo } from './format'
import { SALT_LENGTH } from './kdf'
import { generateNonce, randomBytes } from './random'

export const RECOVERY_SECRET_LENGTH = 32
export const RECOVERY_KEY_PREFIX = 'KRK1'
const HEADER_LENGTH = 2 + SALT_LENGTH + NONCE_LENGTH
export const RECOVERY_ENVELOPE_LENGTH = HEADER_LENGTH + KEY_LENGTH + TAG_LENGTH
const BASE32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'
const PAYLOAD_LENGTH = 1 + RECOVERY_SECRET_LENGTH + 2
const ENCODED_LENGTH = (PAYLOAD_LENGTH * 8) / 5 // 56: 35 bytes encode without padding

/** Fresh independent 256-bit recovery secret (one per enrollment). */
export function generateRecoverySecret(): Bytes {
  return randomBytes(RECOVERY_SECRET_LENGTH)
}

function base32Encode(bytes: Uint8Array): string {
  let out = ''
  let bits = 0
  let value = 0
  for (const byte of bytes) {
    value = (value << 8) | byte
    bits += 8
    while (bits >= 5) {
      out += BASE32[(value >>> (bits - 5)) & 31]
      bits -= 5
    }
    value &= (1 << bits) - 1
  }
  if (bits > 0) out += BASE32[(value << (5 - bits)) & 31]
  return out
}

function base32Decode(text: string): Bytes {
  const out: number[] = []
  let bits = 0
  let value = 0
  for (const char of text) {
    const index = BASE32.indexOf(char)
    if (index === -1) throw new CryptoError('invalid_format', 'malformed recovery key')
    value = (value << 5) | index
    bits += 5
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 255)
      bits -= 8
    }
    value &= (1 << bits) - 1
  }
  if (value !== 0) throw new CryptoError('invalid_format', 'malformed recovery key') // non-canonical trailing bits
  return new Uint8Array(out)
}

async function checksum(version: number, secret: Uint8Array): Promise<Bytes> {
  const input = new Uint8Array(1 + secret.length)
  input[0] = version
  input.set(secret, 1)
  return new Uint8Array(await crypto.subtle.digest('SHA-256', input)).slice(0, 2)
}

/** Formats a recovery secret for the user: `KRK1-XXXX-XXXX-...` (14 groups). */
export async function encodeRecoveryKey(secret: Bytes): Promise<string> {
  if (secret.length !== RECOVERY_SECRET_LENGTH) throw new CryptoError('invalid_argument', 'recovery secret must be 256 bits')
  const payload = new Uint8Array(PAYLOAD_LENGTH)
  payload[0] = FORMAT_VERSION
  payload.set(secret, 1)
  payload.set(await checksum(FORMAT_VERSION, secret), 1 + RECOVERY_SECRET_LENGTH)
  const text = base32Encode(payload)
  return `${RECOVERY_KEY_PREFIX}-${text.match(/.{4}/g)!.join('-')}`
}

/**
 * Parses what a user typed or pasted. Whitespace, hyphens and letter case are ignored. Fails with
 * `invalid_format` (shape), `unsupported_version` (another prefix/version) or `invalid_checksum`
 * (a typing mistake) before anything is derived or sent anywhere.
 */
export async function parseRecoveryKey(input: unknown): Promise<Bytes> {
  if (typeof input !== 'string' || input.length > 256) throw new CryptoError('invalid_format', 'malformed recovery key')
  const text = input.replace(/[\s-]+/g, '').toUpperCase()
  const match = /^KRK([0-9A-Z])(.*)$/.exec(text)
  if (!match) throw new CryptoError('invalid_format', 'malformed recovery key')
  if (match[1] !== String(FORMAT_VERSION)) throw new CryptoError('unsupported_version', 'unsupported recovery key version')
  const body = match[2]!
  if (body.length !== ENCODED_LENGTH) throw new CryptoError('invalid_format', 'malformed recovery key')
  const payload = base32Decode(body)
  if (payload[0] !== FORMAT_VERSION) throw new CryptoError('unsupported_version', 'unsupported recovery key version')
  const secret = payload.slice(1, 1 + RECOVERY_SECRET_LENGTH)
  const expected = await checksum(payload[0], secret)
  if (expected[0] !== payload[33] || expected[1] !== payload[34]) {
    secret.fill(0)
    throw new CryptoError('invalid_checksum', 'recovery key checksum mismatch')
  }
  payload.fill(0)
  return secret
}

async function wrapKey(secret: Bytes, salt: Bytes, vaultId: string): Promise<CryptoKey> {
  if (secret.length !== RECOVERY_SECRET_LENGTH) throw new CryptoError('invalid_argument', 'recovery secret must be 256 bits')
  const base = await crypto.subtle.importKey('raw', secret, 'HKDF', false, ['deriveKey'])
  return crypto.subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt, info: recoveryInfo(vaultId) },
    base,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt'],
  )
}

/** Internal, deterministic: wraps `dek` with a caller-supplied salt and nonce (tests). */
export async function sealRecoveryEnvelope(dek: Bytes, secret: Bytes, vaultId: string, salt: Bytes, nonce: Bytes): Promise<string> {
  if (dek.length !== KEY_LENGTH) throw new CryptoError('invalid_argument', 'DEK must be 256 bits')
  if (salt.length !== SALT_LENGTH) throw new CryptoError('invalid_argument', 'salt must be 128 bits')
  const sealed = await sealWithNonce(await wrapKey(secret, salt, vaultId), nonce, dek, recoveryAad(vaultId, salt))
  const out = new Uint8Array(RECOVERY_ENVELOPE_LENGTH)
  out[0] = FORMAT_VERSION
  out[1] = CIPHER_AES_256_GCM
  out.set(salt, 2)
  out.set(nonce, 2 + SALT_LENGTH)
  out.set(sealed, HEADER_LENGTH)
  return toBase64Url(out)
}

/** Wraps the DEK under a recovery secret with a fresh random salt and nonce. */
export function wrapDekForRecovery(dek: Bytes, secret: Bytes, vaultId: string): Promise<string> {
  return sealRecoveryEnvelope(dek, secret, vaultId, randomBytes(SALT_LENGTH), generateNonce())
}

/** Strict structural parse of an untrusted envelope (also used by the server, which cannot decrypt it). */
export function decodeRecoveryEnvelope(text: unknown): { salt: Bytes; nonce: Bytes; sealed: Bytes } {
  const bytes = fromBase64Url(text, RECOVERY_ENVELOPE_LENGTH)
  if (bytes.length !== RECOVERY_ENVELOPE_LENGTH) throw new CryptoError('invalid_format', 'wrong recovery envelope length')
  if (bytes[0] !== FORMAT_VERSION || bytes[1] !== CIPHER_AES_256_GCM) throw new CryptoError('unsupported_version', 'unsupported recovery envelope')
  return {
    salt: bytes.slice(2, 2 + SALT_LENGTH),
    nonce: bytes.slice(2 + SALT_LENGTH, HEADER_LENGTH),
    sealed: bytes.slice(HEADER_LENGTH),
  }
}

/**
 * Opens a recovery envelope and returns the raw DEK. The caller must zero it after use: it exists
 * so the worker can re-wrap it under a new master password (recovery) and nothing else.
 * Every failure (wrong secret, other vault, tampering) is the same `decryption_failed` error.
 */
export async function unwrapDekForRecovery(secret: Bytes, vaultId: string, envelope: unknown): Promise<Bytes> {
  if (secret.length !== RECOVERY_SECRET_LENGTH) throw new CryptoError('invalid_argument', 'recovery secret must be 256 bits')
  const { salt, nonce, sealed } = decodeRecoveryEnvelope(envelope)
  try {
    return await open(await wrapKey(secret, salt, vaultId), nonce, sealed, recoveryAad(vaultId, salt))
  } catch {
    throw new CryptoError('decryption_failed', 'could not open the recovery envelope')
  }
}
