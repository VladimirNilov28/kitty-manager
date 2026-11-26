// Biometric unlock: a second, independent wrapping of the DEK.
//
//   Telegram biometric authentication -> biometric token (256-bit CSPRNG secret, held in
//   Telegram's secure storage) -> AES-256-GCM key -> separately wrapped DEK (this envelope).
//
// The secret is random; nothing here is derived from biometric measurements, Telegram ids or
// device ids. Those ids are only bound as authenticated additional data, so an envelope opens
// solely for the account, vault, device and enrollment it was created for.
//
// Envelope (version 1), fixed length 62 bytes, transported as unpadded base64url:
//   [0]      format version (0x01)
//   [1]      cipher id (0x01 = AES-256-GCM, 96-bit nonce, 128-bit tag)
//   [2..13]  nonce
//   [14..61] ciphertext (32-byte DEK) || tag (16 bytes)
// The envelope never leaves the device; the server never receives it, the token or the DEK.

import { importAesKey, KEY_LENGTH, NONCE_LENGTH, open, sealWithNonce, TAG_LENGTH } from './aead'
import { fromBase64Url, toBase64Url } from './encoding'
import { CryptoError, type Bytes } from './errors'
import { biometricAad, CIPHER_AES_256_GCM, FORMAT_VERSION, type BiometricContext } from './format'
import { generateNonce, randomBytes } from './random'

export type { BiometricContext } from './format'

const HEADER_LENGTH = 2 + NONCE_LENGTH
export const BIOMETRIC_ENVELOPE_LENGTH = HEADER_LENGTH + KEY_LENGTH + TAG_LENGTH
export const BIOMETRIC_SECRET_LENGTH = 32

/** Fresh independent 256-bit secret for one enrollment. */
export function generateBiometricSecret(): Bytes {
  return randomBytes(BIOMETRIC_SECRET_LENGTH)
}

/** The string stored through BiometricManager.updateBiometricToken (43 base64url characters). */
export function secretToToken(secret: Bytes): string {
  if (secret.length !== BIOMETRIC_SECRET_LENGTH) throw new CryptoError('invalid_argument', 'secret must be 256 bits')
  return toBase64Url(secret)
}

/** Strictly decodes a token returned by Telegram; anything but exactly 32 canonical bytes is rejected. */
export function tokenToSecret(token: unknown): Bytes {
  const bytes = fromBase64Url(token, BIOMETRIC_SECRET_LENGTH)
  if (bytes.length !== BIOMETRIC_SECRET_LENGTH) throw new CryptoError('invalid_format', 'wrong token length')
  return bytes
}

/** Internal, deterministic: wraps `dek` with a caller-supplied nonce (tests). */
export async function sealBiometricEnvelope(dek: Bytes, secret: Bytes, ctx: BiometricContext, nonce: Bytes): Promise<string> {
  if (dek.length !== KEY_LENGTH) throw new CryptoError('invalid_argument', 'DEK must be 256 bits')
  const key = await importAesKey(secret)
  const sealed = await sealWithNonce(key, nonce, dek, biometricAad(ctx))
  const out = new Uint8Array(BIOMETRIC_ENVELOPE_LENGTH)
  out[0] = FORMAT_VERSION
  out[1] = CIPHER_AES_256_GCM
  out.set(nonce, 2)
  out.set(sealed, HEADER_LENGTH)
  return toBase64Url(out)
}

/** Wraps the DEK under the biometric secret with a fresh random nonce. */
export function wrapDekForBiometric(dek: Bytes, secret: Bytes, ctx: BiometricContext): Promise<string> {
  return sealBiometricEnvelope(dek, secret, ctx, generateNonce())
}

/**
 * Opens a biometric envelope and returns the DEK as a non-extractable CryptoKey. Every failure
 * (wrong secret, other account/vault/device/enrollment, tampering) is the same fail-closed error.
 */
export async function unwrapDekForBiometric(secret: Bytes, ctx: BiometricContext, envelope: unknown): Promise<CryptoKey> {
  const bytes = fromBase64Url(envelope, BIOMETRIC_ENVELOPE_LENGTH)
  if (bytes.length !== BIOMETRIC_ENVELOPE_LENGTH) throw new CryptoError('invalid_format', 'wrong envelope length')
  if (bytes[0] !== FORMAT_VERSION || bytes[1] !== CIPHER_AES_256_GCM) {
    throw new CryptoError('unsupported_version', 'unsupported biometric envelope')
  }
  const key = await importAesKey(secret)
  let dek: Bytes
  try {
    dek = await open(key, bytes.slice(2, HEADER_LENGTH), bytes.slice(HEADER_LENGTH), biometricAad(ctx))
  } catch {
    throw new CryptoError('decryption_failed', 'could not unlock with biometrics')
  }
  try {
    return await importAesKey(dek)
  } finally {
    dek.fill(0)
  }
}
