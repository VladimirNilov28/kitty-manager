// Structural validation for encrypted payloads. Everything here works WITHOUT any key: the
// server can check encoding, size, version/algorithm ids and (for wrapped keys) the KDF
// parameter range, but it can never check authenticity, ownership of the ciphertext, the vault
// or record id it was bound to, or that it decrypts. See docs/vault-api.md.

import { CryptoError } from '../../crypto/errors'
import { decodeRecordEnvelope, decodeWrappedKey } from '../../crypto/format'
import { decodeRecoveryEnvelope } from '../../crypto/recovery'
import { MAX_SEALED_WRITE_KEY_BYTES } from '../../crypto/writeauth'

/** Client-generated ids are random UUID v4 in canonical lowercase form (crypto.randomUUID()). */
export const UUID_V4 = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/

export const isUuid = (value: unknown): value is string => typeof value === 'string' && UUID_V4.test(value)

export interface VaultLimits {
  /** Maximum records per vault. */
  maxEntries: number
  /** Maximum size of one record envelope, in bytes before base64url encoding. */
  maxEnvelopeBytes: number
  /** Maximum total stored envelope text per vault, in characters (~bytes). */
  maxTotalChars: number
  /** Maximum page size for listing. */
  maxPageSize: number
}

export const DEFAULT_VAULT_LIMITS: Readonly<VaultLimits> = Object.freeze({
  maxEntries: 2000,
  maxEnvelopeBytes: 64 * 1024,
  maxTotalChars: 16 * 1024 * 1024,
  maxPageSize: 100,
})

/** Base64url characters needed for `bytes` bytes (unpadded). */
export const base64UrlLength = (bytes: number): number => Math.ceil((bytes * 4) / 3)

export type PayloadProblem = 'invalid_envelope' | 'unsupported_version' | 'invalid_kdf_params' | 'too_large'

export type Checked = { ok: true } | { ok: false; problem: PayloadProblem }

function classify(err: unknown): PayloadProblem {
  if (err instanceof CryptoError) {
    if (err.code === 'unsupported_version') return 'unsupported_version'
    if (err.code === 'invalid_kdf_params') return 'invalid_kdf_params'
  }
  return 'invalid_envelope'
}

/** Checks a record envelope: canonical base64url, version 1, AES-256-GCM, nonce + tag present, size cap. */
export function checkEnvelope(text: string, limits: Readonly<VaultLimits>): Checked {
  if (text.length > base64UrlLength(limits.maxEnvelopeBytes)) return { ok: false, problem: 'too_large' }
  try {
    decodeRecordEnvelope(text)
    return { ok: true }
  } catch (err) {
    return { ok: false, problem: classify(err) }
  }
}

/** Checks a wrapped key: exact length, ids, version and KDF parameters inside the accepted range. */
export function checkWrappedKey(text: string): Checked {
  try {
    decodeWrappedKey(text)
    return { ok: true }
  } catch (err) {
    return { ok: false, problem: classify(err) }
  }
}

/** Checks a sealed write key: a well-formed record-style envelope of plausible size. Opaque otherwise. */
export function checkSealedWriteKey(text: string): Checked {
  if (text.length > base64UrlLength(MAX_SEALED_WRITE_KEY_BYTES)) return { ok: false, problem: 'too_large' }
  try {
    decodeRecordEnvelope(text)
    return { ok: true }
  } catch (err) {
    return { ok: false, problem: classify(err) }
  }
}

/** Checks a recovery envelope: exactly 78 canonical bytes, known version and cipher. Opaque otherwise. */
export function checkRecoveryEnvelope(text: string): Checked {
  try {
    decodeRecoveryEnvelope(text)
    return { ok: true }
  } catch (err) {
    return { ok: false, problem: classify(err) }
  }
}
