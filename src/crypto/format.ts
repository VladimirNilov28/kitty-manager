// Explicit, versioned binary formats and their authenticated additional data (AAD).
// All multi-byte integers are big-endian. Both formats are transported as unpadded base64url.
//
// Record envelope (version 1):
//   [0]      format version (0x01)
//   [1]      cipher id (0x01 = AES-256-GCM, 96-bit nonce, 128-bit tag)
//   [2..13]  nonce
//   [14..]   ciphertext || tag   (at least 16 bytes)
//
// Wrapped vault key (version 1), fixed length 89 bytes:
//   [0]      format version (0x01)
//   [1]      KDF id (0x01 = Argon2id)
//   [2]      Argon2 version (0x13)
//   [3..6]   memory cost, KiB (u32)
//   [7..10]  time cost (u32)
//   [11]     parallelism (u8)
//   [12..27] salt (16 bytes)
//   [28]     cipher id (0x01 = AES-256-GCM)
//   [29..40] nonce
//   [41..88] ciphertext (32-byte DEK) || tag (16 bytes)
//
// AAD (so a ciphertext only decrypts in the context it was created for):
//   record:      version | cipher id | 0x01 | u16 len(vaultId) | vaultId | u16 len(recordId) | recordId
//   wrapped key: version | cipher id | 0x02 | u16 len(vaultId) | vaultId | header bytes [0..40]
//   biometric:   version | cipher id | 0x03 | lp(vaultId) | lp(telegramId) | lp(deviceId) | lp(enrollmentId)
//   write key:   version | cipher id | 0x04 | lp(vaultId)
//   recovery:    version | cipher id | 0x05 | lp(vaultId) | salt (16 bytes)
// IDs are UTF-8 and length-prefixed, so field boundaries are unambiguous; the purpose byte
// prevents a record from being accepted as a wrapped key and vice versa.

import { NONCE_LENGTH, TAG_LENGTH, KEY_LENGTH } from './aead'
import { fromBase64Url, toBase64Url } from './encoding'
import { CryptoError, type Bytes } from './errors'
import {
  ARGON2_VERSION_13,
  KDF_LIMITS,
  SALT_LENGTH,
  validateKdfParams,
  type KdfLimits,
  type KdfParams,
} from './kdf'

export const FORMAT_VERSION = 1
export const CIPHER_AES_256_GCM = 1
export const KDF_ARGON2ID = 1
const PURPOSE_RECORD = 1
const PURPOSE_KEY_WRAP = 2
const PURPOSE_BIOMETRIC_WRAP = 3
const PURPOSE_WRITE_KEY = 4
const PURPOSE_RECOVERY_WRAP = 5

/** Largest plaintext accepted per record; also bounds the size of untrusted envelopes. */
export const MAX_PLAINTEXT_BYTES = 1024 * 1024
const MAX_ID_BYTES = 255

const RECORD_HEADER_LENGTH = 2 + NONCE_LENGTH
const WRAPPED_HEADER_LENGTH = 41
const WRAPPED_KEY_LENGTH = WRAPPED_HEADER_LENGTH + KEY_LENGTH + TAG_LENGTH

export interface RecordContext {
  vaultId: string
  recordId: string
}

function encodeId(id: unknown, name: string): Bytes {
  if (typeof id !== 'string') throw new CryptoError('invalid_argument', `${name} must be a string`)
  const bytes = new TextEncoder().encode(id)
  if (bytes.length === 0 || bytes.length > MAX_ID_BYTES) {
    throw new CryptoError('invalid_argument', `${name} must be 1-${MAX_ID_BYTES} bytes`)
  }
  return bytes
}

function concat(...parts: Uint8Array[]): Bytes {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0))
  let offset = 0
  for (const part of parts) {
    out.set(part, offset)
    offset += part.length
  }
  return out
}

function lengthPrefixed(bytes: Uint8Array): Bytes {
  return concat(new Uint8Array([bytes.length >> 8, bytes.length & 0xff]), bytes)
}

export function recordAad(ctx: RecordContext): Bytes {
  return concat(
    new Uint8Array([FORMAT_VERSION, CIPHER_AES_256_GCM, PURPOSE_RECORD]),
    lengthPrefixed(encodeId(ctx.vaultId, 'vaultId')),
    lengthPrefixed(encodeId(ctx.recordId, 'recordId')),
  )
}

export interface BiometricContext {
  vaultId: string
  /** Telegram user id (decimal string) of the authenticated account that enrolled. */
  telegramId: string
  /** BiometricManager.deviceId; empty string when Telegram does not provide one. */
  deviceId: string
  /** Random per-enrollment id (non-secret). */
  enrollmentId: string
}

/** Like `encodeId` but an empty string is allowed (a missing device id). */
function encodeOptionalId(id: unknown, name: string): Bytes {
  if (id === '') return new Uint8Array(0)
  return encodeId(id, name)
}

export function biometricAad(ctx: BiometricContext): Bytes {
  return concat(
    new Uint8Array([FORMAT_VERSION, CIPHER_AES_256_GCM, PURPOSE_BIOMETRIC_WRAP]),
    lengthPrefixed(encodeId(ctx.vaultId, 'vaultId')),
    lengthPrefixed(encodeId(ctx.telegramId, 'telegramId')),
    lengthPrefixed(encodeOptionalId(ctx.deviceId, 'deviceId')),
    lengthPrefixed(encodeId(ctx.enrollmentId, 'enrollmentId')),
  )
}

/** AAD of the recovery envelope; the (non-secret) HKDF salt is authenticated too. */
export function recoveryAad(vaultId: string, salt: Bytes): Bytes {
  return concat(
    new Uint8Array([FORMAT_VERSION, CIPHER_AES_256_GCM, PURPOSE_RECOVERY_WRAP]),
    lengthPrefixed(encodeId(vaultId, 'vaultId')),
    salt,
  )
}

/** HKDF `info` for the recovery wrapping key: domain separation from every other use of the secret. */
export function recoveryInfo(vaultId: string): Bytes {
  return concat(lengthPrefixed(new TextEncoder().encode('kitty-manager/recovery-wrap/v1')), lengthPrefixed(encodeId(vaultId, 'vaultId')))
}

/** AAD of the sealed write-authorisation key stored with the vault. */
export function writeKeyAad(vaultId: string): Bytes {
  return concat(
    new Uint8Array([FORMAT_VERSION, CIPHER_AES_256_GCM, PURPOSE_WRITE_KEY]),
    lengthPrefixed(encodeId(vaultId, 'vaultId')),
  )
}

export function encodeRecordEnvelope(nonce: Bytes, sealed: Bytes): string {
  return toBase64Url(concat(new Uint8Array([FORMAT_VERSION, CIPHER_AES_256_GCM]), nonce, sealed))
}

export function decodeRecordEnvelope(text: unknown): { nonce: Bytes; sealed: Bytes } {
  const bytes = fromBase64Url(text, RECORD_HEADER_LENGTH + MAX_PLAINTEXT_BYTES + TAG_LENGTH)
  if (bytes.length < RECORD_HEADER_LENGTH + TAG_LENGTH) {
    throw new CryptoError('invalid_format', 'envelope too short')
  }
  if (bytes[0] !== FORMAT_VERSION) throw new CryptoError('unsupported_version', 'unsupported envelope version')
  if (bytes[1] !== CIPHER_AES_256_GCM) throw new CryptoError('unsupported_version', 'unsupported cipher')
  return {
    nonce: bytes.slice(2, RECORD_HEADER_LENGTH),
    sealed: bytes.slice(RECORD_HEADER_LENGTH),
  }
}

export interface WrappedKey {
  kdf: KdfParams
  salt: Bytes
  nonce: Bytes
  /** Encrypted 256-bit DEK || tag. */
  sealed: Bytes
}

/** The authenticated, non-secret prefix of a wrapped key (KDF parameters, salt, nonce). */
export function wrappedKeyHeader(kdf: KdfParams, salt: Bytes, nonce: Bytes): Bytes {
  if (salt.length !== SALT_LENGTH || nonce.length !== NONCE_LENGTH) {
    throw new CryptoError('invalid_argument', 'bad salt or nonce length')
  }
  const header = new Uint8Array(WRAPPED_HEADER_LENGTH)
  const view = new DataView(header.buffer)
  header[0] = FORMAT_VERSION
  header[1] = KDF_ARGON2ID
  header[2] = ARGON2_VERSION_13
  view.setUint32(3, kdf.memoryKiB)
  view.setUint32(7, kdf.iterations)
  header[11] = kdf.parallelism
  header.set(salt, 12)
  header[28] = CIPHER_AES_256_GCM
  header.set(nonce, 29)
  return header
}

export function wrappedKeyAad(vaultId: string, header: Bytes): Bytes {
  return concat(
    new Uint8Array([FORMAT_VERSION, CIPHER_AES_256_GCM, PURPOSE_KEY_WRAP]),
    lengthPrefixed(encodeId(vaultId, 'vaultId')),
    header,
  )
}

export function encodeWrappedKey(wrapped: WrappedKey): string {
  return toBase64Url(
    concat(wrappedKeyHeader(wrapped.kdf, wrapped.salt, wrapped.nonce), wrapped.sealed),
  )
}

/**
 * Strictly parses an untrusted wrapped key. KDF parameters are validated against `limits`
 * here, before any expensive key derivation can be triggered by them.
 */
export function decodeWrappedKey(
  text: unknown,
  limits: Readonly<KdfLimits> = KDF_LIMITS,
): { wrapped: WrappedKey; header: Bytes } {
  const bytes = fromBase64Url(text, WRAPPED_KEY_LENGTH)
  if (bytes.length !== WRAPPED_KEY_LENGTH) throw new CryptoError('invalid_format', 'wrong wrapped key length')
  if (bytes[0] !== FORMAT_VERSION) throw new CryptoError('unsupported_version', 'unsupported wrapped key version')
  if (bytes[1] !== KDF_ARGON2ID || bytes[2] !== ARGON2_VERSION_13 || bytes[28] !== CIPHER_AES_256_GCM) {
    throw new CryptoError('unsupported_version', 'unsupported KDF or cipher')
  }
  const view = new DataView(bytes.buffer)
  const kdf = {
    memoryKiB: view.getUint32(3),
    iterations: view.getUint32(7),
    parallelism: bytes[11]!,
  }
  validateKdfParams(kdf, limits)
  return {
    wrapped: {
      kdf,
      salt: bytes.slice(12, 28),
      nonce: bytes.slice(29, 41),
      sealed: bytes.slice(WRAPPED_HEADER_LENGTH),
    },
    header: bytes.slice(0, WRAPPED_HEADER_LENGTH),
  }
}
