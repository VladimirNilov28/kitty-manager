// Portable encrypted backup container (.kittybackup), version 1. See docs/backup-format.md.
//
//   password -> Argon2id(fresh 16-byte salt, header KDF parameters) -> AES-256-GCM key
//   file     = header (48 bytes, authenticated as AAD) || ciphertext || 128-bit tag
//
//   header:
//     [0..7]   magic "KITTYBKP"
//     [8]      format version 0x01
//     [9]      KDF id 0x01 (Argon2id, version 0x13)
//     [10]     cipher id 0x01 (AES-256-GCM)
//     [11..14] memory cost KiB (u32, big-endian)
//     [15..18] iterations (u32)
//     [19]     parallelism (u8, must be 1)
//     [20..35] salt
//     [36..47] nonce (96-bit, fresh per backup)
//
// The container holds an opaque payload (the application serialises its logical records into it).
// It shares no key with the vault: no DEK, no master-password KEK, no biometric or write key; only
// the user's backup password and a fresh salt go into the key. Everything in the header is
// authenticated, but the header (format, version, KDF cost) and the approximate file size are
// necessarily readable without the password.

import { NONCE_LENGTH, TAG_LENGTH, open, sealWithNonce } from './aead'
import { CryptoError, type Bytes } from './errors'
import { DEFAULT_KDF_PARAMS, KDF_LIMITS, SALT_LENGTH, deriveKek, validateKdfParams, type KdfLimits, type KdfParams } from './kdf'
import { generateNonce, generateSalt } from './random'

export const BACKUP_MAGIC = 'KITTYBKP'
export const BACKUP_VERSION = 1
export const BACKUP_HEADER_LENGTH = 48
/** Largest accepted decrypted payload; also bounds the file size before anything is derived. */
export const MAX_BACKUP_PAYLOAD_BYTES = 16 * 1024 * 1024
export const MAX_BACKUP_FILE_BYTES = BACKUP_HEADER_LENGTH + MAX_BACKUP_PAYLOAD_BYTES + TAG_LENGTH
/** The accepted Argon2id range is the same as for the master password envelope. */
export const BACKUP_KDF_LIMITS: Readonly<KdfLimits> = KDF_LIMITS

const MAGIC_BYTES = new TextEncoder().encode(BACKUP_MAGIC)
const KDF_ARGON2ID = 1
const CIPHER_AES_256_GCM = 1
const ARGON2_VERSION_13 = 0x13

export interface BackupOptions {
  kdfParams?: KdfParams
  /** Production code must keep the default; tests may relax it for speed. */
  kdfLimits?: Readonly<KdfLimits>
}

export interface BackupHeader {
  kdf: KdfParams
  salt: Bytes
  nonce: Bytes
}

function encodeHeader(h: BackupHeader): Bytes {
  const out = new Uint8Array(BACKUP_HEADER_LENGTH)
  const view = new DataView(out.buffer)
  out.set(MAGIC_BYTES, 0)
  out[8] = BACKUP_VERSION
  out[9] = KDF_ARGON2ID
  out[10] = CIPHER_AES_256_GCM
  view.setUint32(11, h.kdf.memoryKiB)
  view.setUint32(15, h.kdf.iterations)
  out[19] = h.kdf.parallelism
  out.set(h.salt, 20)
  out.set(h.nonce, 36)
  return out
}

/**
 * Validates everything that can be checked WITHOUT deriving a key: size, magic, version, algorithm
 * ids and the KDF cost against `limits`. Call before any expensive work on untrusted input.
 */
export function parseBackupHeader(file: unknown, limits: Readonly<KdfLimits> = BACKUP_KDF_LIMITS): BackupHeader {
  if (!(file instanceof Uint8Array)) throw new CryptoError('invalid_format', 'backup must be bytes')
  if (file.length > MAX_BACKUP_FILE_BYTES) throw new CryptoError('invalid_format', 'backup too large')
  if (file.length < BACKUP_HEADER_LENGTH + TAG_LENGTH) throw new CryptoError('invalid_format', 'backup too short')
  for (let i = 0; i < MAGIC_BYTES.length; i++) {
    if (file[i] !== MAGIC_BYTES[i]) throw new CryptoError('invalid_format', 'not a Kitty Manager backup')
  }
  if (file[8] !== BACKUP_VERSION) throw new CryptoError('unsupported_version', 'unsupported backup version')
  if (file[9] !== KDF_ARGON2ID || file[10] !== CIPHER_AES_256_GCM) throw new CryptoError('unsupported_version', 'unsupported backup algorithms')
  const view = new DataView(file.buffer, file.byteOffset, file.byteLength)
  const kdf = { memoryKiB: view.getUint32(11), iterations: view.getUint32(15), parallelism: file[19]! }
  validateKdfParams(kdf, limits)
  return { kdf, salt: file.slice(20, 20 + SALT_LENGTH), nonce: file.slice(36, 36 + NONCE_LENGTH) }
}

/** Internal, deterministic: encrypts with a caller-supplied salt and nonce (tests). */
export async function sealBackupWith(password: string, payload: Bytes, header: BackupHeader, limits: Readonly<KdfLimits> = BACKUP_KDF_LIMITS): Promise<Bytes> {
  if (!(payload instanceof Uint8Array) || payload.length === 0 || payload.length > MAX_BACKUP_PAYLOAD_BYTES) {
    throw new CryptoError('invalid_argument', 'backup payload must be 1 byte to 16 MiB')
  }
  validateKdfParams(header.kdf, limits)
  const headerBytes = encodeHeader(header)
  const key = await deriveKek(password, header.salt, header.kdf, limits)
  const sealed = await sealWithNonce(key, header.nonce, payload, headerBytes)
  const out = new Uint8Array(headerBytes.length + sealed.length)
  out.set(headerBytes, 0)
  out.set(sealed, headerBytes.length)
  return out
}

/** Encrypts `payload` into a backup file with a fresh salt and nonce. */
export function sealBackup(password: string, payload: Bytes, options: BackupOptions = {}): Promise<Bytes> {
  const kdf = options.kdfParams ?? { ...DEFAULT_KDF_PARAMS }
  return sealBackupWith(password, payload, { kdf, salt: generateSalt(), nonce: generateNonce() }, options.kdfLimits ?? BACKUP_KDF_LIMITS)
}

/**
 * Authenticates and decrypts a backup. The header is validated first (cheap), then the key is
 * derived; only an authentic payload is returned. A wrong password and any modification are the
 * same `decryption_failed` error.
 */
export async function openBackup(password: string, file: unknown, options: Pick<BackupOptions, 'kdfLimits'> = {}): Promise<Bytes> {
  const limits = options.kdfLimits ?? BACKUP_KDF_LIMITS
  const header = parseBackupHeader(file, limits)
  const bytes = file as Bytes
  const key = await deriveKek(password, header.salt, header.kdf, limits)
  try {
    return await open(key, header.nonce, bytes.slice(BACKUP_HEADER_LENGTH), bytes.slice(0, BACKUP_HEADER_LENGTH))
  } catch {
    throw new CryptoError('decryption_failed', 'wrong password or damaged backup')
  }
}
