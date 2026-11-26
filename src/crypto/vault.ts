import { importAesKey, open, sealWithNonce, KEY_LENGTH } from './aead'
import { CryptoError, type Bytes } from './errors'
import {
  decodeRecordEnvelope,
  decodeWrappedKey,
  encodeRecordEnvelope,
  encodeWrappedKey,
  MAX_PLAINTEXT_BYTES,
  recordAad,
  wrappedKeyAad,
  wrappedKeyHeader,
  type RecordContext,
} from './format'
import {
  DEFAULT_KDF_PARAMS,
  KDF_LIMITS,
  deriveKek,
  validateKdfParams,
  type KdfLimits,
  type KdfParams,
} from './kdf'
import { generateNonce, generateSalt, randomBytes } from './random'

export interface VaultOptions {
  /** KDF cost for newly created wrapped keys. Defaults to DEFAULT_KDF_PARAMS. */
  kdfParams?: KdfParams
  /**
   * Accepted KDF parameter range. Production code must leave this at the default;
   * it exists so tests can use cheap parameters.
   */
  kdfLimits?: Readonly<KdfLimits>
}

/** Internal, deterministic: wraps `dek` under `kek` with caller-supplied salt and nonce. */
export async function wrapDek(
  dek: Bytes,
  kek: CryptoKey,
  vaultId: string,
  kdf: KdfParams,
  salt: Bytes,
  nonce: Bytes,
): Promise<string> {
  if (dek.length !== KEY_LENGTH) throw new CryptoError('invalid_argument', 'DEK must be 256 bits')
  const header = wrappedKeyHeader(kdf, salt, nonce)
  const sealed = await sealWithNonce(kek, nonce, dek, wrappedKeyAad(vaultId, header))
  return encodeWrappedKey({ kdf, salt, nonce, sealed })
}

/**
 * Decrypts the DEK bytes of a wrapped key. The caller must zero the result after use.
 * Exposed only for narrowly scoped worker operations (password verification for biometric
 * enrollment); the UI thread never calls it.
 */
export async function unwrapDek(
  password: string,
  vaultId: string,
  wrappedKey: string,
  limits: Readonly<KdfLimits>,
): Promise<Bytes> {
  const { wrapped, header } = decodeWrappedKey(wrappedKey, limits)
  const kek = await deriveKek(password, wrapped.salt, wrapped.kdf, limits)
  try {
    return await open(kek, wrapped.nonce, wrapped.sealed, wrappedKeyAad(vaultId, header))
  } catch (err) {
    if (err instanceof CryptoError && err.code === 'decryption_failed') {
      // Wrong password, tampered blob, or wrong vault are deliberately indistinguishable.
      throw new CryptoError('decryption_failed', 'could not unlock vault key')
    }
    throw err
  }
}

/**
 * Creates a new vault key: a random 256-bit DEK wrapped by an Argon2id-derived KEK.
 * Returns the wrapped key (safe to store on the server) and the DEK as a non-extractable
 * CryptoKey. Every call produces an independent DEK, so users never share key material.
 */
export async function createVault(
  password: string,
  vaultId: string,
  options: VaultOptions = {},
): Promise<{ wrappedKey: string; key: CryptoKey }> {
  const limits = options.kdfLimits ?? KDF_LIMITS
  const kdf = options.kdfParams ?? { ...DEFAULT_KDF_PARAMS }
  validateKdfParams(kdf, limits)
  const dek = randomBytes(KEY_LENGTH)
  try {
    const salt = generateSalt()
    const kek = await deriveKek(password, salt, kdf, limits)
    const wrappedKey = await wrapDek(dek, kek, vaultId, kdf, salt, generateNonce())
    return { wrappedKey, key: await importAesKey(dek) }
  } finally {
    dek.fill(0)
  }
}

/** Unlocks a vault: derives the KEK from the password and unwraps the DEK (non-extractable). */
export async function unlockVault(
  password: string,
  vaultId: string,
  wrappedKey: string,
  options: Pick<VaultOptions, 'kdfLimits'> = {},
): Promise<CryptoKey> {
  const dek = await unwrapDek(password, vaultId, wrappedKey, options.kdfLimits ?? KDF_LIMITS)
  try {
    return await importAesKey(dek)
  } finally {
    dek.fill(0)
  }
}

/**
 * Wraps a raw DEK under a (new) master password: fresh salt and nonce, Argon2id KEK. Used by master
 * password rotation and by recovery. The caller owns `dek` and must zero it afterwards.
 */
export async function wrapDekWithPassword(dek: Bytes, password: string, vaultId: string, options: VaultOptions = {}): Promise<string> {
  const limits = options.kdfLimits ?? KDF_LIMITS
  const kdf = options.kdfParams ?? { ...DEFAULT_KDF_PARAMS }
  validateKdfParams(kdf, limits)
  const salt = generateSalt()
  const kek = await deriveKek(password, salt, kdf, limits)
  return wrapDek(dek, kek, vaultId, kdf, salt, generateNonce())
}

/**
 * Master password rotation: unwraps the DEK with the current password and re-wraps the same
 * DEK under a new KEK (fresh salt and nonce). Records are not touched or re-encrypted.
 * Returns the new wrapped key; the old one must be replaced atomically by the caller.
 */
export async function changeMasterPassword(
  params: {
    currentPassword: string
    newPassword: string
    vaultId: string
    wrappedKey: string
  },
  options: VaultOptions = {},
): Promise<string> {
  const limits = options.kdfLimits ?? KDF_LIMITS
  const dek = await unwrapDek(params.currentPassword, params.vaultId, params.wrappedKey, limits)
  try {
    return await wrapDekWithPassword(dek, params.newPassword, params.vaultId, options)
  } finally {
    dek.fill(0)
  }
}

/** Internal, deterministic: encrypts a record with a caller-supplied nonce. */
export async function sealRecord(
  key: CryptoKey,
  ctx: RecordContext,
  plaintext: Bytes,
  nonce: Bytes,
): Promise<string> {
  if (!(plaintext instanceof Uint8Array) || plaintext.length > MAX_PLAINTEXT_BYTES) {
    throw new CryptoError('invalid_argument', 'plaintext must be a Uint8Array of at most 1 MiB')
  }
  const sealed = await sealWithNonce(key, nonce, plaintext, recordAad(ctx))
  return encodeRecordEnvelope(nonce, sealed)
}

/**
 * Encrypts one vault record with a fresh random 96-bit nonce. The vault ID, record ID and
 * format version are authenticated, so the envelope only decrypts for that exact context.
 */
export function encryptRecord(key: CryptoKey, ctx: RecordContext, plaintext: Bytes): Promise<string> {
  return sealRecord(key, ctx, plaintext, generateNonce())
}

/** Decrypts and authenticates a record envelope. Throws CryptoError on any problem (fail closed). */
export async function decryptRecord(
  key: CryptoKey,
  ctx: RecordContext,
  envelope: string,
): Promise<Bytes> {
  const { nonce, sealed } = decodeRecordEnvelope(envelope)
  return open(key, nonce, sealed, recordAad(ctx))
}
