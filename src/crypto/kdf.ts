import { importAesKey } from './aead'
import { CryptoError, type Bytes } from './errors'

export const SALT_LENGTH = 16
/** The only Argon2 version supported (0x13 = v1.3). */
export const ARGON2_VERSION_13 = 0x13

export interface KdfParams {
  /** Memory cost in KiB. */
  memoryKiB: number
  /** Time cost (passes). */
  iterations: number
  /** Lanes. libsodium's Argon2id is fixed at 1; the field is stored for format explicitness. */
  parallelism: number
}

export interface KdfLimits {
  minMemoryKiB: number
  maxMemoryKiB: number
  minIterations: number
  maxIterations: number
}

/**
 * Accepted parameter range for untrusted input (e.g. a wrapped key received from the server).
 * - Floor: OWASP's minimum Argon2id configuration (19 MiB, t=2, p=1), so a malicious server
 *   cannot downgrade the work factor below the lowest recommended setting.
 * - Ceiling: 128 MiB / 6 passes, so it cannot make a mobile webview exhaust memory or hang.
 */
export const KDF_LIMITS: Readonly<KdfLimits> = Object.freeze({
  minMemoryKiB: 19 * 1024,
  maxMemoryKiB: 128 * 1024,
  minIterations: 2,
  maxIterations: 6,
})

/**
 * Default cost for new vaults: 64 MiB, t=3, p=1. This exceeds OWASP's minimum (19 MiB, t=2)
 * to give offline attackers a larger memory-hardness bill, while staying within what a
 * mobile webview can allocate. See docs/cryptography.md for the measurements.
 */
export const DEFAULT_KDF_PARAMS: Readonly<KdfParams> = Object.freeze({
  memoryKiB: 64 * 1024,
  iterations: 3,
  parallelism: 1,
})

function isInt(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value)
}

/** Throws CryptoError('invalid_kdf_params') unless every field is an integer inside the limits. */
export function validateKdfParams(
  params: unknown,
  limits: Readonly<KdfLimits> = KDF_LIMITS,
): asserts params is KdfParams {
  const p = params as Partial<KdfParams> | null
  if (
    typeof p !== 'object' ||
    p === null ||
    !isInt(p.memoryKiB) ||
    !isInt(p.iterations) ||
    !isInt(p.parallelism) ||
    p.memoryKiB < limits.minMemoryKiB ||
    p.memoryKiB > limits.maxMemoryKiB ||
    p.iterations < limits.minIterations ||
    p.iterations > limits.maxIterations ||
    p.parallelism !== 1
  ) {
    throw new CryptoError('invalid_kdf_params', 'KDF parameters are outside the accepted range')
  }
}

/**
 * Master passwords are NFKC-normalised and UTF-8 encoded, so the same visible password typed
 * on different keyboards or platforms yields the same bytes.
 */
export function passwordToBytes(password: string): Bytes {
  if (typeof password !== 'string' || password.length === 0) {
    throw new CryptoError('invalid_argument', 'password must be a non-empty string')
  }
  return new TextEncoder().encode(password.normalize('NFKC'))
}

type Sodium = typeof import('libsodium-wrappers-sumo').default
let sodiumPromise: Promise<Sodium> | undefined

/** libsodium (Argon2id) is loaded lazily so it stays out of the initial bundle. */
function loadSodium(): Promise<Sodium> {
  sodiumPromise ??= import('libsodium-wrappers-sumo').then(async (mod) => {
    const sodium = mod.default
    await sodium.ready
    return sodium
  })
  return sodiumPromise
}

/**
 * Raw Argon2id output (32 bytes). Internal: callers must wipe the result after use.
 * Exposed to tests so reference vectors can check the KDF in isolation.
 */
export async function argon2idRaw(
  passwordBytes: Bytes,
  salt: Bytes,
  params: KdfParams,
  limits: Readonly<KdfLimits> = KDF_LIMITS,
): Promise<Bytes> {
  validateKdfParams(params, limits)
  if (salt.length !== SALT_LENGTH) throw new CryptoError('invalid_argument', 'salt must be 128 bits')
  const sodium = await loadSodium()
  // crypto_pwhash is synchronous (blocks the calling thread); run it in a Worker from the UI.
  const raw = sodium.crypto_pwhash(
    32,
    passwordBytes,
    salt,
    params.iterations,
    params.memoryKiB * 1024,
    sodium.crypto_pwhash_ALG_ARGON2ID13,
  )
  return new Uint8Array(raw)
}

/**
 * Derives the Key Encryption Key: Argon2id(NFKC(password), salt, params) -> 256 bits, imported
 * as a non-extractable AES-256-GCM key. Intermediate buffers are zeroed (best effort).
 */
export async function deriveKek(
  password: string,
  salt: Bytes,
  params: KdfParams,
  limits: Readonly<KdfLimits> = KDF_LIMITS,
): Promise<CryptoKey> {
  const passwordBytes = passwordToBytes(password)
  let raw: Bytes | undefined
  try {
    raw = await argon2idRaw(passwordBytes, salt, params, limits)
    return await importAesKey(raw)
  } finally {
    passwordBytes.fill(0)
    raw?.fill(0)
  }
}
