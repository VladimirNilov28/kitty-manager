// Device-local biometric enrollment record.
//
// What is stored: the biometric envelope (the DEK encrypted with AES-256-GCM under a key that
// lives only in Telegram's biometric token) and non-secret identifiers. Without the token the
// envelope is useless, and it is bound (as authenticated data) to the Telegram account, vault,
// device and enrollment, so moving it elsewhere does not help.
//
// Storage is the WebView's localStorage under a per-account key. Origin storage is NOT account
// isolation (two Telegram accounts on one device share it), so the key includes the Telegram user
// id AND the envelope's AAD binds that id: a record found under the wrong key simply fails to open.
// Records are versioned and parsed strictly; anything unexpected is treated as "no enrollment".

export interface Enrollment {
  v: 1
  /** 'pending' while enrollment is in progress; only 'active' records can unlock. */
  state: 'pending' | 'active'
  telegramId: string
  vaultId: string
  deviceId: string
  enrollmentId: string
  envelope: string
  createdAt: string
}

export const ENROLLMENT_PREFIX = 'kitty.bio.v1.'

export const enrollmentKey = (telegramId: string): string => ENROLLMENT_PREFIX + telegramId

const TELEGRAM_ID = /^[0-9]{1,20}$/
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/
const B64URL = /^[A-Za-z0-9_-]{1,200}$/

function parse(raw: string | null): Enrollment | null {
  if (raw === null || raw.length > 2048) return null
  let value: unknown
  try {
    value = JSON.parse(raw)
  } catch {
    return null
  }
  if (typeof value !== 'object' || value === null) return null
  const e = value as Record<string, unknown>
  if (
    e.v !== 1 ||
    (e.state !== 'pending' && e.state !== 'active') ||
    typeof e.telegramId !== 'string' ||
    !TELEGRAM_ID.test(e.telegramId) ||
    typeof e.vaultId !== 'string' ||
    !UUID.test(e.vaultId) ||
    typeof e.deviceId !== 'string' ||
    e.deviceId.length > 256 ||
    typeof e.enrollmentId !== 'string' ||
    !UUID.test(e.enrollmentId) ||
    typeof e.envelope !== 'string' ||
    !B64URL.test(e.envelope) ||
    typeof e.createdAt !== 'string'
  ) {
    return null
  }
  return {
    v: 1,
    state: e.state,
    telegramId: e.telegramId,
    vaultId: e.vaultId,
    deviceId: e.deviceId,
    enrollmentId: e.enrollmentId,
    envelope: e.envelope,
    createdAt: e.createdAt,
  }
}

export interface EnrollmentContext {
  telegramId: string
  vaultId: string
  deviceId: string
}

/** Why a stored enrollment cannot be used right now (null = usable). */
export type EnrollmentProblem = 'pending' | 'other_account' | 'other_vault' | 'other_device'

export function checkEnrollment(e: Enrollment, ctx: EnrollmentContext): EnrollmentProblem | null {
  if (e.telegramId !== ctx.telegramId) return 'other_account'
  if (e.vaultId !== ctx.vaultId) return 'other_vault'
  if (e.deviceId !== ctx.deviceId) return 'other_device'
  if (e.state !== 'active') return 'pending'
  return null
}

export class EnrollmentStore {
  readonly #storage: Pick<Storage, 'getItem' | 'setItem' | 'removeItem'> | null

  constructor(storage?: Pick<Storage, 'getItem' | 'setItem' | 'removeItem'> | null) {
    if (storage !== undefined) {
      this.#storage = storage
      return
    }
    try {
      this.#storage = globalThis.localStorage ?? null
    } catch {
      this.#storage = null // storage blocked: biometrics simply cannot be enabled
    }
  }

  get available(): boolean {
    return this.#storage !== null
  }

  load(telegramId: string): Enrollment | null {
    if (!TELEGRAM_ID.test(telegramId)) return null
    try {
      const e = parse(this.#storage?.getItem(enrollmentKey(telegramId)) ?? null)
      // A record stored under another account's key is never honoured.
      return e && e.telegramId === telegramId ? e : null
    } catch {
      return null
    }
  }

  /** Returns false if the record could not be written (quota, blocked storage). */
  save(e: Enrollment): boolean {
    try {
      if (!this.#storage) return false
      this.#storage.setItem(enrollmentKey(e.telegramId), JSON.stringify(e))
      return true
    } catch {
      return false
    }
  }

  /** Deletes this account's enrollment. Returns false if deletion could not be confirmed. */
  remove(telegramId: string): boolean {
    try {
      this.#storage?.removeItem(enrollmentKey(telegramId))
      return this.#storage?.getItem(enrollmentKey(telegramId)) == null
    } catch {
      return false
    }
  }
}
