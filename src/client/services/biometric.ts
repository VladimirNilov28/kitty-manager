// Thin, feature-detected wrapper around Telegram's BiometricManager (Bot API 7.2+,
// https://core.telegram.org/bots/webapps#biometricmanager).
//
// What the documentation guarantees, and what it does not:
// - One opaque token per bot per device is kept in the platform's secure storage; `authenticate`
//   returns it only after the user passes the native prompt. Passing `''` to `updateBiometricToken`
//   deletes it.
// - `deviceId` identifies the device "so the token can be matched to the device".
// - NOT documented: which mechanism satisfied the prompt (a passcode fallback is possible), token
//   size limits, behaviour when the OS biometric enrollment changes, or isolation between Telegram
//   accounts on one device. None of that is assumed here; see docs/biometrics.md.
//
// Callbacks may never fire (unsupported client, closed prompt). Every call therefore has a timeout
// and the callers also guard with lifecycle epochs.

/** Telegram documents 0-128 characters for the native prompt's reason. */
const MAX_REASON = 128

export type BiometricType = 'finger' | 'face' | 'unknown'

export interface TelegramBiometricManager {
  readonly isInited: boolean
  readonly isBiometricAvailable: boolean
  readonly biometricType: BiometricType
  readonly isAccessRequested: boolean
  readonly isAccessGranted: boolean
  readonly isBiometricTokenSaved: boolean
  readonly deviceId: string
  init(callback?: () => void): TelegramBiometricManager
  requestAccess(params: { reason?: string }, callback?: (granted: boolean) => void): TelegramBiometricManager
  authenticate(params: { reason?: string }, callback?: (authenticated: boolean, token?: string) => void): TelegramBiometricManager
  updateBiometricToken(token: string, callback?: (updated: boolean) => void): TelegramBiometricManager
  openSettings(): TelegramBiometricManager
}

export interface BiometricSnapshot {
  available: boolean
  type: BiometricType
  accessRequested: boolean
  accessGranted: boolean
  tokenSaved: boolean
  /** Empty when Telegram does not provide one. */
  deviceId: string
}

type WebAppWithBiometrics = {
  BiometricManager?: TelegramBiometricManager
  isVersionAtLeast?(version: string): boolean
  version?: string
}

export interface BiometricDeps {
  webApp: () => WebAppWithBiometrics | null | undefined
  timeoutMs: number
}

const defaultDeps: BiometricDeps = {
  webApp: () => (globalThis as unknown as { Telegram?: { WebApp?: WebAppWithBiometrics } }).Telegram?.WebApp,
  timeoutMs: 120_000,
}

export type BiometricAuthResult = { ok: true; token: string | null } | { ok: false; reason: 'cancelled' | 'unavailable' | 'timeout' }

export class BiometricService {
  readonly #deps: BiometricDeps
  constructor(deps: Partial<BiometricDeps> = {}) {
    this.#deps = { ...defaultDeps, ...deps }
  }

  #manager(): TelegramBiometricManager | null {
    const webApp = this.#deps.webApp()
    if (!webApp?.BiometricManager) return null
    if (webApp.isVersionAtLeast && !webApp.isVersionAtLeast('7.2')) return null
    return webApp.BiometricManager
  }

  /** True when this Telegram client exposes the BiometricManager API at all. */
  get supported(): boolean {
    return this.#manager() !== null
  }

  #timeout<T>(run: (done: (value: T) => void) => void, onTimeout: T): Promise<T> {
    return new Promise<T>((resolve) => {
      const timer = setTimeout(() => resolve(onTimeout), this.#deps.timeoutMs)
      try {
        run((value) => {
          clearTimeout(timer)
          resolve(value)
        })
      } catch {
        clearTimeout(timer)
        resolve(onTimeout)
      }
    })
  }

  /** Initialises the manager (required before first use) and returns the current state, or null if unsupported. */
  async init(): Promise<BiometricSnapshot | null> {
    const manager = this.#manager()
    if (!manager) return null
    if (!manager.isInited) {
      const done = await this.#timeout<boolean>((resolve) => manager.init(() => resolve(true)), false)
      if (!done) return null
    }
    return this.snapshot()
  }

  snapshot(): BiometricSnapshot | null {
    const m = this.#manager()
    if (!m) return null
    return {
      available: m.isBiometricAvailable === true,
      type: m.biometricType === 'finger' || m.biometricType === 'face' ? m.biometricType : 'unknown',
      accessRequested: m.isAccessRequested === true,
      accessGranted: m.isAccessGranted === true,
      tokenSaved: m.isBiometricTokenSaved === true,
      deviceId: typeof m.deviceId === 'string' ? m.deviceId : '',
    }
  }

  async requestAccess(reason: string): Promise<boolean> {
    const m = this.#manager()
    if (!m) return false
    return this.#timeout<boolean>((resolve) => m.requestAccess({ reason: reason.slice(0, MAX_REASON) }, (granted) => resolve(granted === true)), false)
  }

  /** Native prompt. Resolves with the stored token only if the user authenticated successfully. */
  async authenticate(reason: string): Promise<BiometricAuthResult> {
    const m = this.#manager()
    if (!m) return { ok: false, reason: 'unavailable' }
    const timedOut = Symbol('timeout')
    const result = await this.#timeout<BiometricAuthResult | typeof timedOut>(
      (resolve) =>
        m.authenticate({ reason: reason.slice(0, MAX_REASON) }, (authenticated, token) =>
          resolve(authenticated === true ? { ok: true, token: typeof token === 'string' && token !== '' ? token : null } : { ok: false, reason: 'cancelled' }),
        ),
      timedOut,
    )
    return result === timedOut ? { ok: false, reason: 'timeout' } : result
  }

  /** Stores (or with '' deletes) the token in Telegram's secure storage. */
  async updateToken(token: string): Promise<boolean> {
    const m = this.#manager()
    if (!m) return false
    return this.#timeout<boolean>((resolve) => m.updateBiometricToken(token, (updated) => resolve(updated === true)), false)
  }

  openSettings(): void {
    try {
      this.#manager()?.openSettings()
    } catch {
      // ignore: only callable from a user gesture on supported clients
    }
  }
}

export const biometricService = new BiometricService()

const SDK_LOG_PREFIX = '[Telegram.WebView]'
const redacted = Symbol.for('kitty.redactedConsoleLog')

/**
 * Telegram's official SDK logs every event it sends and receives with an unconditional
 * `console.log('[Telegram.WebView] > postEvent', type, data)`, which includes the biometric token
 * (`web_app_biometry_update_token`, `biometry_auth_requested`). The token cannot unlock anything
 * without this device's envelope, but it is still secret material, and WebView consoles can be
 * attached or captured. This replaces the `token` field of exactly those SDK log lines; every other
 * console output is passed through untouched. Idempotent.
 */
export function redactTelegramSdkLogs(target: { log: (...args: unknown[]) => void } = console): void {
  if ((target.log as { [redacted]?: true })[redacted]) return
  const original = target.log.bind(target)
  const patched = (...args: unknown[]): void => {
    const data = args[2]
    if (args[0] === SDK_LOG_PREFIX + ' > postEvent' || args[0] === SDK_LOG_PREFIX + ' < receiveEvent') {
      if (typeof data === 'object' && data !== null && 'token' in data) args = [...args.slice(0, 2), { ...data, token: '[redacted]' }, ...args.slice(3)]
      else if (typeof data === 'string' && data.includes('"token"')) args = [...args.slice(0, 2), data.replace(/"token"\s*:\s*"[^"]*"/g, '"token":"[redacted]"'), ...args.slice(3)]
    }
    original(...args)
  }
  ;(patched as { [redacted]?: true })[redacted] = true
  target.log = patched
}

redactTelegramSdkLogs()

/**
 * Label for the mechanism Telegram reports. Telegram says whether the available biometrics are
 * face- or fingerprint-based, not which exact prompt (or fallback) the OS shows, so the label is
 * the least specific one that is still accurate for the platform.
 */
export function biometricLabel(type: BiometricType | null, platform?: string): string {
  const apple = platform === 'ios' || platform === 'macos'
  if (type === 'face') return apple ? 'Face ID' : 'Face unlock'
  if (type === 'finger') return apple ? 'Touch ID' : 'Fingerprint'
  return 'Biometric unlock'
}
