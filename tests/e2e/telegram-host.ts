import type { BrowserContext } from '@playwright/test'

/**
 * A synthetic Telegram client host for BiometricManager, installed at the layer BELOW the official
 * Telegram SDK: it implements the native side of the `web_app_biometry_*` events (via
 * `TelegramWebviewProxy`) and answers with the `biometry_*` events the real SDK expects. The app
 * therefore runs the real, unmodified `telegram-web-app.js` BiometricManager code.
 *
 * Host state lives in Node, so it survives page reloads and is shared by all pages of one browser
 * context (= one physical device). A second context is a second device.
 *
 * THIS IS A SYNTHETIC TEST DOUBLE. It proves the app's protocol handling, not that a real Face ID or
 * fingerprint prompt works; see docs/biometrics.md for the real-device checklist.
 */
export class BiometricHost {
  available = true
  type: 'face' | 'finger' | 'unknown' = 'face'
  deviceId = 'synthetic-device-1'
  accessRequested = false
  accessGranted = false
  /** What the user answers to the permission prompt. */
  grantAccess = true
  /** What the user does at the biometric prompt. */
  authSucceeds = true
  failTokenUpdate = false
  /** The single token slot per bot per device (Telegram semantics). '' = empty. */
  token = ''
  /** When set, authentication waits until `resolveAuth()` (to test late callbacks). */
  holdAuth = false
  authCalls = 0
  tokenUpdates = 0
  settingsOpened = 0
  log: string[] = []
  #pending: ((ok: boolean) => void) | null = null

  get tokenSaved(): boolean {
    return this.token !== ''
  }

  #context: BrowserContext | null = null

  attach(context: BrowserContext): void {
    this.#context = context
  }

  /** Pushes the current state to every open page, like Telegram does when the user changes permissions. */
  async pushInfo(): Promise<void> {
    const info = JSON.stringify(this.#info())
    for (const page of this.#context?.pages() ?? []) {
      await page.evaluate(`Telegram.WebView.receiveEvent('biometry_info_received', ${info})`)
    }
  }

  /** Simulates the user revoking biometric permission for the bot in system settings. */
  async revoke(): Promise<void> {
    this.accessGranted = false
    await this.pushInfo()
  }

  resolveAuth(success = true): void {
    this.#pending?.(success)
    this.#pending = null
  }

  #info() {
    return {
      available: this.available,
      type: this.type,
      access_requested: this.accessRequested,
      access_granted: this.accessGranted,
      token_saved: this.tokenSaved,
      device_id: this.deviceId,
    }
  }

  /** Handles one `web_app_biometry_*` event; resolves with the event to send back, if any. */
  async handle(type: string, data: { token?: string } | ''): Promise<[string, unknown] | null> {
    this.log.push(type)
    switch (type) {
      case 'web_app_biometry_get_info':
        return ['biometry_info_received', this.#info()]
      case 'web_app_biometry_request_access':
        this.accessRequested = true
        this.accessGranted = this.available && this.grantAccess
        return ['biometry_info_received', this.#info()]
      case 'web_app_biometry_request_auth': {
        this.authCalls++
        const ok = this.holdAuth ? await new Promise<boolean>((resolve) => (this.#pending = resolve)) : this.authSucceeds
        return ['biometry_auth_requested', ok ? { status: 'authorized', token: this.token } : { status: 'failed' }]
      }
      case 'web_app_biometry_update_token': {
        this.tokenUpdates++
        const token = typeof data === 'object' && data !== null ? (data.token ?? '') : ''
        if (this.failTokenUpdate) return ['biometry_token_updated', { status: 'failed' }]
        this.token = token
        return ['biometry_token_updated', { status: token === '' ? 'removed' : 'updated' }]
      }
      case 'web_app_biometry_open_settings':
        this.settingsOpened++
        return null
      default:
        return null
    }
  }
}

/** Installs the host into every page of the context (before any page script runs). */
export async function installBiometricHost(context: BrowserContext, host = new BiometricHost()): Promise<BiometricHost> {
  host.attach(context)
  await context.exposeFunction('__kittyTgHost', (type: string, data: unknown) => host.handle(type, data as never))
  // A string: this file is type-checked without DOM types, and the script runs in the page.
  await context.addInitScript({
    content: `(() => {
      window.TelegramWebviewProxy = {
        postEvent(type, json) {
          if (!type.startsWith('web_app_biometry_')) return
          const data = json ? JSON.parse(json) : ''
          window.__kittyTgHost(type, data).then((reply) => {
            if (reply) setTimeout(() => window.Telegram.WebView.receiveEvent(reply[0], reply[1]), 5)
          })
        },
      }
    })()`,
  })
  return host
}
