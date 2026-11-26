// Authentication state (Telegram account <-> server session). Separate from vault unlocking:
// being signed in never unlocks the vault.

import type { AuthUser } from '../../../shared/api'
import { ApiError, setUnauthorizedHandler } from '../../services/http'
import { exchangeInitData, fetchMe, logout } from '../../services/backend'
import { getWebApp, launchTelegramId } from '../../services/telegram'

export type SessionState =
  | { status: 'loading' }
  | { status: 'outside-telegram' }
  | { status: 'authenticated'; user: AuthUser }
  | { status: 'expired' }
  | { status: 'signed-out' }
  | { status: 'error'; message: string; retryable: boolean }

function describe(err: unknown): SessionState {
  if (err instanceof ApiError) {
    if (err.code === 'expired' || err.code === 'replayed') {
      return { status: 'error', message: 'This launch is no longer valid. Close the app and open it again from Telegram.', retryable: false }
    }
    if (err.isNetwork) return { status: 'error', message: 'Cannot reach the server. Check your connection.', retryable: true }
    if (err.code === 'auth_unavailable') return { status: 'error', message: 'Sign-in is not configured on the server.', retryable: false }
    if (err.code === 'rate_limited') return { status: 'error', message: 'Too many attempts. Wait a minute and try again.', retryable: true }
  }
  return { status: 'error', message: 'Sign-in failed. Close the app and open it again from Telegram.', retryable: false }
}

class Session {
  state = $state<SessionState>({ status: 'loading' })

  constructor() {
    // Any 401 from a protected endpoint means the session is gone.
    setUnauthorizedHandler(() => this.expire())
  }

  get user(): AuthUser | null {
    return this.state.status === 'authenticated' ? this.state.user : null
  }

  async start(): Promise<void> {
    const webApp = getWebApp()
    if (!webApp) {
      this.state = { status: 'outside-telegram' }
      return
    }
    this.state = { status: 'loading' }
    try {
      // Reuse an existing session only if it belongs to the account that opened the app.
      const existing = await fetchMe()
      const user =
        existing && existing.telegramId === launchTelegramId(webApp.initData) ? existing : await exchangeInitData(webApp.initData)
      this.state = { status: 'authenticated', user }
    } catch (err) {
      this.state = describe(err)
    }
  }

  /** Re-validates the session (app re-activated, tab visible again); detects expiry and account changes. */
  async refresh(): Promise<void> {
    if (this.state.status !== 'authenticated') return
    try {
      const user = await fetchMe()
      if (!user) this.expire()
      else if (user.id !== this.state.user.id) this.state = { status: 'authenticated', user }
    } catch {
      // A transient network error must not log anyone out.
    }
  }

  expire(): void {
    if (this.state.status === 'authenticated') this.state = { status: 'expired' }
  }

  async signOut(): Promise<void> {
    try {
      await logout()
    } catch {
      // The local state is cleared regardless; the server session also expires on its own.
    }
    this.state = { status: 'signed-out' }
  }
}

export const session = new Session()
