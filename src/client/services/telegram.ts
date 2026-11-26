// Strictly typed subset of the Telegram Mini App JavaScript API
// (https://core.telegram.org/bots/webapps). Everything beyond `initData` is optional and
// feature-detected: older clients and desktop builds lack many of these members, and calling an
// unsupported method makes the SDK log warnings. `initDataUnsafe` is deliberately not declared:
// identity is only ever established by the server validating the raw `initData` string.

export interface TelegramBackButton {
  isVisible: boolean
  show(): void
  hide(): void
  onClick(handler: () => void): void
  offClick(handler: () => void): void
}

export interface TelegramHapticFeedback {
  impactOccurred(style: 'light' | 'medium' | 'heavy' | 'rigid' | 'soft'): void
  notificationOccurred(type: 'error' | 'success' | 'warning'): void
  selectionChanged(): void
}

export type TelegramEvent =
  | 'themeChanged'
  | 'viewportChanged'
  | 'safeAreaChanged'
  | 'contentSafeAreaChanged'
  | 'activated'
  | 'deactivated'
  | 'biometricManagerUpdated'

export interface TelegramWebApp {
  /** Raw, signed initData query string. Empty when not opened from Telegram. */
  readonly initData: string
  readonly version?: string
  readonly platform?: string
  readonly colorScheme: 'light' | 'dark'
  ready(): void
  expand(): void
  isVersionAtLeast?(version: string): boolean
  setHeaderColor?(color: string): void
  setBackgroundColor?(color: string): void
  setBottomBarColor?(color: string): void
  enableClosingConfirmation?(): void
  disableClosingConfirmation?(): void
  disableVerticalSwipes?(): void
  openLink?(url: string): void
  BackButton?: TelegramBackButton
  HapticFeedback?: TelegramHapticFeedback
  onEvent(eventType: TelegramEvent, handler: () => void): void
  offEvent(eventType: TelegramEvent, handler: () => void): void
}

declare global {
  interface Window {
    Telegram?: { WebApp?: TelegramWebApp }
  }
}

/** The Mini App API, or null when the page was not opened inside Telegram. */
export function getWebApp(): TelegramWebApp | null {
  const webApp = window.Telegram?.WebApp
  // Outside Telegram the SDK may still load but exposes an empty initData.
  return webApp && webApp.initData !== '' ? webApp : null
}

function supports(webApp: TelegramWebApp, version: string): boolean {
  try {
    return webApp.isVersionAtLeast?.(version) ?? false
  } catch {
    return false
  }
}

/**
 * Reads the user id from raw initData. This is NOT authentication; it is only used to notice
 * that the app was reopened by a different Telegram account than the cookie session belongs to.
 */
export function launchTelegramId(initData: string): string | undefined {
  try {
    const user: unknown = JSON.parse(new URLSearchParams(initData).get('user') ?? '')
    const id = typeof user === 'object' && user !== null ? (user as { id?: unknown }).id : undefined
    return typeof id === 'number' && Number.isSafeInteger(id) ? String(id) : undefined
  } catch {
    return undefined
  }
}

/** Subscribes to a Telegram event if the app runs inside Telegram; returns the unsubscribe function. */
export function onTelegramEvent(type: TelegramEvent, handler: () => void): () => void {
  const webApp = getWebApp()
  if (!webApp) return () => {}
  try {
    webApp.onEvent(type, handler)
  } catch {
    return () => {}
  }
  return () => webApp.offEvent(type, handler)
}

/** Light haptic feedback where supported (Bot API 6.1+). Never throws. */
export const haptic = {
  tap() {
    const webApp = getWebApp()
    if (webApp?.HapticFeedback && supports(webApp, '6.1')) webApp.HapticFeedback.impactOccurred('light')
  },
  notify(type: 'success' | 'warning' | 'error') {
    const webApp = getWebApp()
    if (webApp?.HapticFeedback && supports(webApp, '6.1')) webApp.HapticFeedback.notificationOccurred(type)
  },
}

/** Shows Telegram's native BackButton (Bot API 6.1+) while `handler` is relevant. Returns cleanup. */
export function useBackButton(handler: () => void): () => void {
  const webApp = getWebApp()
  const button = webApp?.BackButton
  if (!webApp || !button || !supports(webApp, '6.1')) return () => {}
  button.onClick(handler)
  button.show()
  return () => {
    button.offClick(handler)
    button.hide()
  }
}

/** Adapts Telegram's chrome colours to the active Kitty Manager theme where supported. */
export function setTelegramChrome(background: string): void {
  const webApp = getWebApp()
  if (!webApp) return
  try {
    if (supports(webApp, '6.1')) {
      webApp.setHeaderColor?.(background)
      webApp.setBackgroundColor?.(background)
    }
    if (supports(webApp, '7.10')) webApp.setBottomBarColor?.(background)
  } catch {
    // Colour adaptation is cosmetic; ignore unsupported-client errors.
  }
}

/** One-time Mini App setup: expand, and stop vertical swipes from closing the app mid-scroll. */
export function initTelegram(): void {
  const webApp = getWebApp()
  if (!webApp) return
  webApp.ready()
  webApp.expand()
  if (supports(webApp, '7.7')) webApp.disableVerticalSwipes?.()
}

/** Asks Telegram to confirm before closing while the user has unsaved changes (Bot API 6.2+). */
export function setClosingConfirmation(enabled: boolean): void {
  const webApp = getWebApp()
  if (!webApp || !supports(webApp, '6.2')) return
  if (enabled) webApp.enableClosingConfirmation?.()
  else webApp.disableClosingConfirmation?.()
}

/** Opens an already validated http(s) URL in the system browser; never navigates this app. */
export function openExternal(url: string): void {
  const webApp = getWebApp()
  if (webApp?.openLink) {
    webApp.openLink(url)
    return
  }
  window.open(url, '_blank', 'noopener,noreferrer')
}

export function colorScheme(): 'light' | 'dark' | null {
  return getWebApp()?.colorScheme ?? null
}
