// Reactive user preferences. Persisted via prefs-model.ts; nothing secret is stored.
import {
  AUTO_LOCK_MINUTES,
  DEFAULT_AUTO_LOCK_MINUTES,
  PREFS_VERSION,
  STORAGE_KEY,
  parsePrefs,
  type StoredPrefs,
  type ThemePref,
} from './prefs-model'

export { AUTO_LOCK_MINUTES }

class Prefs {
  theme = $state<ThemePref>('telegram')
  autoLockMinutes = $state<number>(DEFAULT_AUTO_LOCK_MINUTES)
  lockOnBackground = $state(true)

  constructor() {
    let raw: string | null = null
    try {
      raw = localStorage.getItem(STORAGE_KEY)
    } catch {
      // storage unavailable: keep defaults
    }
    Object.assign(this, parsePrefs(raw))
  }

  update(patch: Partial<StoredPrefs>): void {
    Object.assign(this, patch)
    try {
      const stored: StoredPrefs = { v: PREFS_VERSION, theme: this.theme, autoLockMinutes: this.autoLockMinutes, lockOnBackground: this.lockOnBackground }
      localStorage.setItem(STORAGE_KEY, JSON.stringify(stored))
    } catch {
      // not persisted; the in-memory value still applies for this session
    }
  }
}

export const prefs = new Prefs()
