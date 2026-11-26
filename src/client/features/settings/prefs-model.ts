// Preference model (pure, unit-testable). Preferences are the ONLY thing the app persists in the
// browser, and none of them is secret (theme, auto-lock timing).

export type ThemePref = 'telegram' | 'light' | 'dark'

export const AUTO_LOCK_MINUTES = [1, 5, 15, 30] as const
/** One minute: a password manager should not stay open for long after the user looks away. */
export const DEFAULT_AUTO_LOCK_MINUTES = 1

/**
 * Stored preference version. Version 1 (unversioned) records were written when the default was
 * five minutes and cannot distinguish a deliberate choice of 5 from the old default, so a stored 5
 * is migrated to the new default. Other deliberate choices (15, 30) are kept.
 */
export const PREFS_VERSION = 2

export const STORAGE_KEY = 'kitty.prefs'

export interface StoredPrefs {
  v?: number
  theme: ThemePref
  autoLockMinutes: number
  lockOnBackground: boolean
}

export function parsePrefs(raw: string | null): StoredPrefs {
  const defaults: StoredPrefs = { theme: 'telegram', autoLockMinutes: DEFAULT_AUTO_LOCK_MINUTES, lockOnBackground: true }
  if (!raw) return defaults
  try {
    const value = JSON.parse(raw) as Partial<StoredPrefs> | null
    return {
      theme: value?.theme === 'light' || value?.theme === 'dark' || value?.theme === 'telegram' ? value.theme : defaults.theme,
      autoLockMinutes: migrateAutoLock(value),
      lockOnBackground: typeof value?.lockOnBackground === 'boolean' ? value.lockOnBackground : defaults.lockOnBackground,
    }
  } catch {
    return defaults
  }
}

function migrateAutoLock(value: Partial<StoredPrefs> | null): number {
  const minutes = value?.autoLockMinutes
  if (typeof minutes !== 'number' || !(AUTO_LOCK_MINUTES as readonly number[]).includes(minutes)) return DEFAULT_AUTO_LOCK_MINUTES
  if ((value?.v ?? 1) < PREFS_VERSION && minutes === 5) return DEFAULT_AUTO_LOCK_MINUTES
  return minutes
}
