// Controlled-alpha access restriction: an allowlist of numeric Telegram user ids, configured at
// run time. It is a temporary operator control, not a substitute for the vault cryptography.

/** Telegram user ids are positive and fit in 52 bits. */
const MAX_TELEGRAM_ID = 2n ** 52n
const MAX_ALLOWED_IDS = 100

export type AlphaAccess = { mode: 'open' } | { mode: 'allowlist'; ids: ReadonlySet<bigint> }

export interface AlphaAccessResult {
  access: AlphaAccess
  /** Why the configuration is unusable; never contains the configured values. */
  problems: string[]
}

/**
 * Reads ALPHA_ACCESS (`open` | `allowlist`) and ALPHA_ALLOWED_TELEGRAM_IDS (comma-separated numeric
 * ids). Fails closed: a bad configuration yields an allowlist that admits nobody plus problems that
 * make startup refuse. Unset means `open` here; production requires an explicit choice (startup.ts).
 */
export function parseAlphaAccess(vars: Record<string, string | undefined>): AlphaAccessResult {
  const mode = (vars.ALPHA_ACCESS ?? '').trim()
  if (mode === '' || mode === 'open') return { access: { mode: 'open' }, problems: [] }
  const deny: AlphaAccess = { mode: 'allowlist', ids: new Set() }
  if (mode !== 'allowlist') return { access: deny, problems: ['ALPHA_ACCESS must be "allowlist" or "open"'] }

  const entries = (vars.ALPHA_ALLOWED_TELEGRAM_IDS ?? '')
    .split(',')
    .map((entry) => entry.trim())
    .filter((entry) => entry !== '')
  if (entries.length === 0) return { access: deny, problems: ['ALPHA_ALLOWED_TELEGRAM_IDS must list at least one numeric Telegram user id'] }
  if (entries.length > MAX_ALLOWED_IDS) return { access: deny, problems: [`ALPHA_ALLOWED_TELEGRAM_IDS has more than ${MAX_ALLOWED_IDS} entries`] }

  const ids = new Set<bigint>()
  const problems: string[] = []
  entries.forEach((entry, index) => {
    if (!/^[1-9][0-9]{0,15}$/.test(entry) || BigInt(entry) >= MAX_TELEGRAM_ID) {
      problems.push(`ALPHA_ALLOWED_TELEGRAM_IDS entry ${index + 1} is not a valid numeric Telegram user id (usernames are not accepted)`)
    } else ids.add(BigInt(entry))
  })
  return problems.length > 0 ? { access: deny, problems } : { access: { mode: 'allowlist', ids }, problems: [] }
}

/** The ids to enforce, or undefined when access is open. */
export const allowedIds = (access: AlphaAccess): ReadonlySet<bigint> | undefined => (access.mode === 'allowlist' ? access.ids : undefined)
