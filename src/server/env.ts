import { allowedIds, parseAlphaAccess } from './alpha'

// Central place for reading environment variables. Nothing here is required
// to build or test the app; secrets are optional until the feature needs them.

function positiveInt(name: string, fallback: number): number {
  const raw = Bun.env[name]
  if (raw === undefined || raw === '') return fallback
  const value = Number(raw)
  if (!Number.isSafeInteger(value) || value <= 0) {
    throw new Error(`${name} must be a positive integer`)
  }
  return value
}

const alpha = parseAlphaAccess(Bun.env)

export const env = {
  port: positiveInt('PORT', 3000),
  databaseUrl: Bun.env.DATABASE_URL ?? 'postgres://kitty:kitty@localhost:5433/kitty_manager',
  /** Telegram bot token from @BotFather. Bot and authentication are disabled when unset. */
  botToken: Bun.env.BOT_TOKEN || undefined,
  /** Maximum age of Telegram initData (auth_date), in seconds. */
  authMaxAgeSeconds: positiveInt('AUTH_MAX_AGE_SECONDS', 300),
  /** Lifetime of a server-side session, in seconds (fixed, not sliding). */
  sessionTtlSeconds: positiveInt('SESSION_TTL_SECONDS', 24 * 60 * 60),
  /** Secure cookies are the default; set COOKIE_SECURE=false only for plain-HTTP local tests. */
  secureCookies: Bun.env.COOKIE_SECURE !== 'false',
  /** Public HTTPS URL of the Mini App; also an allowed Origin for state-changing requests. */
  webAppUrl: Bun.env.WEBAPP_URL || undefined,
  /** Set only behind a reverse proxy that appends the real peer to X-Forwarded-For. */
  trustProxy: Bun.env.TRUST_PROXY === 'true',
  /** Controlled-alpha allowlist of Telegram user ids; undefined means open. A bad value admits nobody. */
  allowedTelegramIds: allowedIds(alpha.access),
}
