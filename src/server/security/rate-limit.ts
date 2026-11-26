// In-memory fixed-window rate limiter. Deliberately simple; see docs/vault-api.md for the
// limitations (per process, resets on restart, up to 2x burst at window boundaries).

export interface RateLimitRule {
  /** Maximum requests per window and key. */
  limit: number
  windowMs: number
}

export interface RateLimitConfig {
  /** POST /api/auth/telegram, keyed by client IP. */
  authExchange: RateLimitRule
  /**
   * Every /api request, keyed by client IP, authenticated or not. It bounds what unauthenticated
   * callers can cost (each request with a session cookie costs a database lookup) and is generous
   * enough for many users behind one mobile-carrier address.
   */
  apiIp?: RateLimitRule
  /** Vault GET requests, keyed by authenticated user id. */
  vaultRead: RateLimitRule
  /** Vault POST/PUT/DELETE requests, keyed by authenticated user id. */
  vaultWrite: RateLimitRule
}

export const DEFAULT_RATE_LIMITS: Readonly<RateLimitConfig> = Object.freeze({
  authExchange: { limit: 10, windowMs: 60_000 },
  apiIp: { limit: 1200, windowMs: 60_000 },
  vaultRead: { limit: 300, windowMs: 60_000 },
  vaultWrite: { limit: 60, windowMs: 60_000 },
})

export type RateLimitResult = { allowed: true } | { allowed: false; retryAfterSeconds: number }

/** Upper bound on tracked keys so a flood of distinct keys cannot exhaust memory. */
const MAX_TRACKED_KEYS = 50_000

export class RateLimiter {
  private readonly windows = new Map<string, { count: number; resetAt: number }>()

  constructor(
    private readonly rule: RateLimitRule,
    private readonly now: () => number = Date.now,
  ) {}

  hit(key: string): RateLimitResult {
    const now = this.now()
    let entry = this.windows.get(key)
    if (!entry || entry.resetAt <= now) {
      this.prune(now)
      entry = { count: 0, resetAt: now + this.rule.windowMs }
      this.windows.set(key, entry)
    }
    entry.count++
    if (entry.count > this.rule.limit) {
      return { allowed: false, retryAfterSeconds: Math.max(1, Math.ceil((entry.resetAt - now) / 1000)) }
    }
    return { allowed: true }
  }

  private prune(now: number): void {
    if (this.windows.size < MAX_TRACKED_KEYS) return
    for (const [key, entry] of this.windows) if (entry.resetAt <= now) this.windows.delete(key)
    if (this.windows.size < MAX_TRACKED_KEYS) return
    // Still full of live keys: evict the oldest 10% (Map keeps insertion order) so the
    // O(n) cost is amortised over many insertions and a key flood cannot burn CPU.
    let toEvict = Math.ceil(MAX_TRACKED_KEYS / 10)
    for (const key of this.windows.keys()) {
      if (toEvict-- <= 0) break
      this.windows.delete(key)
    }
  }
}
