import { and, eq, gt, isNull, lt } from 'drizzle-orm'
import type { Database } from '../database'
import { authReplays, sessions, users } from '../database/schema'
import { InitDataError, validateInitData } from './init-data'

export interface AuthDeps {
  db: Database
  /** Without a bot token, authentication is unavailable. */
  botToken: string | undefined
  maxAgeSeconds: number
  sessionTtlSeconds: number
  secureCookies: boolean
  /** Controlled alpha: only these Telegram ids may sign in or keep a session. Undefined = open. */
  allowedTelegramIds?: ReadonlySet<bigint>
}

/** Thrown for a valid Telegram identity that the alpha allowlist does not admit. */
export class AccessDeniedError extends Error {
  constructor() {
    super('access denied')
    this.name = 'AccessDeniedError'
  }
}

/** Identity derived from a session; the only source of truth for who is calling. */
export interface SessionUser {
  id: string
  telegramId: bigint
}

export interface Exchange {
  token: string
  expiresAt: Date
  user: SessionUser
}

export async function hashToken(token: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(token))
  return Buffer.from(digest).toString('hex')
}

function newToken(): string {
  return Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString('base64url')
}

/**
 * Validates initData, consumes it (single use), upserts the user and opens a session,
 * all in one transaction. Throws InitDataError (code 'replayed' for a reused payload).
 */
export async function exchangeInitData(
  deps: AuthDeps,
  rawInitData: string,
  now: Date = new Date(),
): Promise<Exchange> {
  if (!deps.botToken) throw new Error('Telegram authentication is not configured')
  const data = await validateInitData(rawInitData, {
    botToken: deps.botToken,
    maxAgeSeconds: deps.maxAgeSeconds,
    now,
  })

  // Checked after the signature (the id is trusted only then) and before any row is written.
  if (deps.allowedTelegramIds && !deps.allowedTelegramIds.has(data.telegramId)) throw new AccessDeniedError()

  const token = newToken()
  const tokenHash = await hashToken(token)
  const expiresAt = new Date(now.getTime() + deps.sessionTtlSeconds * 1000)

  const user = await deps.db.transaction(async (tx) => {
    // Housekeeping: rows that can no longer matter.
    await tx.delete(authReplays).where(lt(authReplays.expiresAt, now))
    await tx.delete(sessions).where(lt(sessions.expiresAt, now))

    // Atomic single-use claim: the primary key makes concurrent replays lose.
    const claimed = await tx
      .insert(authReplays)
      .values({
        initDataHash: data.hash,
        expiresAt: new Date(data.authDate.getTime() + (deps.maxAgeSeconds + 15) * 1000),
      })
      .onConflictDoNothing()
      .returning({ hash: authReplays.initDataHash })
    if (claimed.length === 0) throw new InitDataError('replayed')

    const [row] = await tx
      .insert(users)
      .values({ telegramId: data.telegramId, lastLoginAt: now })
      .onConflictDoUpdate({ target: users.telegramId, set: { lastLoginAt: now } })
      .returning({ id: users.id, telegramId: users.telegramId })
    if (!row) throw new Error('user upsert returned no row')

    await tx.insert(sessions).values({ userId: row.id, tokenHash, expiresAt })
    return row
  })

  return { token, expiresAt, user }
}

/** Returns the user for a live (unexpired, unrevoked) session token, else null. */
export async function resolveSession(
  deps: Pick<AuthDeps, 'db' | 'allowedTelegramIds'>,
  token: string,
  now: Date = new Date(),
): Promise<SessionUser | null> {
  const [row] = await deps.db
    .select({ id: users.id, telegramId: users.telegramId })
    .from(sessions)
    .innerJoin(users, eq(users.id, sessions.userId))
    .where(
      and(
        eq(sessions.tokenHash, await hashToken(token)),
        isNull(sessions.revokedAt),
        gt(sessions.expiresAt, now),
      ),
    )
    .limit(1)
  // An enabled allowlist also governs sessions issued before it was enabled or tightened.
  if (row && deps.allowedTelegramIds && !deps.allowedTelegramIds.has(row.telegramId)) return null
  return row ?? null
}

export async function revokeSession(
  deps: Pick<AuthDeps, 'db'>,
  token: string,
  now: Date = new Date(),
): Promise<void> {
  await deps.db
    .update(sessions)
    .set({ revokedAt: now })
    .where(and(eq(sessions.tokenHash, await hashToken(token)), isNull(sessions.revokedAt)))
}
