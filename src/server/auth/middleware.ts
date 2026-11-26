import { Elysia } from 'elysia'
import { readSessionToken } from './cookie'
import { resolveSession, type AuthDeps, type SessionUser } from './service'

export interface Rejection {
  status: 429
  body: { error: string }
  headers?: Record<string, string>
}

export interface RequireAuthOptions {
  /**
   * Optional check that runs right after authentication, before body validation
   * (used for per-user rate limiting). Return a rejection to short-circuit the request.
   */
  afterAuth?: (user: SessionUser, request: Request) => Rejection | undefined
}

/**
 * Authentication middleware for protected routes. Register it with `.use(requireAuth(deps))`
 * before the protected routes; handlers then receive `user`, derived only from the session
 * cookie. Client-supplied user ids must never be used as identity.
 */
export const requireAuth = (deps: Pick<AuthDeps, 'db' | 'allowedTelegramIds'>, options: RequireAuthOptions = {}) =>
  new Elysia().derive({ as: 'scoped' }, async ({ request, set, status }) => {
    const token = readSessionToken(request)
    const user = token ? await resolveSession(deps, token) : null
    // `derive` runs before body validation, so unauthenticated callers always get 401 and
    // never learn anything about request schemas. Throwing short-circuits the request.
    if (!user) throw status(401, { error: 'unauthorized' } as const)
    const rejection = options.afterAuth?.(user, request)
    if (rejection) {
      Object.assign(set.headers, rejection.headers)
      throw status(rejection.status, rejection.body)
    }
    return { user }
  })
