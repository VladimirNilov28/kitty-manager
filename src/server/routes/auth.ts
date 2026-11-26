import { Elysia, t } from 'elysia'
import type { AuthUser, ErrorResponse, MeResponse } from '../../shared/api'
import { clearedSessionCookie, readSessionToken, sessionCookie } from '../auth/cookie'
import { InitDataError } from '../auth/init-data'
import { requireAuth } from '../auth/middleware'
import { AccessDeniedError, exchangeInitData, revokeSession, type AuthDeps, type SessionUser } from '../auth/service'

const toAuthUser = (user: SessionUser): AuthUser => ({
  id: user.id,
  // JSON has no bigint; Telegram ids are exposed as decimal strings.
  telegramId: user.telegramId.toString(),
})

export const authRoutes = (deps: AuthDeps) =>
  new Elysia({ prefix: '/api/auth' })
    .onBeforeHandle(({ set }) => {
      set.headers['cache-control'] = 'no-store'
    })
    .post(
      '/telegram',
      async ({ body, request, set, status }) => {
        if (!deps.botToken) return status(503, { error: 'auth_unavailable' } satisfies ErrorResponse)
        try {
          const exchange = await exchangeInitData(deps, body.initData)
          // A fresh token per exchange (no session fixation); drop any session this client held.
          const previous = readSessionToken(request)
          if (previous) await revokeSession(deps, previous)
          set.headers['set-cookie'] = sessionCookie(
            exchange.token,
            deps.sessionTtlSeconds,
            deps.secureCookies,
          )
          return { user: toAuthUser(exchange.user) } satisfies MeResponse
        } catch (err) {
          if (err instanceof AccessDeniedError) {
            console.warn('auth rejected: access_denied')
            return status(403, { error: 'access_denied' } satisfies ErrorResponse)
          }
          if (!(err instanceof InitDataError)) throw err
          // Log only the failure code, never the payload.
          console.warn(`auth rejected: ${err.code}`)
          const error = err.code === 'expired' || err.code === 'replayed' ? err.code : 'invalid_init_data'
          return status(401, { error } satisfies ErrorResponse)
        }
      },
      { body: t.Object({ initData: t.String({ minLength: 1, maxLength: 16 * 1024 }) }) },
    )
    .post('/logout', async ({ request, set, status }) => {
      const token = readSessionToken(request)
      if (token) await revokeSession(deps, token)
      set.headers['set-cookie'] = clearedSessionCookie(deps.secureCookies)
      return status(204, undefined)
    })
    .use(requireAuth(deps))
    .get('/me', ({ user }): MeResponse => ({ user: toAuthUser(user) }))
