import { Elysia } from 'elysia'
import type { AuthDeps } from './auth/service'
import { createBot } from './bot'
import { db } from './database'
import { env } from './env'
import { errorReason } from './error-reason'
import { authRoutes } from './routes/auth'
import { healthRoutes } from './routes/health'
import { staticRoutes } from './routes/static'
import { vaultRoutes } from './routes/vault'
import {
  clientIp,
  hostsOf,
  isCrossSiteWrite,
  jsonResponse,
  MAX_REQUEST_BODY_BYTES,
} from './security/guards'
import { securityHeaders } from './security/headers'
import { productionConfigProblems, runtimeRoleProblems, schemaProblems } from './startup'
import { DEFAULT_RATE_LIMITS, RateLimiter, type RateLimitConfig } from './security/rate-limit'
import { DEFAULT_VAULT_LIMITS, type VaultLimits } from './vault/validation'

export interface AppOptions {
  /** Rate limits; `false` disables limiting (tests only). Defaults to DEFAULT_RATE_LIMITS. */
  rateLimits?: RateLimitConfig | false
  vaultLimits?: Readonly<VaultLimits>
  /**
   * Send Strict-Transport-Security on HTTPS requests (never on plain HTTP). Enable for HTTPS
   * deployments; the default keeps local HTTP runs unaffected.
   */
  hsts?: boolean
  /** Add upgrade-insecure-requests to the CSP (HTTPS deployments). */
  upgradeInsecure?: boolean
  /** Honour X-Forwarded-For (only behind a trusted reverse proxy). */
  trustProxy?: boolean
  /** Extra origins allowed to send state-changing requests (e.g. the WEBAPP_URL origin). */
  allowedOrigins?: readonly string[]
}

export function createApp(deps: AuthDeps, options: AppOptions = {}) {
  const rateLimits = options.rateLimits === undefined ? DEFAULT_RATE_LIMITS : options.rateLimits
  const authLimiter = rateLimits ? new RateLimiter(rateLimits.authExchange) : undefined
  const ipLimiter = rateLimits && rateLimits.apiIp ? new RateLimiter(rateLimits.apiIp) : undefined
  const limiters = rateLimits
    ? { read: new RateLimiter(rateLimits.vaultRead), write: new RateLimiter(rateLimits.vaultWrite) }
    : undefined
  const allowedHosts = hostsOf(options.allowedOrigins ?? [])
  const trustProxy = options.trustProxy ?? false

  // normalize: false makes strict body schemas (additionalProperties: false) reject unknown
  // fields instead of silently stripping them.
  return new Elysia({ normalize: false })
    .onRequest(({ request, set, server }) => {
      const { pathname, protocol } = new URL(request.url)
      const https = protocol === 'https:' || (trustProxy && request.headers.get('x-forwarded-proto') === 'https')
      Object.assign(set.headers, securityHeaders({ hsts: options.hsts === true && https, upgradeInsecure: options.upgradeInsecure === true }))
      if (!pathname.startsWith('/api/')) return
      // Applies to every /api response, including errors produced later in the lifecycle.
      set.headers['cache-control'] = 'no-store'

      const length = Number(request.headers.get('content-length') ?? 0)
      if (length > MAX_REQUEST_BODY_BYTES) return jsonResponse(413, { error: 'payload_too_large' })

      if (isCrossSiteWrite(request, allowedHosts)) return jsonResponse(403, { error: 'forbidden' })

      if (ipLimiter) {
        const result = ipLimiter.hit(clientIp(request, server, trustProxy))
        if (!result.allowed) {
          return jsonResponse(429, { error: 'rate_limited' }, { 'retry-after': String(result.retryAfterSeconds) })
        }
      }

      if (authLimiter && request.method === 'POST' && pathname === '/api/auth/telegram') {
        const result = authLimiter.hit(clientIp(request, server, trustProxy))
        if (!result.allowed) {
          return jsonResponse(429, { error: 'rate_limited' }, { 'retry-after': String(result.retryAfterSeconds) })
        }
      }
    })
    .onError(({ code, error, set }) => {
      // Default error bodies can echo request data (e.g. initData, ciphertext) or SQL parameters.
      if (code === 'VALIDATION' || code === 'PARSE') {
        set.status = 400
        return { error: 'bad_request' }
      }
      if (code === 'NOT_FOUND') {
        set.status = 404
        return { error: 'not_found' }
      }
      // Anything else that is a real exception (not a deliberate `status(...)` response) is a
      // generic 500: framework and runtime messages must never reach the client.
      if (code === 'UNKNOWN' || error instanceof Error) {
        console.error(`unhandled error: ${error instanceof Error ? error.name : 'unknown'}`)
        set.status = 500
        return { error: 'internal_error' }
      }
    })
    .use(healthRoutes(deps.db))
    .use(authRoutes(deps))
    .use(
      vaultRoutes({
        db: deps.db,
        allowedTelegramIds: deps.allowedTelegramIds,
        limits: options.vaultLimits ?? DEFAULT_VAULT_LIMITS,
        limiters,
      }),
    )
    .use(staticRoutes)
}

export const app = createApp(
  {
    db,
    botToken: env.botToken,
    maxAgeSeconds: env.authMaxAgeSeconds,
    sessionTtlSeconds: env.sessionTtlSeconds,
    secureCookies: env.secureCookies,
    allowedTelegramIds: env.allowedTelegramIds,
  },
  { trustProxy: env.trustProxy, allowedOrigins: env.webAppUrl ? [env.webAppUrl] : [], hsts: env.secureCookies, upgradeInsecure: env.secureCookies },
)

async function refuseToStart(problems: string[]): Promise<never> {
  for (const problem of problems) console.error(`startup refused: ${problem}`)
  process.exit(1)
}

if (import.meta.main) {
  const production = Bun.env.NODE_ENV === 'production'
  if (production) {
    const problems = productionConfigProblems(Bun.env)
    if (problems.length > 0) await refuseToStart(problems)
  }
  try {
    const schema = await schemaProblems(db)
    if (schema.length > 0) await refuseToStart(schema)
    if (production) {
      const role = await runtimeRoleProblems(db)
      if (role.length > 0) await refuseToStart(role)
    }
  } catch (err) {
    await refuseToStart([`the database is not reachable or not readable (${errorReason(err)})`])
  }

  // Bun enforces the body cap while streaming, which also covers chunked requests.
  const server = app.listen({ port: env.port, maxRequestBodySize: MAX_REQUEST_BODY_BYTES })
  console.log(`Server listening on port ${env.port}`)

  // Long polling: Telegram allows ONE getUpdates consumer per bot token, so exactly one instance
  // may run (docs/operations.md). A second one stops with a conflict error and logs it.
  const bot = env.botToken ? createBot(env.botToken, env.webAppUrl, env.allowedTelegramIds) : undefined
  if (bot) {
    bot.start().catch((err: unknown) => {
      console.error('Telegram bot stopped:', err instanceof Error ? err.message : 'unknown error')
    })
  } else {
    console.log('BOT_TOKEN is not set; Telegram bot and authentication are disabled.')
  }

  // Graceful shutdown (docker stop sends SIGTERM): stop taking updates and requests, let in-flight
  // requests finish, close the pool, then exit. A hard timeout covers a stuck connection.
  let stopping = false
  const shutdown = async (signal: string) => {
    if (stopping) return
    stopping = true
    console.log(`${signal} received, shutting down`)
    const hard = setTimeout(() => process.exit(1), 10_000)
    try {
      await bot?.stop()
      await server.stop()
      await db.$client.end({ timeout: 5 })
      clearTimeout(hard)
      process.exit(0)
    } catch {
      process.exit(1)
    }
  }
  for (const signal of ['SIGTERM', 'SIGINT'] as const) process.on(signal, () => void shutdown(signal))
}
