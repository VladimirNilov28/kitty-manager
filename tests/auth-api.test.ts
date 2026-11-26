import { afterAll, beforeEach, describe, expect, test } from 'bun:test'
import { eq } from 'drizzle-orm'
import { Elysia } from 'elysia'
import { requireAuth } from '../src/server/auth/middleware'
import { exchangeInitData, hashToken, resolveSession, type AuthDeps } from '../src/server/auth/service'
import { authReplays, sessions, users } from '../src/server/database/schema'
import { createApp } from '../src/server'
import { closeTestDb, openTestDb } from './helpers/db'
import { signInitData, tamper, TEST_BOT_TOKEN } from './helpers/telegram'

const db = await openTestDb()

type UserBody = { user: { id: string; telegramId: string } }

describe.skipIf(!db)('auth API (PostgreSQL)', () => {
  const deps: AuthDeps = {
    db: db!,
    botToken: TEST_BOT_TOKEN,
    maxAgeSeconds: 300,
    sessionTtlSeconds: 3600,
    secureCookies: true,
  }
  const app = createApp(deps, { rateLimits: false })

  const call = (path: string, init: RequestInit = {}) =>
    app.handle(new Request(`http://localhost${path}`, init))

  const login = (initData: string, cookie?: string) =>
    call('/api/auth/telegram', {
      method: 'POST',
      headers: { 'content-type': 'application/json', ...(cookie ? { cookie } : {}) },
      body: JSON.stringify({ initData }),
    })

  /** Extracts "name=value" from Set-Cookie for reuse as a Cookie header. */
  const cookieOf = (res: Response) => res.headers.get('set-cookie')!.split(';')[0]!

  const me = (cookie?: string) => call('/api/auth/me', cookie ? { headers: { cookie } } : {})

  beforeEach(async () => {
    await db!.delete(sessions)
    await db!.delete(authReplays)
    await db!.delete(users)
  })
  afterAll(async () => {
    await closeTestDb(db)
  })

  test('exchanges valid initData for a hardened session cookie', async () => {
    const res = await login(signInitData({ user: { id: 42 } }))
    expect(res.status).toBe(200)
    expect(res.headers.get('cache-control')).toBe('no-store')
    const setCookie = res.headers.get('set-cookie')!
    expect(setCookie).toMatch(/^kitty_session=[A-Za-z0-9_-]{43};/)
    for (const attr of ['HttpOnly', 'Secure', 'SameSite=Lax', 'Path=/', 'Max-Age=3600']) {
      expect(setCookie).toContain(attr)
    }
    const body = (await res.json()) as UserBody
    expect(body.user.telegramId).toBe('42')

    const who = await me(cookieOf(res))
    expect(who.status).toBe(200)
    expect(await who.json()).toEqual(body)
  })

  test('stores only the hash of the session token', async () => {
    const res = await login(signInitData())
    const token = cookieOf(res).split('=')[1]!
    const rows = await db!.select().from(sessions)
    expect(rows).toHaveLength(1)
    expect(rows[0]!.tokenHash).toBe(await hashToken(token))
    expect(JSON.stringify(rows)).not.toContain(token)
  })

  test('handles Telegram ids above 32 bits without truncation', async () => {
    const id = 5_000_000_123
    const res = await login(signInitData({ user: { id } }))
    expect(((await res.json()) as UserBody).user.telegramId).toBe(String(id))
    const [row] = await db!.select().from(users)
    expect(row!.telegramId).toBe(BigInt(id))
  })

  test('rejects invalid signatures and does not set a cookie', async () => {
    const forged = tamper(signInitData({ user: { id: 42 } }), 'user', JSON.stringify({ id: 1 }))
    const res = await login(forged)
    expect(res.status).toBe(401)
    expect(res.headers.get('set-cookie')).toBeNull()
    expect(await res.json()).toEqual({ error: 'invalid_init_data' })
    expect(await db!.select().from(users)).toHaveLength(0)
  })

  test('rejects expired and future initData', async () => {
    const now = Math.floor(Date.now() / 1000)
    const expired = await login(signInitData({ authDate: now - 3600 }))
    expect(expired.status).toBe(401)
    expect(await expired.json()).toEqual({ error: 'expired' })
    const future = await login(signInitData({ authDate: now + 3600 }))
    expect(future.status).toBe(401)
    expect(await db!.select().from(users)).toHaveLength(0)
  })

  test('rejects malformed requests without echoing input', async () => {
    const res = await call('/api/auth/telegram', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ initData: 123 }),
    })
    expect(res.status).toBe(400)
    expect(await res.json()).toEqual({ error: 'bad_request' })
    expect((await login('a=1&a=2')).status).toBe(401)
    expect((await login('garbage')).status).toBe(401)
  })

  test('rejects a replayed initData payload', async () => {
    const raw = signInitData({ user: { id: 7 } })
    expect((await login(raw)).status).toBe(200)
    const replay = await login(raw)
    expect(replay.status).toBe(401)
    expect(await replay.json()).toEqual({ error: 'replayed' })
    expect(replay.headers.get('set-cookie')).toBeNull()
    expect(await db!.select().from(sessions)).toHaveLength(1)
  })

  test('only one of many concurrent replays succeeds', async () => {
    const raw = signInitData({ user: { id: 8 } })
    const results = await Promise.all(Array.from({ length: 6 }, () => login(raw)))
    expect(results.filter((r) => r.status === 200)).toHaveLength(1)
    expect(results.filter((r) => r.status === 401)).toHaveLength(5)
    expect(await db!.select().from(sessions)).toHaveLength(1)
    expect(await db!.select().from(users)).toHaveLength(1)
  })

  test('upserts the same Telegram user to a single row', async () => {
    const first = await login(signInitData({ user: { id: 9 }, extra: { query_id: 'a' } }))
    const second = await login(signInitData({ user: { id: 9 }, extra: { query_id: 'b' } }))
    expect(second.status).toBe(200)
    const a = (await first.json()) as UserBody
    const b = (await second.json()) as UserBody
    expect(a.user.id).toBe(b.user.id)
    expect(await db!.select().from(users)).toHaveLength(1)
  })

  test('rejects unauthorized requests', async () => {
    expect((await me()).status).toBe(401)
    expect((await me('kitty_session=not-a-real-token')).status).toBe(401)
    expect((await me('kitty_session=')).status).toBe(401)
    expect((await me('other=abc')).status).toBe(401)
    // A client-supplied id is never identity.
    const res = await call('/api/auth/me?userId=1&telegramId=42', { headers: { 'x-user-id': '1' } })
    expect(res.status).toBe(401)
  })

  test('expired sessions are rejected', async () => {
    const cookie = cookieOf(await login(signInitData()))
    expect((await me(cookie)).status).toBe(200)
    await db!.update(sessions).set({ expiresAt: new Date(Date.now() - 1000) })
    expect((await me(cookie)).status).toBe(401)
  })

  test('session lifetime is enforced against the supplied clock', async () => {
    const now = new Date()
    const exchange = await exchangeInitData(deps, signInitData(), now)
    expect(await resolveSession(deps, exchange.token, new Date(now.getTime() + 3599_000))).not.toBeNull()
    expect(await resolveSession(deps, exchange.token, new Date(now.getTime() + 3601_000))).toBeNull()
  })

  test('logout revokes the session and clears the cookie', async () => {
    const cookie = cookieOf(await login(signInitData()))
    const out = await call('/api/auth/logout', { method: 'POST', headers: { cookie } })
    expect(out.status).toBe(204)
    expect(out.headers.get('set-cookie')).toContain('Max-Age=0')
    expect((await me(cookie)).status).toBe(401)
    const [row] = await db!.select().from(sessions)
    expect(row!.revokedAt).not.toBeNull()
    // Idempotent and safe without a session.
    expect((await call('/api/auth/logout', { method: 'POST' })).status).toBe(204)
  })

  test('a new exchange revokes the session the client previously held', async () => {
    const old = cookieOf(await login(signInitData({ extra: { query_id: 'one' } })))
    const next = cookieOf(await login(signInitData({ extra: { query_id: 'two' } }), old))
    expect(next).not.toBe(old)
    expect((await me(old)).status).toBe(401)
    expect((await me(next)).status).toBe(200)
  })

  test('two Telegram users authenticate independently', async () => {
    const aliceCookie = cookieOf(await login(signInitData({ user: { id: 1001, first_name: 'Alice' } })))
    const bobCookie = cookieOf(await login(signInitData({ user: { id: 2002, first_name: 'Bob' } })))
    expect(aliceCookie).not.toBe(bobCookie)

    const aliceMe = (await (await me(aliceCookie)).json()) as UserBody
    const bobMe = (await (await me(bobCookie)).json()) as UserBody
    expect(aliceMe.user.telegramId).toBe('1001')
    expect(bobMe.user.telegramId).toBe('2002')
    expect(aliceMe.user.id).not.toBe(bobMe.user.id)

    // Revoking one user's session leaves the other untouched.
    await call('/api/auth/logout', { method: 'POST', headers: { cookie: aliceCookie } })
    expect((await me(aliceCookie)).status).toBe(401)
    expect((await me(bobCookie)).status).toBe(200)
    expect(await db!.select().from(users).where(eq(users.telegramId, 1001n))).toHaveLength(1)
  })

  test('requireAuth protects future routes and exposes the session identity', async () => {
    const protectedApp = new Elysia()
      .get('/open', () => 'open')
      .use(requireAuth(deps))
      .get('/secret', ({ user }) => ({ telegramId: user.telegramId.toString() }))
    const get = (path: string, cookie?: string) =>
      protectedApp.handle(new Request(`http://localhost${path}`, cookie ? { headers: { cookie } } : {}))

    expect((await get('/open')).status).toBe(200)
    expect((await get('/secret')).status).toBe(401)
    const cookie = cookieOf(await login(signInitData({ user: { id: 77 } })))
    const res = await get('/secret?telegramId=1', cookie)
    expect(await res.json()).toEqual({ telegramId: '77' })
  })

  test('reports unavailable when no bot token is configured', async () => {
    const unconfigured = createApp({ ...deps, botToken: undefined }, { rateLimits: false })
    const res = await unconfigured.handle(
      new Request('http://localhost/api/auth/telegram', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ initData: signInitData() }),
      }),
    )
    expect(res.status).toBe(503)
  })

  test('unknown /api routes return 404 JSON, not the SPA', async () => {
    const res = await call('/api/nope')
    expect(res.status).toBe(404)
    expect(await res.json()).toEqual({ error: 'not_found' })
  })
})
