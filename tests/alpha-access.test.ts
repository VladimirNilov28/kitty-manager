import { afterAll, beforeEach, describe, expect, test } from 'bun:test'
import { eq } from 'drizzle-orm'
import { createApp } from '../src/server'
import { parseAlphaAccess } from '../src/server/alpha'
import type { AuthDeps } from '../src/server/auth/service'
import { createBot } from '../src/server/bot'
import { createDb } from '../src/server/database'
import { authReplays, sessions, users } from '../src/server/database/schema'
import { closeTestDb, openTestDb } from './helpers/db'
import { signInitData, TEST_BOT_TOKEN } from './helpers/telegram'

describe('alpha allowlist configuration (fail closed)', () => {
  test('unset or open means open; allowlist parses numeric ids', () => {
    expect(parseAlphaAccess({})).toEqual({ access: { mode: 'open' }, problems: [] })
    expect(parseAlphaAccess({ ALPHA_ACCESS: 'open' }).access.mode).toBe('open')
    const parsed = parseAlphaAccess({ ALPHA_ACCESS: 'allowlist', ALPHA_ALLOWED_TELEGRAM_IDS: ' 123456789 , 4503599627370495 ' })
    expect(parsed.problems).toEqual([])
    expect(parsed.access).toEqual({ mode: 'allowlist', ids: new Set([123456789n, 4503599627370495n]) })
  })

  test('an enabled allowlist with no, malformed or non-numeric ids admits nobody and reports a problem', () => {
    const bad = ['', ' , ', '@alice', 'alice', '0', '-5', '12.5', '1e9', '0x10', '123abc', '4503599627370496', '99999999999999999999', '12345,@alice']
    for (const ids of bad) {
      const result = parseAlphaAccess({ ALPHA_ACCESS: 'allowlist', ALPHA_ALLOWED_TELEGRAM_IDS: ids })
      expect([ids, result.problems.length > 0]).toEqual([ids, true])
      expect(result.access).toEqual({ mode: 'allowlist', ids: new Set() })
    }
    expect(parseAlphaAccess({ ALPHA_ACCESS: 'allowlist' }).problems.length).toBeGreaterThan(0)
    expect(parseAlphaAccess({ ALPHA_ACCESS: 'allowlisst', ALPHA_ALLOWED_TELEGRAM_IDS: '1' }).problems.length).toBeGreaterThan(0)
  })

  test('problems never echo the configured values', () => {
    const text = parseAlphaAccess({ ALPHA_ACCESS: 'allowlist', ALPHA_ALLOWED_TELEGRAM_IDS: '@secret_name,12ab' }).problems.join('\n')
    expect(text).not.toContain('secret_name')
    expect(text).not.toContain('12ab')
  })
})

describe('alpha bot', () => {
  async function start(from: number, allowed?: ReadonlySet<bigint>) {
    const bot = createBot(TEST_BOT_TOKEN, 'https://kitty.example.test', allowed)
    bot.botInfo = { id: 1, is_bot: true, first_name: 'k', username: 'k_bot', can_join_groups: false, can_read_all_group_messages: false, supports_inline_queries: false } as never
    const sent: { text: string; markup: unknown }[] = []
    bot.api.config.use(async (_prev, _method, payload) => {
      const p = payload as { text: string; reply_markup?: unknown }
      sent.push({ text: p.text, markup: p.reply_markup })
      return { ok: true, result: true } as never
    })
    await bot.handleUpdate({
      update_id: 1,
      message: { message_id: 1, date: 0, chat: { id: from, type: 'private', first_name: 'x' }, from: { id: from, is_bot: false, first_name: 'x' }, text: '/start', entities: [{ type: 'bot_command', offset: 0, length: 6 }] },
    } as never)
    return sent
  }

  test('an admitted user gets the launch button; anyone else gets a generic refusal without one', async () => {
    const allowed = new Set([5n])
    const yes = await start(5, allowed)
    expect(JSON.stringify(yes[0]!.markup)).toContain('https://kitty.example.test')
    const no = await start(6, allowed)
    expect(no).toEqual([{ text: 'Kitty Manager is in a private alpha.', markup: undefined }])
    expect(JSON.stringify(no)).not.toContain('kitty.example.test')
    expect(JSON.stringify((await start(6))[0]!.markup)).toContain('https://kitty.example.test') // open mode
  })
})

const db = await openTestDb()

describe.skipIf(!db)('alpha allowlist enforcement (PostgreSQL)', () => {
  const base: AuthDeps = { db: db!, botToken: TEST_BOT_TOKEN, maxAgeSeconds: 300, sessionTtlSeconds: 3600, secureCookies: true }
  const open = createApp(base, { rateLimits: false })
  const restricted = createApp({ ...base, allowedTelegramIds: new Set([111n]) }, { rateLimits: false })
  type App = typeof open
  const call = (app: App, path: string, init: RequestInit = {}) => app.handle(new Request(`http://localhost${path}`, init))
  const login = (app: App, initData: string) => call(app, '/api/auth/telegram', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ initData }) })
  const cookieOf = (res: Response) => res.headers.get('set-cookie')!.split(';')[0]!

  beforeEach(async () => {
    await db!.delete(sessions)
    await db!.delete(authReplays)
    await db!.delete(users)
  })
  afterAll(async () => closeTestDb(db))

  test('readiness is 200 with a reachable database', async () => {
    const ok = await open.handle(new Request('http://localhost/api/ready'))
    expect([ok.status, await ok.json()]).toEqual([200, { status: 'ready' }])
  })

  test('an allowed id signs in; any other id is refused before any state is written', async () => {
    expect((await login(restricted, signInitData({ user: { id: 111 } }))).status).toBe(200)
    await db!.delete(sessions)
    await db!.delete(users)
    await db!.delete(authReplays)

    const denied = await login(restricted, signInitData({ user: { id: 222 } }))
    expect(denied.status).toBe(403)
    expect(await denied.json()).toEqual({ error: 'access_denied' })
    expect(denied.headers.get('set-cookie')).toBeNull()
    expect(await db!.select().from(users)).toEqual([])
    expect(await db!.select().from(sessions)).toEqual([])
    expect(await db!.select().from(authReplays)).toEqual([]) // not even a replay claim
  })

  test('the username is never an identity: a user claiming an allowed name but another id is refused', async () => {
    const res = await login(restricted, signInitData({ user: { id: 333, username: 'allowed_user', first_name: 'Allowed' } }))
    expect(res.status).toBe(403)
  })

  test('a forged payload is still rejected as before (the allowlist does not weaken initData checks)', async () => {
    const bad = signInitData({ user: { id: 111 } }).replace(/hash=[0-9a-f]+/, 'hash=' + '0'.repeat(64))
    expect((await login(restricted, bad)).status).toBe(401)
  })

  test('sessions issued before the allowlist was enabled stop working for everyone not on it', async () => {
    const mine = await login(open, signInitData({ user: { id: 111 } }))
    const other = await login(open, signInitData({ user: { id: 222 } }))
    const [mineCookie, otherCookie] = [cookieOf(mine), cookieOf(other)]
    for (const app of [open, restricted]) expect((await call(app, '/api/auth/me', { headers: { cookie: mineCookie } })).status).toBe(200)

    expect((await call(open, '/api/auth/me', { headers: { cookie: otherCookie } })).status).toBe(200)
    expect((await call(restricted, '/api/auth/me', { headers: { cookie: otherCookie } })).status).toBe(401)
    expect((await call(restricted, '/api/vault', { headers: { cookie: otherCookie } })).status).toBe(401)
    expect((await call(restricted, '/api/vault/entries', { headers: { cookie: otherCookie } })).status).toBe(401)
    // Nothing was deleted; only the check refuses the session.
    const [row] = await db!.select().from(users).where(eq(users.telegramId, 222n))
    expect((await db!.select().from(sessions).where(eq(sessions.userId, row!.id))).length).toBe(1)
  })
})

describe('readiness', () => {
  test('/api/health is liveness (no dependencies); /api/ready reflects the database and leaks nothing', async () => {
    const dead = createDb('postgres://nobody:nothing@127.0.0.1:1/none?sslmode=verify-full')
    const app = createApp({ db: dead, botToken: TEST_BOT_TOKEN, maxAgeSeconds: 300, sessionTtlSeconds: 60, secureCookies: true }, { rateLimits: false })
    const live = await app.handle(new Request('http://localhost/api/health'))
    expect([live.status, await live.json()]).toEqual([200, { status: 'ok' }])
    const ready = await app.handle(new Request('http://localhost/api/ready'))
    expect(ready.status).toBe(503)
    const text = await ready.text()
    expect(JSON.parse(text)).toEqual({ status: 'unavailable' })
    expect(ready.headers.get('cache-control')).toBe('no-store')

  })
})
