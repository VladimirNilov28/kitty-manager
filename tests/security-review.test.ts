import { afterAll, describe, expect, test } from 'bun:test'
import { resolve, sep } from 'node:path'
import { sql } from 'drizzle-orm'
import { createApp } from '../src/server'
import { createDb } from '../src/server/database'
import { resolveStaticPath } from '../src/server/routes/static'
import { errorReason } from '../src/server/error-reason'
import { productionConfigProblems, schemaProblems } from '../src/server/startup'
import { closeTestDb, createDatabase, databaseUrl, dropDatabase, newDatabaseName, openTestDb } from './helpers/db'

// Regression tests for the Phase 8 security review (docs/security-review.md).

// ---- an app whose database is unreachable: proves what is decided BEFORE any database access ----
const dead = createDb('postgres://nobody:nothing@127.0.0.1:1/none')
const deps = { db: dead, botToken: 'x', maxAgeSeconds: 300, sessionTtlSeconds: 60, secureCookies: true }
const appNoLimits = createApp(deps, { rateLimits: false })
const get = (app: typeof appNoLimits, path: string, init: RequestInit = {}) => app.handle(new Request('http://localhost' + path, init))

describe('static file serving (F-03)', () => {
  const root = resolve('/srv/app/dist')

  test('only real paths below the root resolve; traversal, NUL, backslash and bad encodings do not', () => {
    expect(resolveStaticPath('/assets/app.js', root)).toBe(root + sep + 'assets' + sep + 'app.js')
    for (const path of [
      '/../package.json',
      '/..%2fpackage.json',
      '/%2e%2e/package.json',
      '/assets/../../package.json',
      '/assets/%2e%2e/%2e%2e/package.json',
      '/%00',
      '/assets/x%00.js',
      '/..%5cpackage.json',
      '/%',
      '/%E0%A4%A',
      '/%c0%ae%c0%ae/package.json',
    ]) {
      const resolved = resolveStaticPath(path, root)
      expect([path, resolved === null || resolved.startsWith(root + sep)]).toEqual([path, true])
      if (path.includes('%00') || path.includes('%5c') || path === '/%' || path.startsWith('/%E0')) expect([path, resolved]).toEqual([path, null])
    }
  })

  test('hostile paths never produce a server error or an error message from the runtime', async () => {
    for (const path of ['/%', '/%E0%A4%A', '/%00', '/assets/x%00.js', '/..%2f..%2fpackage.json', '/..\\package.json']) {
      const res = await get(appNoLimits, path)
      const body = await res.text()
      expect([path, res.status < 500]).toEqual([path, true])
      expect(body).not.toContain('The argument')
      expect(body).not.toContain('"name": "kitty-manager"') // package.json is never served
    }
  })
})

describe('error responses and CORS (F-04, F-05)', () => {
  test('malformed requests get generic bodies; no framework or runtime text', async () => {
    const cases: [string, RequestInit][] = [
      ['/api/auth/telegram', { method: 'POST', body: '{bad', headers: { 'content-type': 'application/json' } }],
      ['/api/auth/telegram', { method: 'POST', body: 'x', headers: { 'content-type': 'text/plain' } }],
      ['/api/auth/telegram', { method: 'PUT', body: '{}', headers: { 'content-type': 'application/json' } }],
      ['/api/nope', {}],
      ['/api/vault', {}],
    ]
    for (const [path, init] of cases) {
      const res = await get(appNoLimits, path, init)
      const text = await res.text()
      expect(res.headers.get('content-type')).toContain('application/json')
      expect(JSON.parse(text)).toEqual({ error: expect.stringMatching(/^[a-z_]+$/) })
      expect(res.headers.get('cache-control')).toBe('no-store')
    }
  })

  test('there is no CORS: no allow-origin header, and a preflight is refused', async () => {
    const inits: RequestInit[] = [{ headers: { origin: 'https://evil.test' } }, { method: 'OPTIONS', headers: { origin: 'https://evil.test', 'access-control-request-method': 'POST' } }]
    for (const init of inits) {
      const res = await get(appNoLimits, '/api/vault', init)
      expect([...res.headers.keys()].filter((h) => h.startsWith('access-control-'))).toEqual([])
    }
    const preflight = await get(appNoLimits, '/api/vault', { method: 'OPTIONS', headers: { origin: 'https://evil.test' } })
    expect(preflight.status).toBe(404)
  })
})

describe('unauthenticated request flood (F-06)', () => {
  test('requests over the per-IP budget are refused before any session lookup', async () => {
    const limited = createApp(deps, {
      rateLimits: { authExchange: { limit: 100, windowMs: 60_000 }, apiIp: { limit: 3, windowMs: 60_000 }, vaultRead: { limit: 100, windowMs: 60_000 }, vaultWrite: { limit: 100, windowMs: 60_000 } },
    })
    const cookie = 'kitty_session=' + 'a'.repeat(43)
    const statuses: number[] = []
    for (let i = 0; i < 6; i++) statuses.push((await get(limited, '/api/vault', { headers: { cookie } })).status)
    // The first three reach the session lookup (the database here is unreachable: 500), the rest never do.
    expect(statuses).toEqual([500, 500, 500, 429, 429, 429])
    const refused = await get(limited, '/api/vault', { headers: { cookie } })
    expect(refused.headers.get('retry-after')).toMatch(/^\d+$/)
  })
})

describe('production configuration guard (F-07)', () => {
  const good = {
    DATABASE_URL: 'postgres://app@db/kitty?sslmode=verify-full',
    BOT_TOKEN: 't',
    WEBAPP_URL: 'https://kitty.example.test',
    TRUST_PROXY: 'true',
    ALPHA_ACCESS: 'allowlist',
    ALPHA_ALLOWED_TELEGRAM_IDS: '123456789',
  }

  test('a complete configuration passes; each unsafe deviation is named', () => {
    expect(productionConfigProblems(good)).toEqual([])
    expect(productionConfigProblems({ ...good, DATABASE_URL: undefined }).join()).toContain('DATABASE_URL')
    expect(productionConfigProblems({ ...good, COOKIE_SECURE: 'false' }).join()).toContain('COOKIE_SECURE')
    expect(productionConfigProblems({ ...good, BOT_TOKEN: '' }).join()).toContain('BOT_TOKEN')
    for (const sslmode of ['require', 'prefer', 'allow', 'disable', 'verify-ca', '']) {
      const url = sslmode ? `postgres://app@db/kitty?sslmode=${sslmode}` : 'postgres://app@db/kitty'
      expect([sslmode, productionConfigProblems({ ...good, DATABASE_URL: url }).join()]).toEqual([sslmode, expect.stringContaining('sslmode=verify-full')])
    }
    expect(productionConfigProblems({ ...good, TRUST_PROXY: undefined }).join()).toContain('TRUST_PROXY')
    expect(productionConfigProblems({ ...good, ALPHA_ACCESS: undefined }).join()).toContain('ALPHA_ACCESS')
    expect(productionConfigProblems({ ...good, ALPHA_ACCESS: 'open', ALPHA_ALLOWED_TELEGRAM_IDS: undefined })).toEqual([])
    for (const url of [undefined, 'http://kitty.example.test', 'not a url', 'ftp://x']) {
      expect(productionConfigProblems({ ...good, WEBAPP_URL: url }).join()).toContain('WEBAPP_URL')
    }
  })

  test('problems never echo configuration values', () => {
    const text = productionConfigProblems({ DATABASE_URL: '', BOT_TOKEN: 'secret-token-123', COOKIE_SECURE: 'false', WEBAPP_URL: 'http://secret.example' }).join('\n')
    expect(text).not.toContain('secret-token-123')
    expect(text).not.toContain('secret.example')
  })
})

const current = await openTestDb()

describe('schema self-check (F-08)', () => {
  const stale = newDatabaseName()
  const skip = !current
  afterAll(async () => {
    await closeTestDb(current)
    await dropDatabase(stale)
  })

  test.skipIf(skip)('a freshly migrated database is accepted', async () => {
    expect(await schemaProblems(current!)).toEqual([])
  })

  test.skipIf(skip)('an empty or stale database is refused with an actionable message', async () => {
    await createDatabase(stale)
    const staleDb = createDb(databaseUrl(stale).toString())
    try {
      expect((await schemaProblems(staleDb)).join(' ')).toContain('vaults_protect_keys')
      // a database from before the consolidation: old tables, legacy column, no recovery column
      await staleDb.execute(sql`create table vaults (id uuid, write_key_revision integer)`)
      const problems = (await schemaProblems(staleDb)).join(' ')
      expect(problems).toContain('recovery_envelope')
      expect(problems).toContain('write_key_revision')
      expect(problems).toContain('db:migrate')
    } finally {
      await staleDb.$client.end()
    }
  })
})

describe('failure reasons are specific and safe (startup and migration output)', () => {
  test('reports the class and the first code in the cause chain, never the message', () => {
    const tls = Object.assign(new Error('self-signed certificate in certificate chain: host db.internal.example'), { code: 'SELF_SIGNED_CERT_IN_CHAIN' })
    expect(errorReason(tls)).toBe('Error, SELF_SIGNED_CERT_IN_CHAIN')
    const wrapped = new Error('Failed query: select ... params: secret-value', { cause: Object.assign(new Error('permission denied for schema public'), { code: '42501' }) })
    expect(errorReason(wrapped)).toBe('Error, 42501')
    for (const text of [errorReason(tls), errorReason(wrapped)]) {
      expect(text).not.toContain('secret-value')
      expect(text).not.toContain('db.internal.example')
      expect(text).not.toContain('select')
    }
  })

  test('ignores unusable codes and non-errors', () => {
    expect(errorReason(new Error('x'))).toBe('Error')
    expect(errorReason(Object.assign(new Error('x'), { code: 'has spaces' }))).toBe('Error')
    expect(errorReason(Object.assign(new Error('x'), { code: 42 }))).toBe('Error')
    expect(errorReason('boom')).toBe('error')
    expect(errorReason(undefined)).toBe('error')
  })
})
