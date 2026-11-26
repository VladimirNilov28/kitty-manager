import { afterAll, beforeEach, describe, expect, test } from 'bun:test'
import { and, eq, sql } from 'drizzle-orm'
import { changeMasterPassword, createVault, decryptRecord, encryptRecord, unlockVault } from '../src/crypto'
import { fromBase64Url, toBase64Url } from '../src/crypto/encoding'
import { generateWriteKey, openWriteKey, sealWriteKey, signWrite, type WriteFields } from '../src/crypto/writeauth'
import { createApp, type AppOptions } from '../src/server'
import type { AuthDeps } from '../src/server/auth/service'
import { authReplays, sessions, users, vaultEntries, vaults } from '../src/server/database/schema'
import { DEFAULT_RATE_LIMITS } from '../src/server/security/rate-limit'
import { DEFAULT_VAULT_LIMITS } from '../src/server/vault/validation'
import { closeTestDb, openTestDb } from './helpers/db'
import { signInitData, TEST_BOT_TOKEN } from './helpers/telegram'

const db = await openTestDb()

/** KDF cost at the server's accepted floor (OWASP minimum) so fixtures stay cheap yet valid. */
const FLOOR = { memoryKiB: 19456, iterations: 2, parallelism: 1 }
const enc = (text: string) => new TextEncoder().encode(text)
const dec = (bytes: Uint8Array) => new TextDecoder().decode(bytes)

type Json = Record<string, any>

describe.skipIf(!db)('vault API (PostgreSQL)', () => {
  const deps: AuthDeps = {
    db: db!,
    botToken: TEST_BOT_TOKEN,
    maxAgeSeconds: 300,
    sessionTtlSeconds: 3600,
    secureCookies: true,
  }
  const makeApp = (options: AppOptions = {}) => createApp(deps, { rateLimits: false, ...options })
  const app = makeApp()

  /** Write signers of the vaults created through `initVault`, by session cookie (the legitimate client). */
  const signers = new Map<string, { vaultId: string; signingKey: CryptoKey }>()

  /**
   * Like the real client: mutations of a cookie's vault carry a single-use challenge and a signature.
   * Requests that are not well-formed mutations, or that already carry headers, are sent as they are.
   */
  async function autoProof(
    target: ReturnType<typeof makeApp>,
    method: string,
    path: string,
    opts: { cookie?: string; body?: unknown; headers?: Record<string, string> },
  ): Promise<Record<string, string> | undefined> {
    const signer = opts.cookie ? signers.get(opts.cookie) : undefined
    if (!signer || method === 'GET' || opts.headers?.['x-kitty-signature']) return undefined
    const url = new URL('http://localhost' + path)
    const body = (typeof opts.body === 'object' && opts.body !== null ? opts.body : {}) as Json
    let fields: Omit<WriteFields, 'vaultId' | 'challenge'> | null = null
    if (method === 'POST' && url.pathname === '/api/vault/entries' && typeof body.id === 'string' && typeof body.envelope === 'string') {
      fields = { op: 'create-entry', recordId: body.id, expectedRevision: 0, payload: body.envelope }
    } else if (method === 'PUT' && /^\/api\/vault\/entries\/[^/]+$/.test(url.pathname) && typeof body.envelope === 'string') {
      fields = { op: 'update-entry', recordId: url.pathname.split('/').pop()!, expectedRevision: body.expectedRevision, payload: body.envelope }
    } else if (method === 'DELETE' && /^\/api\/vault\/entries\/[^/]+$/.test(url.pathname)) {
      fields = { op: 'delete-entry', recordId: url.pathname.split('/').pop()!, expectedRevision: Number(url.searchParams.get('expectedRevision')), payload: '' }
    } else if (method === 'PUT' && url.pathname === '/api/vault/wrapped-key' && typeof body.wrappedKey === 'string') {
      fields = { op: 'replace-wrapped-key', recordId: '', expectedRevision: body.expectedRevision, payload: body.wrappedKey }
    }
    if (!fields) return undefined
    try {
      const res = await target.handle(new Request('http://localhost/api/vault/challenges', { method: 'POST', headers: { cookie: opts.cookie! } }))
      if (res.status !== 200) return undefined
      const { challenge } = (await res.json()) as Json
      const signature = await signWrite(signer.signingKey, { ...fields, vaultId: signer.vaultId, challenge })
      return { 'x-kitty-challenge': challenge, 'x-kitty-signature': signature }
    } catch {
      return undefined // not a well-formed mutation (bad revision, ...): let the server reject it
    }
  }

  async function call(
    target: ReturnType<typeof makeApp>,
    method: string,
    path: string,
    opts: { cookie?: string; body?: unknown; headers?: Record<string, string> } = {},
  ) {
    const hasBody = opts.body !== undefined
    const proof = await autoProof(target, method, path, opts)
    return target.handle(
      new Request(`http://localhost${path}`, {
        method,
        headers: {
          ...(hasBody ? { 'content-type': 'application/json' } : {}),
          ...(opts.cookie ? { cookie: opts.cookie } : {}),
          ...proof,
          ...opts.headers,
        },
        body: !hasBody ? undefined : typeof opts.body === 'string' ? opts.body : JSON.stringify(opts.body),
      }),
    )
  }

  async function loginAs(telegramId: number, target = app): Promise<string> {
    const res = await call(target, 'POST', '/api/auth/telegram', {
      body: { initData: signInitData({ user: { id: telegramId }, extra: { query_id: crypto.randomUUID() } }) },
    })
    expect(res.status).toBe(200)
    return res.headers.get('set-cookie')!.split(';')[0]!
  }

  /** A real client-side vault: wrapped key, DEK and write key pair, produced by src/crypto. */
  async function clientVault(password = 'correct horse battery staple') {
    const vaultId = crypto.randomUUID()
    const { wrappedKey, key } = await createVault(password, vaultId, { kdfParams: FLOOR })
    const generated = await generateWriteKey()
    const sealedWriteKey = await sealWriteKey(key, vaultId, generated)
    const { signingKey } = await openWriteKey(key, vaultId, sealedWriteKey)
    return { vaultId, wrappedKey, key, password, signingKey, writeKey: toBase64Url(generated.spki), sealedWriteKey }
  }
  type ClientVault = Awaited<ReturnType<typeof clientVault>>
  const vaultBody = (v: ClientVault) => ({ id: v.vaultId, wrappedKey: v.wrappedKey, writeKey: v.writeKey, sealedWriteKey: v.sealedWriteKey })

  async function initVault(cookie: string, target = app) {
    const v = await clientVault()
    const res = await call(target, 'POST', '/api/vault', { cookie, body: vaultBody(v) })
    expect(res.status).toBe(201)
    signers.set(cookie, { vaultId: v.vaultId, signingKey: v.signingKey })
    return v
  }

  async function putEntry(cookie: string, v: ClientVault, text = 'secret note', target = app) {
    const id = crypto.randomUUID()
    const envelope = await encryptRecord(v.key, { vaultId: v.vaultId, recordId: id }, enc(text))
    const res = await call(target, 'POST', '/api/vault/entries', { cookie, body: { id, envelope } })
    expect(res.status).toBe(201)
    return { id, envelope, res }
  }

  beforeEach(async () => {
    signers.clear()
    await db!.delete(vaultEntries)
    await db!.delete(vaults)
    await db!.delete(sessions)
    await db!.delete(authReplays)
    await db!.delete(users)
  })
  afterAll(async () => {
    await closeTestDb(db)
  })

  describe('authentication and response headers', () => {
    const endpoints: [string, string, unknown?][] = [
      ['GET', '/api/vault'],
      ['POST', '/api/vault', {}],
      ['PUT', '/api/vault/wrapped-key', {}],
      ['GET', '/api/vault/entries'],
      ['GET', `/api/vault/entries/${crypto.randomUUID()}`],
      ['POST', '/api/vault/entries', {}],
      ['PUT', `/api/vault/entries/${crypto.randomUUID()}`, {}],
      ['DELETE', `/api/vault/entries/${crypto.randomUUID()}?expectedRevision=1`],
    ]

    test('every endpoint requires a session', async () => {
      for (const [method, path, body] of endpoints) {
        const res = await call(app, method, path, { body })
        expect([method, path, res.status]).toEqual([method, path, 401])
        const bad = await call(app, method, path, { body, cookie: 'kitty_session=forged-token' })
        expect(bad.status).toBe(401)
      }
    })

    test('responses carry Cache-Control: no-store (success and error)', async () => {
      const cookie = await loginAs(1)
      const v = await initVault(cookie)
      const { id } = await putEntry(cookie, v)
      const responses = [
        await call(app, 'GET', '/api/vault'), // 401
        await call(app, 'GET', '/api/vault', { cookie }), // 200
        await call(app, 'GET', `/api/vault/entries/${crypto.randomUUID()}`, { cookie }), // 404
        await call(app, 'POST', '/api/vault', { cookie, body: vaultBody(v) }), // 409
        await call(app, 'POST', '/api/vault/entries', { cookie, body: {} }), // 400
        await call(app, 'DELETE', `/api/vault/entries/${id}?expectedRevision=1`, { cookie }), // 204
        await call(app, 'GET', '/api/nope'), // 404
      ]
      expect(responses.map((r) => r.status)).toEqual([401, 200, 404, 409, 400, 204, 404])
      for (const res of responses) expect(res.headers.get('cache-control')).toBe('no-store')
    })
  })

  describe('vault initialisation', () => {
    test('GET is 404 before initialisation, then returns the stored wrapped key', async () => {
      const cookie = await loginAs(1)
      expect((await call(app, 'GET', '/api/vault', { cookie })).status).toBe(404)
      const v = await initVault(cookie)
      const res = await call(app, 'GET', '/api/vault', { cookie })
      expect(res.status).toBe(200)
      const { vault } = (await res.json()) as Json
      expect(vault).toMatchObject({ id: v.vaultId, wrappedKey: v.wrappedKey, wrappedKeyRevision: 1, formatVersion: 1 })
      expect(Object.keys(vault).sort()).toEqual(
        ['createdAt', 'formatVersion', 'id', 'recoveryEnvelope', 'recoveryRevision', 'sealedWriteKey', 'updatedAt', 'wrappedKey', 'wrappedKeyRevision', 'writeKey'],
      )
    })

    test('the returned wrapped key unlocks with the master password and nothing else is stored', async () => {
      const cookie = await loginAs(1)
      const v = await initVault(cookie)
      const { vault } = (await (await call(app, 'GET', '/api/vault', { cookie })).json()) as Json
      const key = await unlockVault(v.password, vault.id, vault.wrappedKey)
      const id = crypto.randomUUID()
      const envelope = await encryptRecord(v.key, { vaultId: v.vaultId, recordId: id }, enc('round trip'))
      expect(dec(await decryptRecord(key, { vaultId: v.vaultId, recordId: id }, envelope))).toBe('round trip')
      const [row] = await db!.select().from(vaults)
      expect(Object.keys(row!).sort()).toEqual(
        ['createdAt', 'formatVersion', 'id', 'ownerId', 'recoveryEnvelope', 'recoveryRevision', 'sealedWriteKey', 'updatedAt', 'wrappedKey', 'wrappedKeyRevision', 'writeKey'],
      )
    })

    test('a second initialisation is rejected and does not overwrite the vault', async () => {
      const cookie = await loginAs(1)
      const first = await initVault(cookie)
      const other = await clientVault('another password')
      const res = await call(app, 'POST', '/api/vault', { cookie, body: vaultBody(other) })
      expect(res.status).toBe(409)
      const [row] = await db!.select().from(vaults)
      expect(row!.id).toBe(first.vaultId)
      expect(row!.wrappedKey).toBe(first.wrappedKey)
    })

    test('concurrent initialisation: exactly one request wins', async () => {
      const cookie = await loginAs(1)
      const candidates = await Promise.all(Array.from({ length: 8 }, () => clientVault()))
      const results = await Promise.all(
        candidates.map((c) => call(app, 'POST', '/api/vault', { cookie, body: vaultBody(c) })),
      )
      expect(results.filter((r) => r.status === 201)).toHaveLength(1)
      expect(results.filter((r) => r.status === 409)).toHaveLength(7)
      expect(await db!.select().from(vaults)).toHaveLength(1)
    })

    test('two users get independent vaults, even when they send the same vault id', async () => {
      const alice = await loginAs(1001)
      const bob = await loginAs(2002)
      const a = await clientVault('alice password')
      const b = await clientVault('bob password')
      expect((await call(app, 'POST', '/api/vault', { cookie: alice, body: vaultBody(a) })).status).toBe(201)
      // Bob re-uses Alice's vault id: no collision, no information about Alice's vault.
      const bobRes = await call(app, 'POST', '/api/vault', { cookie: bob, body: { ...vaultBody(b), id: a.vaultId } })
      expect(bobRes.status).toBe(201)
      const fetchVault = async (cookie: string) => ((await (await call(app, 'GET', '/api/vault', { cookie })).json()) as Json).vault
      expect((await fetchVault(alice)).wrappedKey).toBe(a.wrappedKey)
      expect((await fetchVault(bob)).wrappedKey).toBe(b.wrappedKey)
    })

    test('rejects malformed vault ids and wrapped keys', async () => {
      const cookie = await loginAs(1)
      const v = await clientVault()
      const upper = v.vaultId.toUpperCase()
      const uuidV1 = '6ba7b810-9dad-11d1-80b4-00c04fd430c8'
      for (const id of [upper, uuidV1, 'not-a-uuid', '', 123, null]) {
        const res = await call(app, 'POST', '/api/vault', { cookie, body: { ...vaultBody(v), id } })
        expect([id, res.status]).toEqual([id, 400])
      }
      const bytes = fromBase64Url(v.wrappedKey, 1024)
      const cases: [string, string][] = [
        ['garbage', 'invalid_envelope'],
        [toBase64Url(bytes.slice(0, 88)), 'invalid_envelope'],
        [toBase64Url(Uint8Array.from(bytes, (b, i) => (i === 0 ? 2 : b))), 'unsupported_version'],
        [v.wrappedKey + '=', 'invalid_envelope'],
      ]
      for (const [wrappedKey, error] of cases) {
        const res = await call(app, 'POST', '/api/vault', { cookie, body: { ...vaultBody(v), wrappedKey } })
        expect(res.status).toBe(400)
        expect(await res.json()).toEqual({ error })
      }
      expect(await db!.select().from(vaults)).toHaveLength(0)
    })

    test('rejects KDF parameters below the floor or above the ceiling', async () => {
      const cookie = await loginAs(1)
      const k = await clientVault()
      const weak = await createVault('pw', crypto.randomUUID(), {
        kdfParams: { memoryKiB: 8, iterations: 1, parallelism: 1 },
        kdfLimits: { minMemoryKiB: 8, maxMemoryKiB: 1024, minIterations: 1, maxIterations: 4 },
      })
      const res = await call(app, 'POST', '/api/vault', { cookie, body: { ...vaultBody(k), id: crypto.randomUUID(), wrappedKey: weak.wrappedKey } })
      expect(res.status).toBe(400)
      expect(await res.json()).toEqual({ error: 'invalid_kdf_params' })

      const v = await clientVault()
      const bytes = fromBase64Url(v.wrappedKey, 1024)
      new DataView(bytes.buffer).setUint32(3, 0xffffffff)
      const huge = await call(app, 'POST', '/api/vault', { cookie, body: { ...vaultBody(v), wrappedKey: toBase64Url(bytes) } })
      expect(huge.status).toBe(400)
    })
  })

  describe('wrapped key replacement (optimistic concurrency)', () => {
    test('replaces the key with the right revision; stale revisions conflict', async () => {
      const cookie = await loginAs(1)
      const v = await initVault(cookie)
      const rotated = await changeMasterPassword(
        { currentPassword: v.password, newPassword: 'new password', vaultId: v.vaultId, wrappedKey: v.wrappedKey },
        { kdfParams: FLOOR },
      )
      const ok = await call(app, 'PUT', '/api/vault/wrapped-key', { cookie, body: { wrappedKey: rotated, expectedRevision: 1 } })
      expect(ok.status).toBe(200)
      const { vault } = (await ok.json()) as Json
      expect(vault).toMatchObject({ wrappedKey: rotated, wrappedKeyRevision: 2 })

      const stale = await call(app, 'PUT', '/api/vault/wrapped-key', { cookie, body: { wrappedKey: rotated, expectedRevision: 1 } })
      expect(stale.status).toBe(409)
      expect(await stale.json()).toEqual({ error: 'conflict', currentRevision: 2 })
      const [row] = await db!.select().from(vaults)
      expect(row!.wrappedKey).toBe(rotated)
      expect(row!.wrappedKeyRevision).toBe(2)
    })

    test('master password rotation end to end: entries stay readable, old password stops working', async () => {
      const cookie = await loginAs(1)
      const v = await initVault(cookie)
      const { id, envelope } = await putEntry(cookie, v, 'survives rotation')
      const rotated = await changeMasterPassword(
        { currentPassword: v.password, newPassword: 'new password', vaultId: v.vaultId, wrappedKey: v.wrappedKey },
        { kdfParams: FLOOR },
      )
      await call(app, 'PUT', '/api/vault/wrapped-key', { cookie, body: { wrappedKey: rotated, expectedRevision: 1 } })

      const { vault } = (await (await call(app, 'GET', '/api/vault', { cookie })).json()) as Json
      const key = await unlockVault('new password', vault.id, vault.wrappedKey)
      const { entry } = (await (await call(app, 'GET', `/api/vault/entries/${id}`, { cookie })).json()) as Json
      expect(entry.envelope).toBe(envelope) // records were not re-encrypted
      expect(dec(await decryptRecord(key, { vaultId: vault.id, recordId: id }, entry.envelope))).toBe('survives rotation')
      await expect(unlockVault(v.password, vault.id, vault.wrappedKey)).rejects.toMatchObject({ code: 'decryption_failed' })
    })

    test('concurrent replacements with the same revision: one wins', async () => {
      const cookie = await loginAs(1)
      const v = await initVault(cookie)
      const keys = await Promise.all(
        Array.from({ length: 6 }, (_, i) =>
          changeMasterPassword(
            { currentPassword: v.password, newPassword: `new password ${i}`, vaultId: v.vaultId, wrappedKey: v.wrappedKey },
            { kdfParams: FLOOR },
          ),
        ),
      )
      const results = await Promise.all(
        keys.map((wrappedKey) => call(app, 'PUT', '/api/vault/wrapped-key', { cookie, body: { wrappedKey, expectedRevision: 1 } })),
      )
      expect(results.filter((r) => r.status === 200)).toHaveLength(1)
      expect(results.filter((r) => r.status === 409)).toHaveLength(5)
      const [row] = await db!.select().from(vaults)
      expect(row!.wrappedKeyRevision).toBe(2)
    })

    test('404 without a vault; invalid keys and revisions are rejected', async () => {
      const cookie = await loginAs(1)
      const v = await clientVault()
      const body = { wrappedKey: v.wrappedKey, expectedRevision: 1 }
      expect((await call(app, 'PUT', '/api/vault/wrapped-key', { cookie, body })).status).toBe(404)
      await call(app, 'POST', '/api/vault', { cookie, body: vaultBody(v) })
      for (const bad of [
        { ...body, wrappedKey: 'garbage' },
        { ...body, expectedRevision: 0 },
        { ...body, expectedRevision: -1 },
        { ...body, expectedRevision: 1.5 },
        { wrappedKey: v.wrappedKey },
        { ...body, ownerId: crypto.randomUUID() },
      ]) {
        const res = await call(app, 'PUT', '/api/vault/wrapped-key', { cookie, body: bad })
        expect([JSON.stringify(bad).slice(0, 40), res.status]).toEqual([JSON.stringify(bad).slice(0, 40), 400])
      }
    })

    test("a user cannot replace another user's wrapped key", async () => {
      const alice = await loginAs(1001)
      const bob = await loginAs(2002)
      const a = await initVault(alice)
      const b = await clientVault('bob')
      const res = await call(app, 'PUT', '/api/vault/wrapped-key', { cookie: bob, body: { wrappedKey: b.wrappedKey, expectedRevision: 1 } })
      expect(res.status).toBe(404) // Bob has no vault; nothing about Alice's is revealed
      const [row] = await db!.select().from(vaults)
      expect(row!.wrappedKey).toBe(a.wrappedKey)
      expect(row!.wrappedKeyRevision).toBe(1)
    })
  })

  describe('encrypted entries', () => {
    test('create, list, read, update and delete with real client-side encryption', async () => {
      const cookie = await loginAs(1)
      const v = await initVault(cookie)
      const { id, envelope, res } = await putEntry(cookie, v, 'v1 secret')
      const created = ((await res.json()) as Json).entry
      expect(created).toMatchObject({ id, envelope, revision: 1, formatVersion: 1 })
      expect(Object.keys(created).sort()).toEqual(['createdAt', 'envelope', 'formatVersion', 'id', 'revision', 'updatedAt'])

      const list = (await (await call(app, 'GET', '/api/vault/entries', { cookie })).json()) as Json
      expect(list.entries).toHaveLength(1)
      expect(list.nextCursor).toBeNull()

      const ctx = { vaultId: v.vaultId, recordId: id }
      const read = ((await (await call(app, 'GET', `/api/vault/entries/${id}`, { cookie })).json()) as Json).entry
      expect(dec(await decryptRecord(v.key, ctx, read.envelope))).toBe('v1 secret')

      const envelope2 = await encryptRecord(v.key, ctx, enc('v2 secret'))
      const upd = await call(app, 'PUT', `/api/vault/entries/${id}`, { cookie, body: { envelope: envelope2, expectedRevision: 1 } })
      expect(upd.status).toBe(200)
      const updated = ((await upd.json()) as Json).entry
      expect(updated).toMatchObject({ revision: 2, envelope: envelope2, createdAt: created.createdAt })
      expect(new Date(updated.updatedAt) >= new Date(created.updatedAt)).toBe(true)
      expect(dec(await decryptRecord(v.key, ctx, updated.envelope))).toBe('v2 secret')

      const del = await call(app, 'DELETE', `/api/vault/entries/${id}?expectedRevision=2`, { cookie })
      expect(del.status).toBe(204)
      expect((await call(app, 'GET', `/api/vault/entries/${id}`, { cookie })).status).toBe(404)
      expect(await db!.select().from(vaultEntries)).toHaveLength(0)
    })

    test('the database only ever holds ciphertext', async () => {
      const cookie = await loginAs(1)
      const v = await initVault(cookie)
      await putEntry(cookie, v, 'hunter2-PLAINTEXT-MARKER')
      const dump = JSON.stringify(await db!.select().from(vaultEntries)) + JSON.stringify(await db!.select().from(vaults))
      expect(dump).not.toContain('PLAINTEXT-MARKER')
      expect(dump).not.toContain(v.password)
    })

    test('plaintext fields and client-chosen owners are rejected, not ignored', async () => {
      const cookie = await loginAs(1)
      const v = await initVault(cookie)
      const id = crypto.randomUUID()
      const envelope = await encryptRecord(v.key, { vaultId: v.vaultId, recordId: id }, enc('x'))
      for (const extra of [
        { username: 'alice' },
        { password: 'hunter2' },
        { url: 'https://example.com' },
        { notes: 'n' },
        { title: 't' },
        { ownerId: crypto.randomUUID() },
        { vaultId: v.vaultId },
        { masterPassword: 'pw' },
        { dek: 'AAAA' },
      ]) {
        const res = await call(app, 'POST', '/api/vault/entries', { cookie, body: { id, envelope, ...extra } })
        expect([Object.keys(extra)[0], res.status]).toEqual([Object.keys(extra)[0], 400])
      }
      expect(await db!.select().from(vaultEntries)).toHaveLength(0)
    })

    test('creating needs a vault and a unique id', async () => {
      const cookie = await loginAs(1)
      const v = await clientVault()
      const id = crypto.randomUUID()
      const envelope = await encryptRecord(v.key, { vaultId: v.vaultId, recordId: id }, enc('x'))
      expect((await call(app, 'POST', '/api/vault/entries', { cookie, body: { id, envelope } })).status).toBe(404)
      await call(app, 'POST', '/api/vault', { cookie, body: vaultBody(v) })
      signers.set(cookie, { vaultId: v.vaultId, signingKey: v.signingKey })
      expect((await call(app, 'POST', '/api/vault/entries', { cookie, body: { id, envelope } })).status).toBe(201)
      expect((await call(app, 'POST', '/api/vault/entries', { cookie, body: { id, envelope } })).status).toBe(409)
      expect(await db!.select().from(vaultEntries)).toHaveLength(1)
    })

    test('listing is paginated by id cursor', async () => {
      const cookie = await loginAs(1)
      const v = await initVault(cookie)
      const ids = new Set<string>()
      for (let i = 0; i < 5; i++) ids.add((await putEntry(cookie, v, `n${i}`)).id)
      const seen: string[] = []
      let cursor: string | null = null
      let pages = 0
      do {
        const url: string = `/api/vault/entries?limit=2${cursor ? `&after=${cursor}` : ''}`
        const page = (await (await call(app, 'GET', url, { cookie })).json()) as Json
        seen.push(...page.entries.map((e: Json) => e.id))
        cursor = page.nextCursor
        pages++
      } while (cursor)
      expect(pages).toBe(3)
      expect(new Set(seen)).toEqual(ids)
      expect(seen).toEqual([...seen].sort())
      for (const bad of ['limit=0', 'limit=abc', 'after=nope', 'limit=99999']) {
        const res = await call(app, 'GET', `/api/vault/entries?${bad}`, { cookie })
        expect([bad, res.status]).toEqual([bad, bad === 'limit=99999' ? 400 : 400])
      }
    })
  })

  describe('authorization (IDOR)', () => {
    test('another user can neither read, update nor delete a record, and cannot tell it exists', async () => {
      const alice = await loginAs(1001)
      const bob = await loginAs(2002)
      const a = await initVault(alice)
      await initVault(bob)
      const { id, envelope } = await putEntry(alice, a, 'alice only')

      const absent = crypto.randomUUID()
      const bobEnvelope = await encryptRecord((await clientVault()).key, { vaultId: 'x', recordId: id }, enc('evil'))
      const attempts: [string, string, unknown?][] = [
        ['GET', `/api/vault/entries/`],
        ['PUT', `/api/vault/entries/`, { envelope: bobEnvelope, expectedRevision: 1 }],
        ['DELETE', `/api/vault/entries/`],
      ]
      for (const [method, base, body] of attempts) {
        const suffix = (target: string) => (method === 'DELETE' ? `${target}?expectedRevision=1` : target)
        const foreign = await call(app, method, suffix(base + id), { cookie: bob, body })
        const missing = await call(app, method, suffix(base + absent), { cookie: bob, body })
        expect([method, foreign.status]).toEqual([method, 404])
        expect(foreign.status).toBe(missing.status)
        expect(await foreign.text()).toBe(await missing.text()) // identical: existence is not leaked
      }

      const [row] = await db!.select().from(vaultEntries).where(eq(vaultEntries.id, id))
      expect(row).toMatchObject({ envelope, revision: 1 })
      const bobList = (await (await call(app, 'GET', '/api/vault/entries', { cookie: bob })).json()) as Json
      expect(bobList.entries).toEqual([])
    })

    test("using another user's record id when creating makes an independent record", async () => {
      const alice = await loginAs(1001)
      const bob = await loginAs(2002)
      const a = await initVault(alice)
      const b = await initVault(bob)
      const { id, envelope } = await putEntry(alice, a, 'alice only')
      const bobEnvelope = await encryptRecord(b.key, { vaultId: b.vaultId, recordId: id }, enc('bob data'))
      expect((await call(app, 'POST', '/api/vault/entries', { cookie: bob, body: { id, envelope: bobEnvelope } })).status).toBe(201)
      const aliceView = ((await (await call(app, 'GET', `/api/vault/entries/${id}`, { cookie: alice })).json()) as Json).entry
      expect(aliceView.envelope).toBe(envelope)
      expect(aliceView.revision).toBe(1)
    })

    test('forged identity hints are ignored: identity only comes from the session', async () => {
      const alice = await loginAs(1001)
      const bob = await loginAs(2002)
      const a = await initVault(alice)
      await initVault(bob)
      const { id } = await putEntry(alice, a)
      const aliceDbId = (await db!.select().from(users).where(eq(users.telegramId, 1001n)))[0]!.id
      const res = await call(app, 'GET', `/api/vault/entries/${id}?ownerId=${aliceDbId}&userId=${aliceDbId}&telegramId=1001`, {
        cookie: bob,
        headers: { 'x-user-id': aliceDbId, 'x-telegram-id': '1001', 'x-owner-id': aliceDbId },
      })
      expect(res.status).toBe(404)
      // Unknown query parameters (such as an owner id) are rejected by the strict query schema.
      expect((await call(app, 'GET', `/api/vault/entries?ownerId=${aliceDbId}`, { cookie: bob })).status).toBe(400)
      const list = (await (await call(app, 'GET', '/api/vault/entries', { cookie: bob })).json()) as Json
      expect(list.entries).toEqual([])
    })

    test('a stored record swapped by the server is detected by the client, not the server', async () => {
      // Documented limitation: the server cannot verify AAD binding; the client must.
      const cookie = await loginAs(1)
      const v = await initVault(cookie)
      const a = await putEntry(cookie, v, 'record A')
      const b = await putEntry(cookie, v, 'record B')
      const swap = await call(app, 'PUT', `/api/vault/entries/${b.id}`, { cookie, body: { envelope: a.envelope, expectedRevision: 1 } })
      expect(swap.status).toBe(200) // structurally valid, so the server stores it
      const { entry } = (await (await call(app, 'GET', `/api/vault/entries/${b.id}`, { cookie })).json()) as Json
      await expect(decryptRecord(v.key, { vaultId: v.vaultId, recordId: b.id }, entry.envelope)).rejects.toMatchObject({
        code: 'decryption_failed',
      })
    })
  })

  describe('validation', () => {
    async function setup() {
      const cookie = await loginAs(1)
      const v = await initVault(cookie)
      const id = crypto.randomUUID()
      const envelope = await encryptRecord(v.key, { vaultId: v.vaultId, recordId: id }, enc('x'))
      return { cookie, v, id, envelope }
    }
    const post = (cookie: string, body: unknown) => call(app, 'POST', '/api/vault/entries', { cookie, body })

    test('malformed envelopes are rejected with a stable error code', async () => {
      const { cookie, id, envelope } = await setup()
      const bytes = fromBase64Url(envelope, 1 << 20)
      const cases: [string, string, number][] = [
        ['', 'bad_request', 400],
        ['garbage!!', 'invalid_envelope', 400],
        [envelope + '=', 'invalid_envelope', 400],
        [envelope.slice(0, 10), 'invalid_envelope', 400],
        [toBase64Url(bytes.slice(0, 20)), 'invalid_envelope', 400],
        [toBase64Url(Uint8Array.from(bytes, (b, i) => (i === 0 ? 2 : b))), 'unsupported_version', 400],
        [toBase64Url(Uint8Array.from(bytes, (b, i) => (i === 1 ? 9 : b))), 'unsupported_version', 400],
      ]
      for (const [candidate, error, status] of cases) {
        const res = await post(cookie, { id, envelope: candidate })
        expect([candidate.slice(0, 12), res.status]).toEqual([candidate.slice(0, 12), status])
        expect(await res.json()).toEqual({ error })
      }
      expect(await db!.select().from(vaultEntries)).toHaveLength(0)
    })

    test('oversized envelopes are rejected (field cap, request cap)', async () => {
      const { cookie, id, v } = await setup()
      const big = await encryptRecord(v.key, { vaultId: v.vaultId, recordId: id }, new Uint8Array(DEFAULT_VAULT_LIMITS.maxEnvelopeBytes))
      const tooBig = await post(cookie, { id, envelope: big })
      expect(tooBig.status).toBe(413)
      expect(await tooBig.json()).toEqual({ error: 'payload_too_large' })

      const hugeBody = JSON.stringify({ id, envelope: 'A'.repeat(300_000) })
      const huge = await call(app, 'POST', '/api/vault/entries', {
        cookie,
        body: hugeBody,
        headers: { 'content-length': String(hugeBody.length) },
      })
      expect(huge.status).toBe(413)
      const overLimit = await post(cookie, { id, envelope: 'A'.repeat(100_000) })
      expect(overLimit.status).toBe(413) // above the 64 KiB record limit
      const beyondSchema = await post(cookie, { id, envelope: 'A'.repeat(140_000) })
      expect(beyondSchema.status).toBe(400) // above the hard schema maximum
      expect(await db!.select().from(vaultEntries)).toHaveLength(0)
    })

    test('the largest allowed envelope is accepted', async () => {
      const { cookie, id, v } = await setup()
      const max = await encryptRecord(v.key, { vaultId: v.vaultId, recordId: id }, new Uint8Array(DEFAULT_VAULT_LIMITS.maxEnvelopeBytes - 30))
      expect((await post(cookie, { id, envelope: max })).status).toBe(201)
    })

    test('malformed ids, JSON and revisions', async () => {
      const { cookie, id, envelope } = await setup()
      for (const badId of [id.toUpperCase(), 'x', '', 5, null, '6ba7b810-9dad-11d1-80b4-00c04fd430c8']) {
        expect((await post(cookie, { id: badId, envelope })).status).toBe(400)
      }
      expect((await call(app, 'POST', '/api/vault/entries', { cookie, body: '{"id": ' })).status).toBe(400)
      expect((await call(app, 'POST', '/api/vault/entries', { cookie, body: 'null' })).status).toBe(400)
      expect((await call(app, 'POST', '/api/vault/entries', { cookie, body: '[]' })).status).toBe(400)
      // malformed path ids look like "not found"
      for (const method of ['GET', 'PUT', 'DELETE']) {
        const res = await call(app, method, `/api/vault/entries/not-a-uuid${method === 'DELETE' ? '?expectedRevision=1' : ''}`, {
          cookie,
          body: method === 'PUT' ? { envelope, expectedRevision: 1 } : undefined,
        })
        expect([method, res.status]).toEqual([method, 404])
      }
      await post(cookie, { id, envelope })
      for (const expectedRevision of [0, -1, 1.5, 'x', null, 2 ** 31]) {
        const res = await call(app, 'PUT', `/api/vault/entries/${id}`, { cookie, body: { envelope, expectedRevision } })
        expect([String(expectedRevision), res.status]).toEqual([String(expectedRevision), 400])
      }
      for (const q of ['', '?expectedRevision=0', '?expectedRevision=-1', '?expectedRevision=abc', '?expectedRevision=99999999999']) {
        const res = await call(app, 'DELETE', `/api/vault/entries/${id}${q}`, { cookie })
        expect([q, res.status]).toEqual([q, 400])
      }
    })
  })

  describe('revisions and concurrency', () => {
    test('stale updates and deletes conflict and leave the record untouched', async () => {
      const cookie = await loginAs(1)
      const v = await initVault(cookie)
      const { id } = await putEntry(cookie, v, 'v1')
      const ctx = { vaultId: v.vaultId, recordId: id }
      const e2 = await encryptRecord(v.key, ctx, enc('v2'))
      expect((await call(app, 'PUT', `/api/vault/entries/${id}`, { cookie, body: { envelope: e2, expectedRevision: 1 } })).status).toBe(200)

      // A second device still holding revision 1:
      const e3 = await encryptRecord(v.key, ctx, enc('lost update'))
      const stale = await call(app, 'PUT', `/api/vault/entries/${id}`, { cookie, body: { envelope: e3, expectedRevision: 1 } })
      expect(stale.status).toBe(409)
      expect(await stale.json()).toEqual({ error: 'conflict', currentRevision: 2 })
      const staleDel = await call(app, 'DELETE', `/api/vault/entries/${id}?expectedRevision=1`, { cookie })
      expect(staleDel.status).toBe(409)
      expect(await staleDel.json()).toEqual({ error: 'conflict', currentRevision: 2 })

      const { entry } = (await (await call(app, 'GET', `/api/vault/entries/${id}`, { cookie })).json()) as Json
      expect(entry.envelope).toBe(e2)
      expect(entry.revision).toBe(2)
    })

    test('updating or deleting a missing record is 404', async () => {
      const cookie = await loginAs(1)
      const v = await initVault(cookie)
      const id = crypto.randomUUID()
      const envelope = await encryptRecord(v.key, { vaultId: v.vaultId, recordId: id }, enc('x'))
      expect((await call(app, 'PUT', `/api/vault/entries/${id}`, { cookie, body: { envelope, expectedRevision: 1 } })).status).toBe(404)
      expect((await call(app, 'DELETE', `/api/vault/entries/${id}?expectedRevision=1`, { cookie })).status).toBe(404)
    })

    test('concurrent updates with the same revision: exactly one wins', async () => {
      const cookie = await loginAs(1)
      const v = await initVault(cookie)
      const { id } = await putEntry(cookie, v, 'v1')
      const envelopes = await Promise.all(
        Array.from({ length: 10 }, (_, i) => encryptRecord(v.key, { vaultId: v.vaultId, recordId: id }, enc(`writer ${i}`))),
      )
      const results = await Promise.all(
        envelopes.map((envelope) => call(app, 'PUT', `/api/vault/entries/${id}`, { cookie, body: { envelope, expectedRevision: 1 } })),
      )
      expect(results.filter((r) => r.status === 200)).toHaveLength(1)
      expect(results.filter((r) => r.status === 409)).toHaveLength(9)
      const [row] = await db!.select().from(vaultEntries)
      expect(row!.revision).toBe(2)
      expect(envelopes).toContain(row!.envelope)
    })

    test('concurrent update and delete with the same revision: exactly one wins', async () => {
      const cookie = await loginAs(1)
      const v = await initVault(cookie)
      const { id } = await putEntry(cookie, v, 'v1')
      const envelope = await encryptRecord(v.key, { vaultId: v.vaultId, recordId: id }, enc('v2'))
      const [upd, del] = await Promise.all([
        call(app, 'PUT', `/api/vault/entries/${id}`, { cookie, body: { envelope, expectedRevision: 1 } }),
        call(app, 'DELETE', `/api/vault/entries/${id}?expectedRevision=1`, { cookie }),
      ])
      expect([upd.status, del.status].filter((s) => s === 200 || s === 204)).toHaveLength(1)
    })
  })

  describe('storage limits', () => {
    test('entry count limit, also under concurrent creation', async () => {
      const small = makeApp({ vaultLimits: { ...DEFAULT_VAULT_LIMITS, maxEntries: 3 } })
      const cookie = await loginAs(1, small)
      const v = await initVault(cookie, small)
      const results = await Promise.all(
        Array.from({ length: 10 }, async () => {
          const id = crypto.randomUUID()
          const envelope = await encryptRecord(v.key, { vaultId: v.vaultId, recordId: id }, enc('x'))
          return call(small, 'POST', '/api/vault/entries', { cookie, body: { id, envelope } })
        }),
      )
      expect(results.filter((r) => r.status === 201)).toHaveLength(3)
      const rejected = results.filter((r) => r.status === 422)
      expect(rejected).toHaveLength(7)
      expect(await rejected[0]!.json()).toEqual({ error: 'limit_exceeded' })
      expect(await db!.select().from(vaultEntries)).toHaveLength(3)
    })

    test('total size limit applies to creates and to growing updates; deleting frees space', async () => {
      const probe = await clientVault()
      const sample = await encryptRecord(probe.key, { vaultId: probe.vaultId, recordId: crypto.randomUUID() }, enc('x'))
      // Room for two small envelopes but not three, and not one big one on top of a small one.
      const small = makeApp({ vaultLimits: { ...DEFAULT_VAULT_LIMITS, maxTotalChars: sample.length * 2 + 10 } })
      const cookie = await loginAs(1, small)
      const v = await initVault(cookie, small)
      const first = await putEntry(cookie, v, 'x', small)
      await putEntry(cookie, v, 'x', small)
      const id3 = crypto.randomUUID()
      const env3 = await encryptRecord(v.key, { vaultId: v.vaultId, recordId: id3 }, enc('x'))
      expect((await call(small, 'POST', '/api/vault/entries', { cookie, body: { id: id3, envelope: env3 } })).status).toBe(422)

      const bigger = await encryptRecord(v.key, { vaultId: v.vaultId, recordId: first.id }, new Uint8Array(500))
      expect((await call(small, 'PUT', `/api/vault/entries/${first.id}`, { cookie, body: { envelope: bigger, expectedRevision: 1 } })).status).toBe(422)
      expect((await call(small, 'DELETE', `/api/vault/entries/${first.id}?expectedRevision=1`, { cookie })).status).toBe(204)
      expect((await call(small, 'POST', '/api/vault/entries', { cookie, body: { id: id3, envelope: env3 } })).status).toBe(201)
    })

    test('limits are per user', async () => {
      const small = makeApp({ vaultLimits: { ...DEFAULT_VAULT_LIMITS, maxEntries: 1 } })
      const alice = await loginAs(1001, small)
      const bob = await loginAs(2002, small)
      const a = await initVault(alice, small)
      const b = await initVault(bob, small)
      await putEntry(alice, a, 'x', small)
      await putEntry(bob, b, 'x', small) // Bob is unaffected by Alice's usage
    })
  })

  describe('transaction failure handling', () => {
    test('a failure inside the transaction rolls back, returns a generic 500 and leaks nothing', async () => {
      const failing = new Proxy(db!, {
        get(target, prop) {
          if (prop === 'transaction') {
            return (cb: (tx: unknown) => Promise<unknown>) =>
              target.transaction(async (tx) => {
                await cb(tx)
                throw new Error('boom: SECRET-ENVELOPE-DETAIL')
              })
          }
          const value = Reflect.get(target, prop)
          return typeof value === 'function' ? value.bind(target) : value
        },
      }) as typeof db
      const broken = createApp({ ...deps, db: failing! }, { rateLimits: false })
      const cookie = await loginAs(1)
      const v = await initVault(cookie)
      const id = crypto.randomUUID()
      const envelope = await encryptRecord(v.key, { vaultId: v.vaultId, recordId: id }, enc('x'))

      const original = console.error
      console.error = () => {}
      try {
        const res = await call(broken, 'POST', '/api/vault/entries', { cookie, body: { id, envelope } })
        expect(res.status).toBe(500)
        const text = await res.text()
        expect(JSON.parse(text)).toEqual({ error: 'internal_error' })
        expect(text).not.toContain('boom')
        expect(text).not.toContain(envelope)
      } finally {
        console.error = original
      }
      expect(await db!.select().from(vaultEntries)).toHaveLength(0) // rolled back

      // The healthy app keeps working afterwards.
      expect((await call(app, 'POST', '/api/vault/entries', { cookie, body: { id, envelope } })).status).toBe(201)
    })
  })

  describe('database invariants', () => {
    test('constraints reject invalid rows even if the API were bypassed', async () => {
      const fails = (query: PromiseLike<unknown>) => expect(Promise.resolve(query)).rejects.toThrow()
      const [user] = await db!.insert(users).values({ telegramId: 777n }).returning()
      const [other] = await db!.insert(users).values({ telegramId: 778n }).returning()
      const v = await clientVault()
      const keys = { writeKey: v.writeKey, sealedWriteKey: v.sealedWriteKey }
      const vaultRow = { id: v.vaultId, ownerId: user!.id, wrappedKey: v.wrappedKey, ...keys }
      await db!.insert(vaults).values(vaultRow)

      await fails(db!.insert(vaults).values({ ...vaultRow, id: crypto.randomUUID() })) // one per owner
      await fails(db!.insert(vaults).values({ id: crypto.randomUUID(), ownerId: other!.id, wrappedKey: 'short', ...keys }))
      await fails(db!.insert(vaults).values({ id: crypto.randomUUID(), ownerId: other!.id, wrappedKey: v.wrappedKey, wrappedKeyRevision: 0, ...keys }))
      await fails(db!.insert(vaults).values({ id: crypto.randomUUID(), ownerId: other!.id, wrappedKey: v.wrappedKey, formatVersion: 2, ...keys }))
      // The write key pair is mandatory (NOT NULL) and its shape is checked; a bad recovery envelope is refused.
      await fails(db!.execute(sql`insert into vaults (id, owner_id, wrapped_key) values (${crypto.randomUUID()}, ${other!.id}, ${v.wrappedKey})`))
      await fails(db!.insert(vaults).values({ id: crypto.randomUUID(), ownerId: other!.id, wrappedKey: v.wrappedKey, ...keys, writeKey: 'short' }))
      await fails(db!.insert(vaults).values({ id: crypto.randomUUID(), ownerId: other!.id, wrappedKey: v.wrappedKey, ...keys, recoveryRevision: 1 }))
      await fails(db!.insert(vaults).values({ id: crypto.randomUUID(), ownerId: other!.id, wrappedKey: v.wrappedKey, ...keys, recoveryEnvelope: 'x'.repeat(104) }))
      await fails(db!.insert(vaults).values({ id: crypto.randomUUID(), ownerId: other!.id, wrappedKey: v.wrappedKey, ...keys, recoveryEnvelope: 'short', recoveryRevision: 1 }))

      const envelope = await encryptRecord(v.key, { vaultId: v.vaultId, recordId: crypto.randomUUID() }, enc('x'))
      const entry = { id: crypto.randomUUID(), ownerId: user!.id, vaultId: v.vaultId, envelope }
      await fails(db!.insert(vaultEntries).values({ ...entry, revision: 0 }))
      await fails(db!.insert(vaultEntries).values({ ...entry, envelope: 'tiny' }))
      // An entry cannot point at another owner's vault (composite foreign key).
      await fails(db!.insert(vaultEntries).values({ ...entry, ownerId: other!.id }))
      await db!.insert(vaultEntries).values(entry)
      await fails(db!.insert(vaultEntries).values(entry)) // duplicate primary key
    })

    test('deleting a user cascades to their vault and entries only', async () => {
      const alice = await loginAs(1001)
      const bob = await loginAs(2002)
      const a = await initVault(alice)
      const b = await initVault(bob)
      await putEntry(alice, a)
      await putEntry(bob, b)
      await db!.delete(users).where(eq(users.telegramId, 1001n))
      expect(await db!.select().from(vaults)).toHaveLength(1)
      const remaining = await db!.select().from(vaultEntries)
      expect(remaining).toHaveLength(1)
      expect(remaining[0]!.vaultId).toBe(b.vaultId)
      expect(await db!.select().from(vaultEntries).where(and(eq(vaultEntries.vaultId, a.vaultId)))).toHaveLength(0)
    })
  })

  describe('rate limiting and request guards', () => {
    test('vault writes are limited per user; other users and reads are unaffected', async () => {
      const limited = makeApp({
        rateLimits: {
          ...DEFAULT_RATE_LIMITS,
          vaultWrite: { limit: 3, windowMs: 60_000 },
          vaultRead: { limit: 5, windowMs: 60_000 },
        },
      })
      const alice = await loginAs(1001, limited)
      const bob = await loginAs(2002, limited)
      const a = await clientVault()
      const statuses: number[] = []
      for (let i = 0; i < 4; i++) {
        const res = await call(limited, 'POST', '/api/vault', { cookie: alice, body: vaultBody(a) })
        statuses.push(res.status)
        if (res.status === 429) {
          expect(Number(res.headers.get('retry-after'))).toBeGreaterThanOrEqual(1)
          expect(await res.json()).toEqual({ error: 'rate_limited' })
          expect(res.headers.get('cache-control')).toBe('no-store')
        }
      }
      expect(statuses).toEqual([201, 409, 409, 429])
      // Bob has his own budget.
      const b = await clientVault()
      expect((await call(limited, 'POST', '/api/vault', { cookie: bob, body: vaultBody(b) })).status).toBe(201)
      // Reads use a separate budget (5): 5 allowed, the 6th is limited.
      const reads: number[] = []
      for (let i = 0; i < 6; i++) reads.push((await call(limited, 'GET', '/api/vault', { cookie: alice })).status)
      expect(reads).toEqual([200, 200, 200, 200, 200, 429])
      // Unauthenticated requests never consume a user's budget.
      expect((await call(limited, 'GET', '/api/vault')).status).toBe(401)
    })

    test('the login endpoint is limited per client address', async () => {
      const limited = makeApp({ rateLimits: { ...DEFAULT_RATE_LIMITS, authExchange: { limit: 2, windowMs: 60_000 } } })
      const attempt = (headers: Record<string, string> = {}) =>
        call(limited, 'POST', '/api/auth/telegram', { body: { initData: 'a=1' }, headers })
      expect((await attempt()).status).toBe(401)
      expect((await attempt()).status).toBe(401)
      const blocked = await attempt()
      expect(blocked.status).toBe(429)
      expect(blocked.headers.get('retry-after')).not.toBeNull()
      // X-Forwarded-For is ignored unless TRUST_PROXY is configured, so it cannot dodge the limit.
      expect((await attempt({ 'x-forwarded-for': '203.0.113.9' })).status).toBe(429)
    })

    test('behind a trusted proxy the rightmost forwarded address is the key', async () => {
      const limited = makeApp({
        trustProxy: true,
        rateLimits: { ...DEFAULT_RATE_LIMITS, authExchange: { limit: 1, windowMs: 60_000 } },
      })
      const attempt = (xff: string) =>
        call(limited, 'POST', '/api/auth/telegram', { body: { initData: 'a=1' }, headers: { 'x-forwarded-for': xff } })
      expect((await attempt('198.51.100.1, 10.0.0.1')).status).toBe(401)
      // Same proxy-observed peer, spoofed leftmost value: still the same bucket.
      expect((await attempt('203.0.113.7, 10.0.0.1')).status).toBe(429)
      expect((await attempt('203.0.113.7, 10.0.0.2')).status).toBe(401)
    })

    test('cross-site state-changing requests are refused; same-origin and non-browser clients work', async () => {
      const guarded = makeApp({ allowedOrigins: ['https://mini.example.com'] })
      const cookie = await loginAs(1, guarded)
      const v = await clientVault()
      const body = vaultBody(v)
      const crossSite: Record<string, string>[] = [
        { origin: 'https://evil.example' },
        { origin: 'null' },
        { 'sec-fetch-site': 'cross-site' },
        { 'sec-fetch-site': 'same-site' },
        { origin: 'https://evil.example', 'sec-fetch-site': 'same-origin' },
      ]
      for (const headers of crossSite) {
        const res = await call(guarded, 'POST', '/api/vault', { cookie, body, headers })
        expect([JSON.stringify(headers), res.status]).toEqual([JSON.stringify(headers), 403])
      }
      expect(await db!.select().from(vaults)).toHaveLength(0)
      expect((await call(guarded, 'POST', '/api/vault', { cookie, body, headers: { origin: 'https://mini.example.com', 'sec-fetch-site': 'same-origin' } })).status).toBe(201)
      signers.set(cookie, { vaultId: v.vaultId, signingKey: v.signingKey })
      // Safe methods are not restricted by the guard, and requests without browser headers pass.
      expect((await call(guarded, 'GET', '/api/vault', { cookie, headers: { origin: 'https://evil.example' } })).status).toBe(200)
      const other = await clientVault()
      expect((await call(guarded, 'PUT', '/api/vault/wrapped-key', { cookie, body: { wrappedKey: other.wrappedKey, expectedRevision: 1 }, headers: { origin: 'http://localhost' } })).status).toBe(200)
    })
  })
})
