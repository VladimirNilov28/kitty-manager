import { afterAll, beforeEach, describe, expect, test } from 'bun:test'
import { eq, sql } from 'drizzle-orm'
import { changeMasterPassword, createVault, decryptRecord, encryptRecord, unlockVault } from '../src/crypto'
import { toBase64Url } from '../src/crypto/encoding'
import {
  generateWriteKey,
  openWriteKey,
  sealWriteKey,
  signWrite,
  type WriteFields,
  type WriteOp,
} from '../src/crypto/writeauth'
import { createApp, type AppOptions } from '../src/server'
import type { AuthDeps } from '../src/server/auth/service'
import { authReplays, sessions, users, vaultEntries, vaults, writeChallenges } from '../src/server/database/schema'
import { MAX_OUTSTANDING_CHALLENGES } from '../src/server/vault/service'
import { closeTestDb, openTestDb } from './helpers/db'
import { signInitData, TEST_BOT_TOKEN } from './helpers/telegram'

// Account-takeover simulation: the attacker holds a fully valid Telegram-authenticated session
// (their own cookie for the victim's account) but has neither the master password, the DEK nor
// the vault's write key. These tests run the real app against PostgreSQL with signed writes
// REQUIRED (there is no other mode).

const db = await openTestDb()
const FLOOR = { memoryKiB: 19456, iterations: 2, parallelism: 1 }
const enc = (text: string) => new TextEncoder().encode(text)
type Json = Record<string, any>

describe.skipIf(!db)('write authorisation (PostgreSQL)', () => {
  const deps: AuthDeps = { db: db!, botToken: TEST_BOT_TOKEN, maxAgeSeconds: 300, sessionTtlSeconds: 3600, secureCookies: true }
  const makeApp = (options: AppOptions = {}) => createApp(deps, { rateLimits: false, ...options })
  const app = makeApp()

  async function call(
    target: ReturnType<typeof makeApp>,
    method: string,
    path: string,
    opts: { cookie?: string; body?: unknown; headers?: Record<string, string> } = {},
  ) {
    const hasBody = opts.body !== undefined
    return target.handle(
      new Request(`http://localhost${path}`, {
        method,
        headers: {
          ...(hasBody ? { 'content-type': 'application/json' } : {}),
          ...(opts.cookie ? { cookie: opts.cookie } : {}),
          ...opts.headers,
        },
        body: hasBody ? JSON.stringify(opts.body) : undefined,
      }),
    )
  }

  /** A new session for a Telegram user: calling twice gives two independent valid sessions. */
  async function login(telegramId: number): Promise<string> {
    const res = await call(app, 'POST', '/api/auth/telegram', {
      body: { initData: signInitData({ user: { id: telegramId }, extra: { query_id: crypto.randomUUID() } }) },
    })
    expect(res.status).toBe(200)
    return res.headers.get('set-cookie')!.split(';')[0]!
  }

  /** What a legitimate client holds after unlocking: the DEK, the signing key and the public key. */
  async function legitimateClient(password = 'correct horse battery staple') {
    const vaultId = crypto.randomUUID()
    const { wrappedKey, key } = await createVault(password, vaultId, { kdfParams: FLOOR })
    const generated = await generateWriteKey()
    const sealedWriteKey = await sealWriteKey(key, vaultId, generated)
    const { signingKey } = await openWriteKey(key, vaultId, sealedWriteKey)
    return { vaultId, wrappedKey, key, password, signingKey, writeKey: toBase64Url(generated.spki), sealedWriteKey }
  }
  type Client = Awaited<ReturnType<typeof legitimateClient>>

  async function challenge(cookie: string): Promise<string> {
    const res = await call(app, 'POST', '/api/vault/challenges', { cookie })
    expect(res.status).toBe(200)
    return ((await res.json()) as Json).challenge
  }

  /** Signed headers for one write, exactly as the real client builds them. */
  async function proof(cookie: string, c: Client, fields: Omit<WriteFields, 'vaultId' | 'challenge'>, signer = c.signingKey) {
    const ch = await challenge(cookie)
    const signature = await signWrite(signer, { ...fields, vaultId: c.vaultId, challenge: ch })
    return { 'x-kitty-challenge': ch, 'x-kitty-signature': signature }
  }

  async function createProtectedVault(cookie: string) {
    const c = await legitimateClient()
    const res = await call(app, 'POST', '/api/vault', {
      cookie,
      body: { id: c.vaultId, wrappedKey: c.wrappedKey, writeKey: c.writeKey, sealedWriteKey: c.sealedWriteKey },
    })
    expect(res.status).toBe(201)
    return c
  }

  async function signedCreate(cookie: string, c: Client, text = 'secret') {
    const id = crypto.randomUUID()
    const envelope = await encryptRecord(c.key, { vaultId: c.vaultId, recordId: id }, enc(text))
    const headers = await proof(cookie, c, { op: 'create-entry', recordId: id, expectedRevision: 0, payload: envelope })
    const res = await call(app, 'POST', '/api/vault/entries', { cookie, body: { id, envelope }, headers })
    expect(res.status).toBe(201)
    return { id, envelope }
  }

  const rawEntries = () => db!.select().from(vaultEntries)
  const rawVault = async () => (await db!.select().from(vaults))[0]!

  beforeEach(async () => {
    await db!.delete(vaultEntries)
    await db!.delete(vaults)
    await db!.delete(writeChallenges)
    await db!.delete(sessions)
    await db!.delete(authReplays)
    await db!.delete(users)
  })
  afterAll(async () => {
    await closeTestDb(db)
  })

  describe('vault creation (complete cryptographic initialisation or nothing)', () => {
    test('the write key pair is mandatory, validated and stored atomically with the vault', async () => {
      const cookie = await login(1)
      const c = await legitimateClient()
      const base = { id: c.vaultId, wrappedKey: c.wrappedKey }
      const post = (body: unknown) => call(app, 'POST', '/api/vault', { cookie, body })

      expect((await post(base)).status).toBe(400) // no key material at all
      expect((await post({ ...base, writeKey: c.writeKey })).status).toBe(400) // half a pair
      expect((await post({ ...base, sealedWriteKey: c.sealedWriteKey })).status).toBe(400)
      expect((await post({ ...base, writeKey: null, sealedWriteKey: null })).status).toBe(400)
      expect(((await (await post({ ...base, writeKey: 'AAAA', sealedWriteKey: c.sealedWriteKey })).json()) as Json).error).toBe('invalid_write_key')
      expect((await post({ ...base, writeKey: c.writeKey, sealedWriteKey: 'AAAA' })).status).toBe(400)
      expect((await post({ ...base, writeKey: c.writeKey.slice(0, -4), sealedWriteKey: c.sealedWriteKey })).status).toBe(400)
      expect(await db!.select().from(vaults)).toHaveLength(0)

      const ok = await post({ ...base, writeKey: c.writeKey, sealedWriteKey: c.sealedWriteKey })
      expect(ok.status).toBe(201)
      const { vault } = (await ok.json()) as Json
      expect(vault).toMatchObject({ writeKey: c.writeKey, sealedWriteKey: c.sealedWriteKey, recoveryEnvelope: null, recoveryRevision: 0 })
      expect(vault.writeKeyRevision).toBeUndefined() // no key revisions: the key never changes
    })

    test('a vault cannot exist without write protection, even if the API were bypassed', async () => {
      const cookie = await login(2)
      const c = await legitimateClient()
      await call(app, 'POST', '/api/vault', { cookie, body: { id: c.vaultId, wrappedKey: c.wrappedKey, writeKey: c.writeKey, sealedWriteKey: c.sealedWriteKey } })
      const owner = (await db!.select().from(users))[0]!.id
      await db!.delete(vaults)
      const insert = async (writeKey: string | null, sealed: string | null) =>
        void (await db!.execute(sql`insert into vaults (id, owner_id, wrapped_key, write_key, sealed_write_key) values (${crypto.randomUUID()}, ${owner}, ${c.wrappedKey}, ${writeKey}, ${sealed})`))
      await expect(insert(null, null)).rejects.toThrow() // NOT NULL
      await expect(insert(c.writeKey, null)).rejects.toThrow()
      await expect(insert('short', c.sealedWriteKey)).rejects.toThrow() // CHECK on the key length
      await expect(insert(c.writeKey, 'short')).rejects.toThrow()
      expect(await db!.select().from(vaults)).toHaveLength(0)
    })
  })

  describe('an attacker with a valid Telegram session but no vault key', () => {
    test('can read ciphertext but cannot decrypt anything or recover keys', async () => {
      const victim = await login(10)
      const c = await createProtectedVault(victim)
      const { id } = await signedCreate(victim, c, 'victim secret')

      const attacker = await login(10) // second, independent valid session for the same account
      const { vault } = (await (await call(app, 'GET', '/api/vault', { cookie: attacker })).json()) as Json
      const entry = ((await (await call(app, 'GET', `/api/vault/entries/${id}`, { cookie: attacker })).json()) as Json).entry

      // Offline guessing is the only avenue: wrong passwords and every key the attacker can invent fail.
      await expect(unlockVault('attacker guess', vault.id, vault.wrappedKey)).rejects.toThrow()
      const otherDek = (await createVault('x', vault.id, { kdfParams: FLOOR })).key
      await expect(decryptRecord(otherDek, { vaultId: vault.id, recordId: id }, entry.envelope)).rejects.toThrow()
      await expect(openWriteKey(otherDek, vault.id, vault.sealedWriteKey)).rejects.toThrow()
      // The server holds no plaintext, key material or token that would help.
      const dump = JSON.stringify([vault, entry, await rawEntries(), await rawVault()])
      expect(dump).not.toContain('victim secret')
      expect(dump).not.toContain(c.password)
    })

    test('cannot replace the wrapped DEK (no proof, wrong key, tampered, replayed)', async () => {
      const victim = await login(11)
      const c = await createProtectedVault(victim)
      const attacker = await login(11)
      const before = (await rawVault()).wrappedKey
      const attackerKey = await legitimateClient('attacker password')
      const evil = await changeMasterPassword({ currentPassword: attackerKey.password, newPassword: 'x'.repeat(14), vaultId: attackerKey.vaultId, wrappedKey: attackerKey.wrappedKey }, { kdfParams: FLOOR })
      const body = { wrappedKey: evil, expectedRevision: 1 }

      // 1. no proof
      let res = await call(app, 'PUT', '/api/vault/wrapped-key', { cookie: attacker, body })
      expect([res.status, ((await res.json()) as Json).error]).toEqual([403, 'write_auth_required'])
      // 2. proof signed with the attacker's own key
      const forged = await proof(attacker, c, { op: 'replace-wrapped-key', recordId: '', expectedRevision: 1, payload: evil }, attackerKey.signingKey)
      res = await call(app, 'PUT', '/api/vault/wrapped-key', { cookie: attacker, body, headers: forged })
      expect([res.status, ((await res.json()) as Json).error]).toEqual([403, 'write_auth_invalid'])
      // 3. a genuine proof for a different wrapped key
      const mine = await proof(victim, c, { op: 'replace-wrapped-key', recordId: '', expectedRevision: 1, payload: c.wrappedKey })
      res = await call(app, 'PUT', '/api/vault/wrapped-key', { cookie: attacker, body, headers: mine })
      expect(res.status).toBe(403)
      // 4. garbage headers
      res = await call(app, 'PUT', '/api/vault/wrapped-key', { cookie: attacker, body, headers: { 'x-kitty-challenge': 'x', 'x-kitty-signature': 'y' } })
      expect(res.status).toBe(403)
      expect((await rawVault()).wrappedKey).toBe(before)
      expect((await rawVault()).wrappedKeyRevision).toBe(1)
    })

    test('cannot delete, overwrite, inject or corrupt records', async () => {
      const victim = await login(12)
      const c = await createProtectedVault(victim)
      const { id, envelope } = await signedCreate(victim, c, 'important')
      const attacker = await login(12)
      const junk = await encryptRecord(c.key, { vaultId: c.vaultId, recordId: id }, enc('overwritten')) // even WITH the key, no proof => no write

      const attempts: [string, string, unknown][] = [
        ['DELETE', `/api/vault/entries/${id}?expectedRevision=1`, undefined],
        ['PUT', `/api/vault/entries/${id}`, { envelope: junk, expectedRevision: 1 }],
        ['POST', '/api/vault/entries', { id: crypto.randomUUID(), envelope: junk }],
      ]
      for (const [method, path, body] of attempts) {
        const res = await call(app, method, path, { cookie: attacker, body })
        expect([method, res.status, ((await res.json()) as Json).error]).toEqual([method, 403, 'write_auth_required'])
      }
      const rows = await rawEntries()
      expect(rows).toHaveLength(1)
      expect(rows[0]).toMatchObject({ id, envelope, revision: 1 })
    })

    test('cannot exhaust the storage quota with unsigned or forged writes', async () => {
      const victim = await login(13)
      const c = await createProtectedVault(victim)
      const attacker = await login(13)
      const envelope = await encryptRecord(c.key, { vaultId: c.vaultId, recordId: crypto.randomUUID() }, enc('x'))
      for (let n = 0; n < 15; n++) {
        const res = await call(app, 'POST', '/api/vault/entries', { cookie: attacker, body: { id: crypto.randomUUID(), envelope } })
        expect(res.status).toBe(403)
      }
      expect(await rawEntries()).toHaveLength(0)
    })

    test('cannot replace the registered write key: no endpoint exists and the database refuses', async () => {
      const victim = await login(14)
      const c = await createProtectedVault(victim)
      const attacker = await login(14)
      const mine = await generateWriteKey()
      const sealed = await sealWriteKey(c.key, c.vaultId, mine)
      const body = { writeKey: toBase64Url(mine.spki), sealedWriteKey: sealed, expectedRevision: 1 }

      // There is no write-key registration or rotation endpoint any more (signed or not).
      for (const headers of [undefined, await proof(attacker, c, { op: 'set-recovery', recordId: '', expectedRevision: 1, payload: body.writeKey })]) {
        expect((await call(app, 'PUT', '/api/vault/write-key', { cookie: attacker, body, headers })).status).toBe(404)
        expect((await call(app, 'POST', '/api/vault/write-key', { cookie: attacker, body, headers })).status).toBe(404)
      }
      // Creating the vault again with the attacker's keys is refused: one vault per owner, never replaced.
      const again = await call(app, 'POST', '/api/vault', { cookie: attacker, body: { id: crypto.randomUUID(), wrappedKey: c.wrappedKey, writeKey: body.writeKey, sealedWriteKey: sealed } })
      expect(again.status).toBe(409)
      // Even a direct SQL UPDATE cannot change or clear it (trigger).
      await expect((async () => void (await db!.execute(sql`update vaults set write_key = ${body.writeKey}`)))()).rejects.toThrow()
      await expect((async () => void (await db!.execute(sql`update vaults set sealed_write_key = ${sealed}`)))()).rejects.toThrow()
      expect((await rawVault()).writeKey).toBe(c.writeKey)
      expect((await rawVault()).sealedWriteKey).toBe(c.sealedWriteKey)
    })

    test('cannot reuse a legitimate request (replay) or a consumed challenge', async () => {
      const victim = await login(15)
      const c = await createProtectedVault(victim)
      const id = crypto.randomUUID()
      const envelope = await encryptRecord(c.key, { vaultId: c.vaultId, recordId: id }, enc('once'))
      const headers = await proof(victim, c, { op: 'create-entry', recordId: id, expectedRevision: 0, payload: envelope })
      expect((await call(app, 'POST', '/api/vault/entries', { cookie: victim, body: { id, envelope }, headers })).status).toBe(201)

      // The attacker captured the exact request and sends it again, also after the record is deleted.
      const attacker = await login(15)
      expect((await call(app, 'POST', '/api/vault/entries', { cookie: attacker, body: { id, envelope }, headers })).status).toBe(403)
      const del = await proof(victim, c, { op: 'delete-entry', recordId: id, expectedRevision: 1, payload: '' })
      expect((await call(app, 'DELETE', `/api/vault/entries/${id}?expectedRevision=1`, { cookie: victim, headers: del })).status).toBe(204)
      expect((await call(app, 'POST', '/api/vault/entries', { cookie: attacker, body: { id, envelope }, headers })).status).toBe(403)
      expect((await call(app, 'DELETE', `/api/vault/entries/${id}?expectedRevision=1`, { cookie: attacker, headers: del })).status).toBe(403)
      expect(await rawEntries()).toHaveLength(0) // the deleted record was not resurrected
    })

    test('cannot modify a signed request: payload, record, vault, operation, revision', async () => {
      const victim = await login(16)
      const c = await createProtectedVault(victim)
      const { id } = await signedCreate(victim, c, 'v1')
      const other = await signedCreate(victim, c, 'other')
      const attacker = await login(16)
      const newEnvelope = await encryptRecord(c.key, { vaultId: c.vaultId, recordId: id }, enc('v2'))
      const tamperedEnvelope = await encryptRecord(c.key, { vaultId: c.vaultId, recordId: id }, enc('evil'))
      const fields = { op: 'update-entry' as WriteOp, recordId: id, expectedRevision: 1, payload: newEnvelope }

      const cases: [string, () => Promise<Response>][] = [
        ['payload swapped', async () => call(app, 'PUT', `/api/vault/entries/${id}`, { cookie: attacker, body: { envelope: tamperedEnvelope, expectedRevision: 1 }, headers: await proof(attacker, c, fields) })],
        ['signed for another record', async () => call(app, 'PUT', `/api/vault/entries/${other.id}`, { cookie: attacker, body: { envelope: newEnvelope, expectedRevision: 1 }, headers: await proof(attacker, c, fields) })],
        ['signed for another operation', async () => call(app, 'DELETE', `/api/vault/entries/${id}?expectedRevision=1`, { cookie: attacker, headers: await proof(attacker, c, fields) })],
        ['revision changed', async () => call(app, 'PUT', `/api/vault/entries/${id}`, { cookie: attacker, body: { envelope: newEnvelope, expectedRevision: 2 }, headers: await proof(attacker, c, fields) })],
        ['signed for another vault', async () => call(app, 'PUT', `/api/vault/entries/${id}`, { cookie: attacker, body: { envelope: newEnvelope, expectedRevision: 1 }, headers: await proof(attacker, { ...c, vaultId: crypto.randomUUID() }, fields) })],
      ]
      for (const [name, run] of cases) {
        const res = await run()
        expect([name, res.status]).toEqual([name, 403])
      }
      expect((await rawEntries()).find((r) => r.id === id)!.revision).toBe(1)
    })

    test('a stale-revision authorisation never overwrites newer data', async () => {
      const victim = await login(17)
      const c = await createProtectedVault(victim)
      const { id } = await signedCreate(victim, c, 'v1')
      const stale = await encryptRecord(c.key, { vaultId: c.vaultId, recordId: id }, enc('stale'))
      const staleHeaders = await proof(victim, c, { op: 'update-entry', recordId: id, expectedRevision: 1, payload: stale })

      const fresh = await encryptRecord(c.key, { vaultId: c.vaultId, recordId: id }, enc('fresh'))
      const freshHeaders = await proof(victim, c, { op: 'update-entry', recordId: id, expectedRevision: 1, payload: fresh })
      expect((await call(app, 'PUT', `/api/vault/entries/${id}`, { cookie: victim, body: { envelope: fresh, expectedRevision: 1 }, headers: freshHeaders })).status).toBe(200)

      // A genuinely signed but now stale request: authorised, yet rejected by compare-and-swap.
      const res = await call(app, 'PUT', `/api/vault/entries/${id}`, { cookie: victim, body: { envelope: stale, expectedRevision: 1 }, headers: staleHeaders })
      expect([res.status, ((await res.json()) as Json).currentRevision]).toEqual([409, 2])
      expect((await rawEntries())[0]!.envelope).toBe(fresh)
    })

    test('cannot use challenges that are expired, foreign or exhausted', async () => {
      const victim = await login(18)
      const c = await createProtectedVault(victim)
      const id = crypto.randomUUID()
      const envelope = await encryptRecord(c.key, { vaultId: c.vaultId, recordId: id }, enc('x'))
      const fields = { op: 'create-entry' as WriteOp, recordId: id, expectedRevision: 0, payload: envelope }

      // expired
      const expired = await challenge(victim)
      await db!.update(writeChallenges).set({ expiresAt: new Date(Date.now() - 1000) }).where(eq(writeChallenges.nonce, expired))
      const sig = await signWrite(c.signingKey, { ...fields, vaultId: c.vaultId, challenge: expired })
      let res = await call(app, 'POST', '/api/vault/entries', { cookie: victim, body: { id, envelope }, headers: { 'x-kitty-challenge': expired, 'x-kitty-signature': sig } })
      expect(res.status).toBe(403)

      // issued to another user, then presented on the victim's vault
      const strangerCookie = await login(19)
      await createProtectedVault(strangerCookie)
      const foreign = await challenge(strangerCookie)
      const foreignSig = await signWrite(c.signingKey, { ...fields, vaultId: c.vaultId, challenge: foreign })
      res = await call(app, 'POST', '/api/vault/entries', { cookie: victim, body: { id, envelope }, headers: { 'x-kitty-challenge': foreign, 'x-kitty-signature': foreignSig } })
      expect(res.status).toBe(403)

      // a made-up nonce
      const made = toBase64Url(crypto.getRandomValues(new Uint8Array(16)))
      const madeSig = await signWrite(c.signingKey, { ...fields, vaultId: c.vaultId, challenge: made })
      res = await call(app, 'POST', '/api/vault/entries', { cookie: victim, body: { id, envelope }, headers: { 'x-kitty-challenge': made, 'x-kitty-signature': madeSig } })
      expect(res.status).toBe(403)

      // outstanding challenges are capped per user
      await db!.delete(writeChallenges).where(eq(writeChallenges.ownerId, (await db!.select().from(users).where(eq(users.telegramId, 18n)))[0]!.id))
      for (let n = 0; n < MAX_OUTSTANDING_CHALLENGES; n++) await challenge(victim)
      expect((await call(app, 'POST', '/api/vault/challenges', { cookie: victim })).status).toBe(429)
    })
  })

  describe('the legitimate client', () => {
    test('signed create, update, delete and wrapped-key replacement all succeed', async () => {
      const cookie = await login(20)
      const c = await createProtectedVault(cookie)
      const { id } = await signedCreate(cookie, c, 'v1')

      const v2 = await encryptRecord(c.key, { vaultId: c.vaultId, recordId: id }, enc('v2'))
      let res = await call(app, 'PUT', `/api/vault/entries/${id}`, {
        cookie,
        body: { envelope: v2, expectedRevision: 1 },
        headers: await proof(cookie, c, { op: 'update-entry', recordId: id, expectedRevision: 1, payload: v2 }),
      })
      expect(res.status).toBe(200)

      const rotated = await changeMasterPassword({ currentPassword: c.password, newPassword: 'a new long password', vaultId: c.vaultId, wrappedKey: c.wrappedKey }, { kdfParams: FLOOR })
      res = await call(app, 'PUT', '/api/vault/wrapped-key', {
        cookie,
        body: { wrappedKey: rotated, expectedRevision: 1 },
        headers: await proof(cookie, c, { op: 'replace-wrapped-key', recordId: '', expectedRevision: 1, payload: rotated }),
      })
      expect(res.status).toBe(200)
      expect(((await res.json()) as Json).vault.wrappedKeyRevision).toBe(2)

      res = await call(app, 'DELETE', `/api/vault/entries/${id}?expectedRevision=2`, {
        cookie,
        headers: await proof(cookie, c, { op: 'delete-entry', recordId: id, expectedRevision: 2, payload: '' }),
      })
      expect(res.status).toBe(204)
    })

    test('GET /api/vault exposes only the public key and the sealed (encrypted) private key', async () => {
      const cookie = await login(22)
      const c = await createProtectedVault(cookie)
      const { vault } = (await (await call(app, 'GET', '/api/vault', { cookie })).json()) as Json
      expect(vault.writeKey).toBe(c.writeKey)
      expect(vault.sealedWriteKey).toBe(c.sealedWriteKey)
      const { signingKey, spki } = await openWriteKey(c.key, c.vaultId, vault.sealedWriteKey)
      expect(toBase64Url(spki)).toBe(vault.writeKey)
      expect(signingKey.extractable).toBe(false)
    })
  })

  describe('database invariants', () => {
    test('the write key pair cannot be cleared or changed, even by a direct UPDATE', async () => {
      const cookie = await login(40)
      await createProtectedVault(cookie)
      await expect((async () => void (await db!.execute(sql`update vaults set write_key = null, sealed_write_key = null`)))()).rejects.toThrow()
      await expect((async () => void (await db!.execute(sql`update vaults set sealed_write_key = null`)))()).rejects.toThrow()
      expect((await rawVault()).writeKey).not.toBeNull()
    })

    test('revisions never decrease and the vault identity never changes', async () => {
      const cookie = await login(41)
      await createProtectedVault(cookie)
      await expect((async () => void (await db!.execute(sql`update vaults set wrapped_key_revision = 0`)))()).rejects.toThrow()
      await expect((async () => void (await db!.execute(sql`update vaults set id = gen_random_uuid()`)))()).rejects.toThrow()
    })
  })

  describe('endpoint authentication', () => {
    test('new endpoints require a session', async () => {
      expect((await call(app, 'POST', '/api/vault/challenges')).status).toBe(401)
      expect((await call(app, 'PUT', '/api/vault/recovery', { body: {} })).status).toBe(401)
      expect((await call(app, 'POST', '/api/vault/entries/batch', { body: {} })).status).toBe(401)
    })
    test('challenges require an existing vault', async () => {
      const cookie = await login(42)
      expect((await call(app, 'POST', '/api/vault/challenges', { cookie })).status).toBe(404)
    })
  })
})
