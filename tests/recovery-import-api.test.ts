import { afterAll, beforeEach, describe, expect, test } from 'bun:test'
import { sql } from 'drizzle-orm'
import {
  changeMasterPassword,
  decryptRecord,
  encodeRecoveryKey,
  generateRecoverySecret,
  openWriteKey,
  parseRecoveryKey,
  unlockVault,
  unwrapDek,
  unwrapDekForRecovery,
  wrapDekForRecovery,
} from '../src/crypto'
import { importAesKey } from '../src/crypto/aead'
import { fromBase64Url, toBase64Url } from '../src/crypto/encoding'
import { authReplays, sessions, users, vaultEntries, vaults, writeChallenges } from '../src/server/database/schema'
import { batchPayload, MAX_BATCH_ENTRIES } from '../src/shared/batch'
import { DEFAULT_VAULT_LIMITS } from '../src/server/vault/validation'
import { closeTestDb, openTestDb } from './helpers/db'
import { createHarness, FLOOR, type Json } from './helpers/harness'

// Recovery envelope storage and signed bulk import, against PostgreSQL with signed writes required.
// The attacker holds a fully valid Telegram session for the victim's account, nothing else.

const db = await openTestDb()

describe.skipIf(!db)('recovery and signed import (PostgreSQL)', () => {
  const h = createHarness(db!)
  const { call, login, proof, createProtectedVault, sealedEntry, signedCreate } = h
  const rawVault = async () => (await db!.select().from(vaults))[0]!
  const rawEntries = () => db!.select().from(vaultEntries)

  beforeEach(async () => {
    await db!.delete(vaultEntries)
    await db!.delete(vaults)
    await db!.delete(writeChallenges)
    await db!.delete(sessions)
    await db!.delete(authReplays)
    await db!.delete(users)
  })
  afterAll(() => closeTestDb(db))

  /** A recovery envelope exactly as the client's worker produces it. */
  async function recoveryFor(c: Awaited<ReturnType<typeof h.legitimateClient>>) {
    const secret = generateRecoverySecret()
    const dek = await unwrapDek(c.password, c.vaultId, c.wrappedKey, { minMemoryKiB: 8, maxMemoryKiB: 1 << 20, minIterations: 1, maxIterations: 6 })
    const envelope = await wrapDekForRecovery(dek, secret, c.vaultId)
    return { secret, envelope, text: await encodeRecoveryKey(secret) }
  }

  const setRecovery = async (cookie: string, c: Parameters<typeof proof>[1], envelope: string, expectedRevision: number) =>
    call('PUT', '/api/vault/recovery', {
      cookie,
      body: { envelope, expectedRevision },
      headers: await proof(cookie, c, { op: 'set-recovery', recordId: '', expectedRevision, payload: envelope }),
    })

  describe('recovery envelope', () => {
    test('a legitimate signed request stores it; it is returned with the vault and opens only with the recovery key', async () => {
      const cookie = await login(1)
      const c = await createProtectedVault(cookie)
      const { id } = await signedCreate(cookie, c, 'before recovery setup')
      const r = await recoveryFor(c)

      const res = await setRecovery(cookie, c, r.envelope, 0)
      expect(res.status).toBe(200)
      const { vault } = (await res.json()) as Json
      expect(vault).toMatchObject({ recoveryEnvelope: r.envelope, recoveryRevision: 1 })
      expect((await rawVault()).recoveryEnvelope).toBe(r.envelope)

      // Anyone with a session can download the envelope; without the 256-bit key it is useless.
      const attacker = await login(1)
      const downloaded = ((await (await call('GET', '/api/vault', { cookie: attacker })).json()) as Json).vault
      await expect(unwrapDekForRecovery(generateRecoverySecret(), c.vaultId, downloaded.recoveryEnvelope)).rejects.toThrow()
      const dek = await unwrapDekForRecovery(await parseRecoveryKey(r.text), c.vaultId, downloaded.recoveryEnvelope)
      const key = await importAesKey(dek)
      const entry = ((await (await call('GET', `/api/vault/entries/${id}`, { cookie })).json()) as Json).entry
      expect(new TextDecoder().decode(await decryptRecord(key, { vaultId: c.vaultId, recordId: id }, entry.envelope))).toBe('before recovery setup')
    })

    test('an attacker with only a Telegram session cannot set, replace or remove it', async () => {
      const victim = await login(10)
      const c = await createProtectedVault(victim)
      const real = await recoveryFor(c)
      expect((await setRecovery(victim, c, real.envelope, 0)).status).toBe(200)
      const attacker = await login(10)
      const mine = await recoveryFor(c) // the attacker even has a well-formed envelope
      const body = { envelope: mine.envelope, expectedRevision: 1 }

      let res = await call('PUT', '/api/vault/recovery', { cookie: attacker, body })
      expect([res.status, ((await res.json()) as Json).error]).toEqual([403, 'write_auth_required'])
      const own = await h.legitimateClient('attacker') // signed with the attacker's own key
      res = await call('PUT', '/api/vault/recovery', { cookie: attacker, body, headers: await proof(attacker, c, { op: 'set-recovery', recordId: '', expectedRevision: 1, payload: mine.envelope }, own.signingKey) })
      expect([res.status, ((await res.json()) as Json).error]).toEqual([403, 'write_auth_invalid'])
      // a genuine proof of the victim for a different envelope or revision
      const genuine = await proof(victim, c, { op: 'set-recovery', recordId: '', expectedRevision: 1, payload: real.envelope })
      expect((await call('PUT', '/api/vault/recovery', { cookie: attacker, body, headers: genuine })).status).toBe(403)
      // replay of an accepted request
      const replayHeaders = await proof(victim, c, { op: 'set-recovery', recordId: '', expectedRevision: 1, payload: mine.envelope })
      expect((await call('PUT', '/api/vault/recovery', { cookie: victim, body, headers: replayHeaders })).status).toBe(200)
      expect((await call('PUT', '/api/vault/recovery', { cookie: attacker, body, headers: replayHeaders })).status).toBe(403)
      // and the database never lets it be removed
      await expect((async () => void (await db!.execute(sql`update vaults set recovery_envelope = null, recovery_revision = 0`)))()).rejects.toThrow()
      await expect((async () => void (await db!.execute(sql`update vaults set recovery_revision = 0`)))()).rejects.toThrow()
      expect((await rawVault()).recoveryRevision).toBe(2)
    })

    test('compare-and-swap: a stale revision conflicts; concurrent replacements, exactly one wins', async () => {
      const cookie = await login(11)
      const c = await createProtectedVault(cookie)
      const a = await recoveryFor(c)
      expect((await setRecovery(cookie, c, a.envelope, 0)).status).toBe(200)
      const stale = await recoveryFor(c)
      const conflict = await setRecovery(cookie, c, stale.envelope, 0)
      expect([conflict.status, ((await conflict.json()) as Json).currentRevision]).toEqual([409, 1])

      const candidates = await Promise.all(Array.from({ length: 5 }, () => recoveryFor(c)))
      const results = await Promise.all(candidates.map((r) => setRecovery(cookie, c, r.envelope, 1)))
      expect(results.filter((r) => r.status === 200)).toHaveLength(1)
      expect(results.filter((r) => r.status === 409)).toHaveLength(4)
      expect((await rawVault()).recoveryRevision).toBe(2)
    })

    test('malformed envelopes are rejected structurally, before anything is stored', async () => {
      const cookie = await login(12)
      const c = await createProtectedVault(cookie)
      const good = (await recoveryFor(c)).envelope
      const bytes = fromBase64Url(good, 128)
      const cases: [string, string][] = [
        ['garbage', 'invalid_envelope'],
        [toBase64Url(bytes.slice(0, 77)), 'invalid_envelope'],
        [toBase64Url(new Uint8Array(79)), 'invalid_envelope'],
        [toBase64Url(Uint8Array.from(bytes, (b, i) => (i === 0 ? 2 : b))), 'unsupported_version'],
        [toBase64Url(Uint8Array.from(bytes, (b, i) => (i === 1 ? 9 : b))), 'unsupported_version'],
        [good + '=', 'invalid_envelope'],
      ]
      for (const [envelope, error] of cases) {
        const res = await call('PUT', '/api/vault/recovery', { cookie, body: { envelope, expectedRevision: 0 } })
        expect([envelope.slice(0, 8), res.status, ((await res.json()) as Json).error]).toEqual([envelope.slice(0, 8), 400, error])
      }
      expect((await call('PUT', '/api/vault/recovery', { cookie, body: { envelope: good, expectedRevision: 0, extra: 1 } })).status).toBe(400)
      expect((await rawVault()).recoveryEnvelope).toBeNull()
    })

    test('replacement works and the replaced key stops being the current one', async () => {
      const cookie = await login(13)
      const c = await createProtectedVault(cookie)
      const first = await recoveryFor(c)
      const second = await recoveryFor(c)
      expect((await setRecovery(cookie, c, first.envelope, 0)).status).toBe(200)
      expect((await setRecovery(cookie, c, second.envelope, 1)).status).toBe(200)
      const current = (await rawVault()).recoveryEnvelope!
      expect(current).toBe(second.envelope)
      await expect(unwrapDekForRecovery(first.secret, c.vaultId, current)).rejects.toThrow()
      await unwrapDekForRecovery(second.secret, c.vaultId, current)
      // Honest limit (docs/key-rotation.md): the old envelope still opens with the old key, wherever a copy exists.
      await unwrapDekForRecovery(first.secret, c.vaultId, first.envelope)
    })

    test('recovery restores access AND write authority without the old master password', async () => {
      const cookie = await login(14)
      const c = await createProtectedVault(cookie, 'the forgotten password')
      const { id } = await signedCreate(cookie, c, 'survives recovery')
      const r = await recoveryFor(c)
      expect((await setRecovery(cookie, c, r.envelope, 0)).status).toBe(200)

      // The user has lost the master password. A new device: session + recovery key only.
      const { vault } = (await (await call('GET', '/api/vault', { cookie: await login(14) })).json()) as Json
      const dek = await unwrapDekForRecovery(await parseRecoveryKey(r.text.toLowerCase().replaceAll('-', ' ')), vault.id, vault.recoveryEnvelope)
      const key = await importAesKey(dek)
      // The write key is sealed under the DEK: recovering the DEK recovers the signing key.
      const { signingKey, spki } = await openWriteKey(key, vault.id, vault.sealedWriteKey)
      expect(toBase64Url(spki)).toBe(vault.writeKey)

      // Re-wrap the same DEK under a brand-new master password and replace it with a signed request.
      const next = 'a brand new master password'
      const wrapped = await changeMasterPasswordFromDek(dek, next, vault.id)
      const cookie2 = await login(14)
      const res = await call('PUT', '/api/vault/wrapped-key', {
        cookie: cookie2,
        body: { wrappedKey: wrapped, expectedRevision: vault.wrappedKeyRevision },
        headers: await proof(cookie2, { vaultId: vault.id, signingKey }, { op: 'replace-wrapped-key', recordId: '', expectedRevision: vault.wrappedKeyRevision, payload: wrapped }),
      })
      expect(res.status).toBe(200)

      const after = ((await (await call('GET', '/api/vault', { cookie: cookie2 })).json()) as Json).vault
      await expect(unlockVault('the forgotten password', after.id, after.wrappedKey)).rejects.toThrow()
      const unlocked = await unlockVault(next, after.id, after.wrappedKey)
      const entry = ((await (await call('GET', `/api/vault/entries/${id}`, { cookie: cookie2 })).json()) as Json).entry
      expect(new TextDecoder().decode(await decryptRecord(unlocked, { vaultId: after.id, recordId: id }, entry.envelope))).toBe('survives recovery')
      expect(after.writeKey).toBe(vault.writeKey) // the authorisation key is unchanged by recovery
    })
  })

  describe('signed bulk import', () => {
    const batchBody = (entries: { id: string; envelope: string }[]) => ({ entries })
    const signedBatch = async (cookie: string, c: Awaited<ReturnType<typeof h.legitimateClient>>, entries: { id: string; envelope: string }[]) =>
      call('POST', '/api/vault/entries/batch', {
        cookie,
        body: batchBody(entries),
        headers: await proof(cookie, c, { op: 'import-entries', recordId: '', expectedRevision: 0, payload: batchPayload(entries) }),
      })
    const makeEntries = (c: Parameters<typeof sealedEntry>[0], n: number) => Promise.all(Array.from({ length: n }, (_, i) => sealedEntry(c, `imported ${i}`)))

    test('a signed batch creates all entries atomically', async () => {
      const cookie = await login(20)
      const c = await createProtectedVault(cookie)
      const entries = await makeEntries(c, 5)
      const res = await signedBatch(cookie, c, entries)
      expect(res.status).toBe(201)
      const created = ((await res.json()) as Json).entries as Json[]
      expect(created.map((e) => e.id).sort()).toEqual(entries.map((e) => e.id).sort())
      expect(created.every((e) => e.revision === 1)).toBe(true)
      expect(await rawEntries()).toHaveLength(5)
      const stored = new Set((await rawEntries()).map((r) => r.id))
      for (const e of entries) expect(stored.has(e.id)).toBe(true)
    })

    test('an attacker with only a session cannot import: unsigned, forged, replayed or modified batches', async () => {
      const victim = await login(21)
      const c = await createProtectedVault(victim)
      const attacker = await login(21)
      const entries = await makeEntries(c, 3)
      const post = (headers?: Record<string, string>, list = entries) => call('POST', '/api/vault/entries/batch', { cookie: attacker, body: batchBody(list), headers })

      let res = await post()
      expect([res.status, ((await res.json()) as Json).error]).toEqual([403, 'write_auth_required'])
      const own = await h.legitimateClient('attacker')
      res = await post(await proof(attacker, c, { op: 'import-entries', recordId: '', expectedRevision: 0, payload: batchPayload(entries) }, own.signingKey))
      expect([res.status, ((await res.json()) as Json).error]).toEqual([403, 'write_auth_invalid'])
      // a genuine proof for a different batch (modified: one envelope swapped, one entry dropped, reordered)
      const genuine = await proof(victim, c, { op: 'import-entries', recordId: '', expectedRevision: 0, payload: batchPayload(entries) })
      const swapped = [entries[0]!, entries[1]!, { id: entries[2]!.id, envelope: (await sealedEntry(c, 'evil')).envelope }]
      expect((await post(genuine, swapped)).status).toBe(403)
      for (const variant of [entries.slice(0, 2), [...entries].reverse()]) {
        expect((await post(await proof(victim, c, { op: 'import-entries', recordId: '', expectedRevision: 0, payload: batchPayload(entries) }), variant)).status).toBe(403)
      }
      // another operation's signature over the same text is no import authorisation
      const asCreate = await proof(victim, c, { op: 'create-entry', recordId: '', expectedRevision: 0, payload: batchPayload(entries) })
      expect((await post(asCreate)).status).toBe(403)
      // the victim's real request, replayed by the attacker after it succeeded
      const real = await proof(victim, c, { op: 'import-entries', recordId: '', expectedRevision: 0, payload: batchPayload(entries) })
      expect((await call('POST', '/api/vault/entries/batch', { cookie: victim, body: batchBody(entries), headers: real })).status).toBe(201)
      expect((await post(real)).status).toBe(403)
      expect(await rawEntries()).toHaveLength(3)
    })

    test('all or nothing: an existing id, a duplicate id or a limit breach writes nothing', async () => {
      const cookie = await login(22)
      const c = await createProtectedVault(cookie)
      const existing = await signedCreate(cookie, c, 'already there')
      const fresh = await makeEntries(c, 2)

      // an id that exists is a conflict; the existing record is untouched
      const clash = { id: existing.id, envelope: (await sealedEntry(c, 'overwrite attempt')).envelope }
      const res = await signedBatch(cookie, c, [...fresh, clash])
      expect(res.status).toBe(409)
      expect(await rawEntries()).toHaveLength(1)
      expect((await rawEntries())[0]!.envelope).toBe(existing.envelope)

      // a duplicate id inside one batch is malformed
      expect((await signedBatch(cookie, c, [fresh[0]!, fresh[0]!])).status).toBe(400)
      // too many entries / empty / unknown fields / bad envelope
      expect((await call('POST', '/api/vault/entries/batch', { cookie, body: { entries: [] } })).status).toBe(400)
      const many = await makeEntries(c, MAX_BATCH_ENTRIES + 1)
      expect((await signedBatch(cookie, c, many)).status).toBe(400)
      expect((await call('POST', '/api/vault/entries/batch', { cookie, body: { entries: [{ ...fresh[0]!, extra: 1 }] } })).status).toBe(400)
      expect((await signedBatch(cookie, c, [{ id: crypto.randomUUID(), envelope: 'not an envelope' }])).status).toBe(400)
      expect(await rawEntries()).toHaveLength(1)

      // the entry count limit applies to batches too
      const limited = createHarness(db!, { vaultLimits: { ...DEFAULT_VAULT_LIMITS, maxEntries: 2 } })
      const lc = await limited.login(23)
      const lv = await limited.createProtectedVault(lc)
      const three = await Promise.all([1, 2, 3].map(() => limited.sealedEntry(lv)))
      const over = await limited.call('POST', '/api/vault/entries/batch', {
        cookie: lc,
        body: batchBody(three),
        headers: await limited.proof(lc, lv, { op: 'import-entries', recordId: '', expectedRevision: 0, payload: batchPayload(three) }),
      })
      expect(over.status).toBe(422)
      expect((await rawEntries()).filter((r) => r.vaultId === lv.vaultId)).toHaveLength(0)
    })

    test('retry after an unknown outcome: the same batch conflicts instead of duplicating', async () => {
      const cookie = await login(24)
      const c = await createProtectedVault(cookie)
      const entries = await makeEntries(c, 3)
      expect((await signedBatch(cookie, c, entries)).status).toBe(201)
      expect((await signedBatch(cookie, c, entries)).status).toBe(409) // a retry is safe: it never duplicates
      expect(await rawEntries()).toHaveLength(3)
    })

    test('imported ciphertext is bound to the destination vault: the source vault cannot decrypt it and vice versa', async () => {
      const cookie = await login(25)
      const dest = await createProtectedVault(cookie, 'destination password')
      const source = await h.legitimateClient('source password') // a different vault id and DEK
      const foreign = await sealedEntry(source, 'from the source vault')
      // The server cannot tell (it never decrypts); the client detects it at decryption time.
      expect((await signedBatch(cookie, dest, [foreign])).status).toBe(201)
      const stored = (await rawEntries())[0]!
      await expect(decryptRecord(dest.key, { vaultId: dest.vaultId, recordId: stored.id }, stored.envelope)).rejects.toThrow()
    })

    test('every user is isolated: batches only ever land in the caller\'s vault', async () => {
      const alice = await login(26)
      const bob = await login(27)
      const a = await createProtectedVault(alice)
      const b = await createProtectedVault(bob)
      const entries = await makeEntries(a, 2)
      expect((await signedBatch(alice, a, entries)).status).toBe(201)
      // Bob uses Alice's ids: independent records (ids are per owner), and Alice's stay untouched.
      const own = entries.map((e) => ({ id: e.id, envelope: e.envelope }))
      expect((await signedBatch(bob, b, own)).status).toBe(201)
      const rows = await rawEntries()
      expect(rows).toHaveLength(4)
      expect(new Set(rows.map((r) => r.ownerId)).size).toBe(2)
      // Alice's session with Bob's key (cross-vault signature) is refused.
      const more = await makeEntries(a, 1)
      const crossSigned = await proof(alice, { vaultId: a.vaultId, signingKey: b.signingKey }, { op: 'import-entries', recordId: '', expectedRevision: 0, payload: batchPayload(more) })
      expect((await call('POST', '/api/vault/entries/batch', { cookie: alice, body: batchBody(more), headers: crossSigned })).status).toBe(403)
    })
  })

  async function changeMasterPasswordFromDek(dek: Uint8Array<ArrayBuffer>, password: string, vaultId: string): Promise<string> {
    // What the worker does on recovery: wrap the recovered DEK under a new KEK.
    const { wrapDek } = await import('../src/crypto/vault')
    const { deriveKek } = await import('../src/crypto/kdf')
    const { generateNonce, generateSalt } = await import('../src/crypto/random')
    const salt = generateSalt()
    return wrapDek(dek, await deriveKek(password, salt, FLOOR), vaultId, FLOOR, salt, generateNonce())
  }
})
