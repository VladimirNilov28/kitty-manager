import { afterAll, describe, expect, test } from 'bun:test'
import { decryptRecord, encryptRecord, unwrapDek, unlockVault } from '../src/crypto'
import { openBackup, sealBackup } from '../src/crypto/backup'
import { encodeBackupPayload, parseBackupPayload } from '../src/client/features/backup/payload'
import { planImport, selectForImport } from '../src/client/features/backup/plan'
import { decodeRecord, encodeRecord, type RecordData } from '../src/client/features/entries/record'
import { vaultEntries, vaults } from '../src/server/database/schema'
import { batchPayload } from '../src/shared/batch'
import { closeTestDb, openTestDb } from './helpers/db'
import { createHarness, FLOOR, type Json } from './helpers/harness'

// Disaster recovery, end to end: records survive the complete loss of the original deployment.
// Two ISOLATED databases (each created empty and migrated from scratch). The first is destroyed
// before the backup is restored into the second, which has a different Telegram identity, a
// different vault id and independent DEK, wrapping key and write key.

const BACKUP_PASSWORD = 'synthetic backup passphrase'
const BACKUP_OPTIONS = { kdfParams: FLOOR, kdfLimits: { minMemoryKiB: 8, maxMemoryKiB: 1 << 20, minIterations: 1, maxIterations: 6 } }
const RECORDS: RecordData[] = [
  { title: 'Mailbox', username: 'cat@example.com', password: 'synthetic-pw-1', url: 'https://mail.example.com', notes: 'first' },
  { title: 'Bank', username: 'nine-lives', password: 'synthetic-pw-2', url: '', notes: 'a note\nwith two lines' },
  { title: 'Ünïcödé 🐈', username: '', password: 'synthetic-pw-3', url: '', notes: '' },
]

const dbA = await openTestDb()
const dbB = await openTestDb()

describe.skipIf(!dbA || !dbB)('clean deployment restore from an encrypted backup (two PostgreSQL databases)', () => {
  afterAll(async () => {
    await closeTestDb(dbA)
    await closeTestDb(dbB)
  })

  test('the whole disaster-recovery workflow', async () => {
    // ---- 1. The original deployment: a vault with records, then an encrypted backup ----
    const a = createHarness(dbA!)
    const cookieA = await a.login(4_001)
    const clientA = await a.createProtectedVault(cookieA, 'source master password')
    for (const record of RECORDS) {
      const id = crypto.randomUUID()
      const envelope = await encryptRecord(clientA.key, { vaultId: clientA.vaultId, recordId: id }, encodeRecord(record))
      const headers = await a.proof(cookieA, clientA, { op: 'create-entry', recordId: id, expectedRevision: 0, payload: envelope })
      expect((await a.call('POST', '/api/vault/entries', { cookie: cookieA, body: { id, envelope }, headers })).status).toBe(201)
    }
    const list = ((await (await a.call('GET', '/api/vault/entries', { cookie: cookieA })).json()) as Json).entries as { id: string; envelope: string }[]
    const exported: RecordData[] = []
    for (const e of list) exported.push(decodeRecord(await decryptRecord(clientA.key, { vaultId: clientA.vaultId, recordId: e.id }, e.envelope))!)
    expect(exported).toHaveLength(3)

    const file = await sealBackup(BACKUP_PASSWORD, encodeBackupPayload(exported), BACKUP_OPTIONS)
    const raw = Buffer.from(file).toString('latin1')
    for (const secret of ['Mailbox', 'synthetic-pw-1', clientA.vaultId, 'cat@example.com', BACKUP_PASSWORD]) expect(raw).not.toContain(secret)

    // Keep only what the user keeps: the file and its password. Destroy the original environment.
    const originalVaultId = clientA.vaultId
    const originalWrappedKey = clientA.wrappedKey
    const originalWriteKey = clientA.writeKey
    await closeTestDb(dbA)
    // (the original database is gone from here on; nothing below touches it)

    // ---- 2. A completely fresh deployment, another Telegram identity, a new vault ----
    const b = createHarness(dbB!)
    const cookieB = await b.login(9_009)
    const clientB = await b.createProtectedVault(cookieB, 'a different master password')
    expect(clientB.vaultId).not.toBe(originalVaultId)
    expect(clientB.wrappedKey).not.toBe(originalWrappedKey)
    expect(clientB.writeKey).not.toBe(originalWriteKey)
    expect(await dbB!.select().from(vaultEntries)).toHaveLength(0)

    // ---- 3. Restore: open the backup (password only), validate, plan, re-encrypt under B's DEK ----
    const opened = parseBackupPayload(await openBackup(BACKUP_PASSWORD, file, { kdfLimits: BACKUP_OPTIONS.kdfLimits }))
    if (!opened.ok) throw new Error('backup did not parse')
    const plan = planImport([], opened.payload.records)
    const toImport = selectForImport(plan, 'keep_both')
    const byTitle = (x: RecordData, y: RecordData) => x.title.localeCompare(y.title)
    expect([...toImport].sort(byTitle)).toEqual([...RECORDS].sort(byTitle))

    const entries = await Promise.all(
      toImport.map(async (record) => {
        const id = crypto.randomUUID()
        return { id, envelope: await encryptRecord(clientB.key, { vaultId: clientB.vaultId, recordId: id }, encodeRecord(record)) }
      }),
    )
    const headers = await b.proof(cookieB, clientB, { op: 'import-entries', recordId: '', expectedRevision: 0, payload: batchPayload(entries) })
    expect((await b.call('POST', '/api/vault/entries/batch', { cookie: cookieB, body: { entries }, headers })).status).toBe(201)

    // ---- 4. Verify, and keep working normally ----
    const vault = ((await (await b.call('GET', '/api/vault', { cookie: cookieB })).json()) as Json).vault
    const unlocked = await unlockVault('a different master password', vault.id, vault.wrappedKey)
    const restored = ((await (await b.call('GET', '/api/vault/entries', { cookie: cookieB })).json()) as Json).entries as { id: string; envelope: string; revision: number }[]
    expect(restored).toHaveLength(3)
    const texts: RecordData[] = []
    for (const e of restored) texts.push(decodeRecord(await decryptRecord(unlocked, { vaultId: clientB.vaultId, recordId: e.id }, e.envelope))!)
    expect([...texts].sort(byTitle)).toEqual([...RECORDS].sort(byTitle))

    // Normal signed CRUD on a restored record.
    const target = restored[0]!
    const updated = await encryptRecord(clientB.key, { vaultId: clientB.vaultId, recordId: target.id }, encodeRecord({ ...RECORDS[0]!, notes: 'edited after restore' }))
    const putHeaders = await b.proof(cookieB, clientB, { op: 'update-entry', recordId: target.id, expectedRevision: target.revision, payload: updated })
    expect((await b.call('PUT', `/api/vault/entries/${target.id}`, { cookie: cookieB, body: { envelope: updated, expectedRevision: target.revision }, headers: putHeaders })).status).toBe(200)
    const delHeaders = await b.proof(cookieB, clientB, { op: 'delete-entry', recordId: restored[1]!.id, expectedRevision: restored[1]!.revision, payload: '' })
    expect((await b.call('DELETE', `/api/vault/entries/${restored[1]!.id}?expectedRevision=${restored[1]!.revision}`, { cookie: cookieB, headers: delHeaders })).status).toBe(204)

    // The destination vault never held anything of the original one.
    const [row] = await dbB!.select().from(vaults)
    expect(row!.id).toBe(clientB.vaultId)
    expect(JSON.stringify(await dbB!.select().from(vaults))).not.toContain(originalVaultId)
    // The original master password opens nothing in the new deployment; neither does the backup password.
    await expect(unwrapDek('source master password', vault.id, vault.wrappedKey, BACKUP_OPTIONS.kdfLimits)).rejects.toThrow()
    await expect(unwrapDek(BACKUP_PASSWORD, vault.id, vault.wrappedKey, BACKUP_OPTIONS.kdfLimits)).rejects.toThrow()

    // ---- 5. Restoring the same file again is recognised, never duplicated ----
    // Bank was deleted and Mailbox edited above
    const survivors = texts.filter((t) => t.title !== RECORDS[1]!.title).map((t) => (t.title === 'Mailbox' ? { ...t, notes: 'edited after restore' } : t))
    const again = planImport(survivors, [...opened.payload.records].sort(byTitle))
    expect(Object.fromEntries(again.map((p) => [p.record.title, p.status]))).toEqual({ Bank: 'new', Mailbox: 'similar', 'Ünïcödé 🐈': 'identical' })
  })
})
