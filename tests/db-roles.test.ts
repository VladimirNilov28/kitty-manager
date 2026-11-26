import { afterAll, beforeAll, describe, expect, test } from 'bun:test'
import { migrate } from 'drizzle-orm/postgres-js/migrator'
import postgres from 'postgres'
import { createDb } from '../src/server/database'
import { adminUrl, createDatabase, databaseUrl, dropDatabase, newDatabaseName } from './helpers/db'
import { createHarness, type Json } from './helpers/harness'
import { encodeRecoveryKey, generateRecoverySecret, wrapDekForRecovery, unwrapDek } from '../src/crypto'
import { batchPayload } from '../src/shared/batch'
import { runtimeRoleProblems } from '../src/server/startup'

// Clean initialisation from an EMPTY PostgreSQL database, with three separate roles:
//   administrator (the configured superuser): creates roles and the database
//   migrator: owns the schema and runs the migrations
//   application: restricted runtime role (CRUD on the tables, nothing else)
// Everything happens in a disposable database and disposable roles that are dropped afterwards.

const suffix = crypto.randomUUID().replaceAll('-', '').slice(0, 8)
const MIGRATOR = `kt_migrator_${suffix}`
const APP = `kt_app_${suffix}`
const MIGRATOR_PASSWORD = crypto.randomUUID()
const APP_PASSWORD = crypto.randomUUID()
const DB = newDatabaseName()

let reachable = true
const admin = postgres(adminUrl().toString(), { max: 1, connect_timeout: 3, onnotice: () => {} })
try {
  await admin`select 1`
} catch (err) {
  reachable = false
  console.warn(`[tests] PostgreSQL unavailable, skipping role tests (${err instanceof Error ? err.message : 'error'})`)
}

const withCredentials = (name: string, user: string, password: string) => {
  const url = databaseUrl(name)
  url.username = user
  url.password = password
  return url.toString()
}

describe.skipIf(!reachable)('clean initialisation and restricted roles (PostgreSQL)', () => {
  let migratorDb: ReturnType<typeof createDb>
  let appDb: ReturnType<typeof createDb>

  beforeAll(async () => {
    await admin.unsafe(`create role "${MIGRATOR}" login password '${MIGRATOR_PASSWORD}' nosuperuser nocreatedb nocreaterole noinherit`)
    await admin.unsafe(`create role "${APP}" login password '${APP_PASSWORD}' nosuperuser nocreatedb nocreaterole noinherit`)
    await createDatabase(DB, MIGRATOR)
    // Infrastructure (administrator): the application role may connect and use the schema, and gets
    // CRUD on whatever the migrator creates from now on. It never owns or alters anything.
    const infra = postgres(databaseUrl(DB).toString(), { max: 1, onnotice: () => {} })
    try {
      await infra.unsafe(`revoke all on database "${DB}" from public`)
      await infra.unsafe(`grant connect on database "${DB}" to "${APP}"`)
      await infra.unsafe(`grant usage on schema public to "${APP}"`)
      await infra.unsafe(`alter default privileges for role "${MIGRATOR}" in schema public grant select, insert, update, delete on tables to "${APP}"`)
    } finally {
      await infra.end()
    }
    migratorDb = createDb(withCredentials(DB, MIGRATOR, MIGRATOR_PASSWORD))
    await migrate(migratorDb, { migrationsFolder: './drizzle' })
    appDb = createDb(withCredentials(DB, APP, APP_PASSWORD))
  })

  afterAll(async () => {
    await appDb?.$client.end()
    await migratorDb?.$client.end()
    await dropDatabase(DB)
    await admin.unsafe(`drop role if exists "${APP}"`)
    await admin.unsafe(`drop role if exists "${MIGRATOR}"`)
    await admin.end()
  })

  test('the migrations build the complete current schema from an empty database, and nothing legacy', async () => {
    const tables = await migratorDb.$client`select table_name from information_schema.tables where table_schema = 'public' order by 1`
    expect(tables.map((r) => r.table_name)).toEqual(['auth_replays', 'sessions', 'users', 'vault_entries', 'vaults', 'write_challenges'])
    const columns = await migratorDb.$client`select column_name, is_nullable from information_schema.columns where table_name = 'vaults'`
    const nullable = Object.fromEntries(columns.map((c) => [c.column_name, c.is_nullable]))
    expect(nullable.write_key).toBe('NO')
    expect(nullable.sealed_write_key).toBe('NO')
    expect(nullable.recovery_envelope).toBe('YES')
    expect(nullable.write_key_revision).toBeUndefined() // the legacy registration counter is gone
    const triggers = await migratorDb.$client`select tgname from pg_trigger where not tgisinternal`
    expect(triggers.map((t) => t.tgname)).toEqual(['vaults_protect_keys'])
    const checks = await migratorDb.$client`select conname from pg_constraint where conrelid = 'vaults'::regclass and contype = 'c' order by 1`
    expect(checks.map((c) => c.conname)).toEqual(
      expect.arrayContaining(['vaults_write_key_length', 'vaults_sealed_write_key_length', 'vaults_recovery_consistent', 'vaults_wrapped_key_length']),
    )
  })

  test('running the migrations again is a no-op', async () => {
    await migrate(migratorDb, { migrationsFolder: './drizzle' })
  })

  test('the application role can do CRUD but cannot change the schema or the integrity rules', async () => {
    const sql = appDb.$client
    expect((await sql`select count(*)::int as n from vaults`)[0]!.n).toBe(0) // SELECT works
    const denied = (statement: string) => expect(sql.unsafe(statement)).rejects.toThrow(/permission denied|must be owner/)
    await denied('create table intruder (id int)')
    await denied('alter table vaults add column intruder int')
    await denied('alter table vaults drop column write_key')
    await denied('alter table vaults disable trigger vaults_protect_keys')
    await denied('drop trigger vaults_protect_keys on vaults')
    await denied('drop table vaults')
    await denied('truncate vaults')
    await denied('create role intruder')
    await denied('create schema intruder')
    await denied('create function intruder() returns int language sql as $$ select 1 $$')
    const privileges = await sql`select
      has_table_privilege('vaults', 'SELECT') as sel, has_table_privilege('vaults', 'INSERT') as ins,
      has_table_privilege('vaults', 'UPDATE') as upd, has_table_privilege('vaults', 'DELETE') as del,
      has_table_privilege('vaults', 'TRUNCATE') as trunc, has_table_privilege('vaults', 'TRIGGER') as trig,
      has_table_privilege('vaults', 'REFERENCES') as ref, has_database_privilege(current_database(), 'CREATE') as dbcreate,
      has_schema_privilege('public', 'CREATE') as schemacreate`
    expect(privileges[0]).toEqual({ sel: true, ins: true, upd: true, del: true, trunc: false, trig: false, ref: false, dbcreate: false, schemacreate: false })
    // not even the migration bookkeeping
    await denied('delete from drizzle.__drizzle_migrations')
    const [flags] = await sql`select rolsuper, rolcreaterole, rolcreatedb from pg_roles where rolname = current_user`
    expect(flags).toEqual({ rolsuper: false, rolcreaterole: false, rolcreatedb: false })
  })

  test('the production startup guard accepts the restricted role and refuses owner and administrator credentials', async () => {
    expect(await runtimeRoleProblems(appDb)).toEqual([])
    expect((await runtimeRoleProblems(migratorDb)).join(' ')).toContain('owns the vault tables')
    const adminDb = createDb(databaseUrl(DB).toString())
    try {
      expect((await runtimeRoleProblems(adminDb)).join(' ')).toContain('superuser')
    } finally {
      await adminDb.$client.end()
    }
  })

  test('the whole application works as the restricted role: vault, signed writes, recovery and import', async () => {
    const h = createHarness(appDb)
    const cookie = await h.login(500)
    const c = await h.createProtectedVault(cookie, 'role test password')
    await h.signedCreate(cookie, c, 'as the restricted role')

    const dek = await unwrapDek(c.password, c.vaultId, c.wrappedKey, { minMemoryKiB: 8, maxMemoryKiB: 1 << 20, minIterations: 1, maxIterations: 6 })
    const envelope = await wrapDekForRecovery(dek, generateRecoverySecret(), c.vaultId)
    expect(await encodeRecoveryKey(generateRecoverySecret())).toMatch(/^KRK1-/)
    const rec = await h.call('PUT', '/api/vault/recovery', {
      cookie,
      body: { envelope, expectedRevision: 0 },
      headers: await h.proof(cookie, c, { op: 'set-recovery', recordId: '', expectedRevision: 0, payload: envelope }),
    })
    expect(rec.status).toBe(200)

    const entries = await Promise.all([1, 2, 3].map(() => h.sealedEntry(c)))
    const batch = await h.call('POST', '/api/vault/entries/batch', {
      cookie,
      body: { entries },
      headers: await h.proof(cookie, c, { op: 'import-entries', recordId: '', expectedRevision: 0, payload: batchPayload(entries) }),
    })
    expect(batch.status).toBe(201)
    const list = (await (await h.call('GET', '/api/vault/entries', { cookie })).json()) as Json
    expect(list.entries).toHaveLength(4)
    // The integrity trigger also protects against the application role itself.
    await expect(appDb.$client.unsafe(`update vaults set write_key = repeat('A', 122)`)).rejects.toThrow(/immutable/)
    await expect(appDb.$client.unsafe(`update vaults set recovery_envelope = null, recovery_revision = 0`)).rejects.toThrow()
  })
})
