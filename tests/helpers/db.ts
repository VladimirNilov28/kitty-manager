import { migrate } from 'drizzle-orm/postgres-js/migrator'
import postgres from 'postgres'
import { createDb } from '../../src/server/database'
import { env } from '../../src/server/env'

// Every test file gets its own DISPOSABLE database, created empty and migrated from
// ./drizzle, then dropped again. Nothing here ever touches the development database or any
// pre-existing data, and every run proves the migrations build the schema from scratch.

type TestDb = ReturnType<typeof createDb>
const names = new WeakMap<TestDb, string>()
const PREFIX = 'kitty_test_'
/** Leftovers from a crashed run are dropped once they are this old and have no connections. */
const ORPHAN_AGE_MS = 15 * 60 * 1000

/** Connection URL to the server's maintenance database, as the configured (administrator) user. */
export function adminUrl(): URL {
  const url = new URL(env.databaseUrl)
  url.pathname = '/postgres'
  return url
}

export function databaseUrl(name: string, base: URL = adminUrl()): URL {
  const url = new URL(base)
  url.pathname = '/' + name
  return url
}

async function dropOrphans(sql: postgres.Sql): Promise<void> {
  const rows = await sql<{ datname: string }[]>`
    select datname from pg_database
    where datname like ${PREFIX + '%'}
      and not exists (select 1 from pg_stat_activity a where a.datname = pg_database.datname)`
  for (const { datname } of rows) {
    const created = Number(datname.slice(PREFIX.length).split('_')[0])
    if (Number.isFinite(created) && Date.now() - created > ORPHAN_AGE_MS) {
      await sql.unsafe(`drop database if exists "${datname}"`).catch(() => {})
    }
  }
}

/** A fresh, uniquely named database name for one test file or scenario. */
export const newDatabaseName = (): string => `${PREFIX}${Date.now()}_${crypto.randomUUID().replaceAll('-', '').slice(0, 10)}`

export async function createDatabase(name: string, owner?: string): Promise<void> {
  const sql = postgres(adminUrl().toString(), { max: 1, connect_timeout: 3, onnotice: () => {} })
  try {
    await dropOrphans(sql)
    await sql.unsafe(`create database "${name}"${owner ? ` owner "${owner}"` : ''}`)
  } finally {
    await sql.end()
  }
}

export async function dropDatabase(name: string): Promise<void> {
  const sql = postgres(adminUrl().toString(), { max: 1, connect_timeout: 3, onnotice: () => {} })
  try {
    await sql.unsafe(`drop database if exists "${name}" with (force)`)
  } finally {
    await sql.end()
  }
}

/**
 * Creates a disposable database, applies every migration, and connects to it.
 * Returns null when PostgreSQL is unreachable so DB-backed suites can be skipped loudly.
 * Release it with `closeTestDb(db)`.
 */
export async function openTestDb(): Promise<TestDb | null> {
  const name = newDatabaseName()
  try {
    await createDatabase(name)
    const db = createDb(databaseUrl(name).toString())
    names.set(db, name)
    await migrate(db, { migrationsFolder: './drizzle' })
    return db
  } catch (err) {
    console.warn(
      `[tests] PostgreSQL unavailable, skipping DB-backed tests (${err instanceof Error ? err.message : 'error'}). Run: docker compose up -d`,
    )
    return null
  }
}

/** Closes the connection and drops the disposable database. */
export async function closeTestDb(db: TestDb | null | undefined): Promise<void> {
  if (!db) return
  const name = names.get(db)
  await db.$client.end()
  if (name) await dropDatabase(name)
}
