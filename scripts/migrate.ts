// One-shot production migration (docs/deployment.md). Runs as the MIGRATOR role from a separate
// container; the long-running application never sees these credentials and never migrates.
//
//   MIGRATION_DATABASE_URL=postgres://kitty_migrator:...@host:5432/kitty_manager?sslmode=verify-full
//
// Exit code 0 only when every migration is applied and the resulting schema is the one the server
// expects. Nothing here prints the connection string or any secret.

import { sql } from 'drizzle-orm'
import { drizzle } from 'drizzle-orm/postgres-js'
import { migrate } from 'drizzle-orm/postgres-js/migrator'
import postgres from 'postgres'
import * as schema from '../src/server/database/schema'
import { databaseTlsProblems, schemaProblems } from '../src/server/startup'

const url = Bun.env.MIGRATION_DATABASE_URL
if (!url) {
  console.error('migration refused: MIGRATION_DATABASE_URL is not set')
  process.exit(1)
}
const tls = databaseTlsProblems(url).map((p) => p.replace('DATABASE_URL', 'MIGRATION_DATABASE_URL'))
if (tls.length > 0) {
  for (const problem of tls) console.error(`migration refused: ${problem}`)
  process.exit(1)
}

const client = postgres(url, { max: 1, connect_timeout: 15, onnotice: () => {} })
const db = drizzle(client, { schema })
try {
  const [who] = await db.execute<{ user: string }>(sql`select current_user as user`)
  console.log(`migrating as role ${who?.user ?? '?'}`)
  await migrate(db, { migrationsFolder: Bun.env.MIGRATIONS_DIR ?? './drizzle' })
  const problems = await schemaProblems(db)
  if (problems.length > 0) {
    for (const problem of problems) console.error(`migration failed verification: ${problem}`)
    process.exit(1)
  }
  console.log('migrations applied; schema verified')
} catch (err) {
  // Error messages from the driver can include query text; print the class and Postgres code only.
  const code = (err as { code?: string }).code
  console.error(`migration failed: ${err instanceof Error ? err.name : 'error'}${code ? ` (${code})` : ''}`)
  process.exit(1)
} finally {
  await client.end({ timeout: 5 })
}
