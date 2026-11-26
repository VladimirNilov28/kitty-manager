import { drizzle } from 'drizzle-orm/postgres-js'
import postgres from 'postgres'
import { env } from '../env'
import * as schema from './schema'

export type Database = ReturnType<typeof createDb>

export function createDb(url: string) {
  // postgres.js connects lazily, so creating this needs no running database.
  // Small, bounded pool for a small managed database; timeouts keep a dead database from hanging
  // requests or shutdown. TLS verification is enforced at startup (startup.ts), not here.
  return drizzle(postgres(url, { max: 10, idle_timeout: 30, connect_timeout: 10 }), { schema })
}

export const db = createDb(env.databaseUrl)
