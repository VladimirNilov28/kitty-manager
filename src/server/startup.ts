// Fail-closed startup checks. They only read the catalog (any role may), never change anything and
// never print connection strings or secrets.

import { sql } from 'drizzle-orm'
import { parseAlphaAccess } from './alpha'
import type { Database } from './database'

/** Problems that make a PRODUCTION configuration unsafe. Empty means acceptable. */
export function productionConfigProblems(vars: Record<string, string | undefined>): string[] {
  const problems: string[] = []
  if (!vars.DATABASE_URL) problems.push('DATABASE_URL must be set (the development default is not used in production)')
  if (vars.COOKIE_SECURE === 'false') problems.push('COOKIE_SECURE=false is for plain-HTTP local runs only')
  if (!vars.BOT_TOKEN) problems.push('BOT_TOKEN must be set (without it nobody can sign in)')
  try {
    if (!vars.WEBAPP_URL || new URL(vars.WEBAPP_URL).protocol !== 'https:') problems.push('WEBAPP_URL must be the public https:// URL of the Mini App')
  } catch {
    problems.push('WEBAPP_URL must be the public https:// URL of the Mini App')
  }
  if (vars.TRUST_PROXY !== 'true' && vars.TRUST_PROXY !== 'false') problems.push('TRUST_PROXY must be set to "true" (behind the reverse proxy) or "false"')
  if (!vars.ALPHA_ACCESS) problems.push('ALPHA_ACCESS must be set explicitly to "allowlist" or "open"')
  problems.push(...parseAlphaAccess(vars).problems)
  problems.push(...databaseTlsProblems(vars.DATABASE_URL))
  return problems
}

/**
 * postgres.js treats sslmode=require/prefer/allow as "encrypt but do not verify" (it disables
 * certificate checking), so only `verify-full` (chain and hostname verification) is accepted.
 */
export function databaseTlsProblems(url: string | undefined): string[] {
  if (!url) return []
  try {
    const parsed = new URL(url)
    return parsed.searchParams.get('sslmode') === 'verify-full'
      ? []
      : ['DATABASE_URL must end with ?sslmode=verify-full (certificate chain and hostname verification)']
  } catch {
    return ['DATABASE_URL is not a valid URL']
  }
}

/**
 * The schema the code expects: the immutable-key trigger and the recovery column exist and the
 * legacy write-key revision column does not. A stale database (for example a development database
 * created before the migrations were consolidated) otherwise fails later with an opaque 500.
 */
export async function schemaProblems(db: Database): Promise<string[]> {
  const rows = await db.execute<{ trigger: boolean; recovery: boolean; legacy: boolean }>(sql`
    select
      exists (select 1 from pg_trigger t join pg_class c on c.oid = t.tgrelid where c.relname = 'vaults' and t.tgname = 'vaults_protect_keys' and not t.tgisinternal) as trigger,
      exists (select 1 from information_schema.columns where table_schema = 'public' and table_name = 'vaults' and column_name = 'recovery_envelope') as recovery,
      exists (select 1 from information_schema.columns where table_schema = 'public' and table_name = 'vaults' and column_name = 'write_key_revision') as legacy`)
  const row = rows[0]
  if (!row) return ['could not read the database catalog']
  const problems: string[] = []
  if (!row.trigger) problems.push('trigger vaults_protect_keys is missing')
  if (!row.recovery) problems.push('column vaults.recovery_envelope is missing')
  if (row.legacy) problems.push('legacy column vaults.write_key_revision exists')
  return problems.length > 0 ? [...problems, 'the database was not created by the current migration; initialise an EMPTY database with `bun run db:migrate`'] : []
}

/**
 * Production runtime credentials must be the restricted application role: not a superuser, not
 * able to create objects in the public schema, not the owner of the vault tables (an owner can
 * disable the integrity trigger or alter the schema). Migrations use a different role.
 */
export async function runtimeRoleProblems(db: Database): Promise<string[]> {
  const rows = await db.execute<{ super: boolean; create: boolean; owner: boolean }>(sql`
    select
      (select rolsuper from pg_roles where rolname = current_user) as super,
      has_schema_privilege(current_user, 'public', 'CREATE') as create,
      coalesce((select tableowner = current_user from pg_tables where schemaname = 'public' and tablename = 'vaults'), false) as owner`)
  const row = rows[0]
  if (!row) return ['could not read the database role']
  const problems: string[] = []
  if (row.super) problems.push('the database user is a superuser')
  if (row.create) problems.push('the database user can create objects in schema public')
  if (row.owner) problems.push('the database user owns the vault tables')
  return problems.length > 0 ? [...problems, 'run the server as the restricted application role (docs/disaster-recovery.md)'] : []
}
