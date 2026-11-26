import { and, asc, eq, gt, inArray, lt, ne, sql } from 'drizzle-orm'
import { toBase64Url } from '../../crypto/encoding'
import { randomBytes } from '../../crypto/random'
import { verifyWrite, type WriteOp } from '../../crypto/writeauth'
import { batchPayload } from '../../shared/batch'
import type { Database } from '../database'
import { vaultEntries, vaults, writeChallenges } from '../database/schema'
import type { VaultLimits } from './validation'

// Every function takes the owner id taken from the authenticated session and puts it in the
// WHERE clause of every statement. Ids supplied by clients (vault id, entry ids) are never
// sufficient to address a row on their own. Ciphertext is stored and returned opaquely.
//
// Every mutation of an existing vault is authorised by a signature from the vault's write key
// (docs/account-takeover-protection.md): a valid Telegram session alone changes nothing. The key
// is registered atomically with the vault and can never be replaced. Verification and the write
// happen in ONE transaction that holds the vault row lock, and the single-use challenge is
// consumed in that same transaction.

export interface VaultRecord {
  id: string
  wrappedKey: string
  wrappedKeyRevision: number
  writeKey: string
  sealedWriteKey: string
  recoveryEnvelope: string | null
  recoveryRevision: number
  formatVersion: number
  createdAt: Date
  updatedAt: Date
}

export interface EntryRecord {
  id: string
  envelope: string
  revision: number
  formatVersion: number
  createdAt: Date
  updatedAt: Date
}

const vaultColumns = {
  id: vaults.id,
  wrappedKey: vaults.wrappedKey,
  wrappedKeyRevision: vaults.wrappedKeyRevision,
  writeKey: vaults.writeKey,
  sealedWriteKey: vaults.sealedWriteKey,
  recoveryEnvelope: vaults.recoveryEnvelope,
  recoveryRevision: vaults.recoveryRevision,
  formatVersion: vaults.formatVersion,
  createdAt: vaults.createdAt,
  updatedAt: vaults.updatedAt,
}

const entryColumns = {
  id: vaultEntries.id,
  envelope: vaultEntries.envelope,
  revision: vaultEntries.revision,
  formatVersion: vaultEntries.formatVersion,
  createdAt: vaultEntries.createdAt,
  updatedAt: vaultEntries.updatedAt,
}

/** What the client sent to authorise one write (headers), not yet verified. */
export interface WriteProof {
  challenge: string
  signature: string
}

/** The operation being authorised, as the server understands it (never taken from the client). */
export interface WriteIntent {
  op: WriteOp
  recordId: string
  expectedRevision: number
  payload: string
}

export type AuthFailure = { status: 'auth_required' } | { status: 'auth_invalid' }

type Tx = Parameters<Parameters<Database['transaction']>[0]>[0]

/**
 * Decides whether a write may proceed. Runs inside the write's transaction, after the vault row
 * has been locked, so concurrent writes are serialised with the check.
 */
async function authorize(
  tx: Tx,
  ownerId: string,
  vault: VaultRecord,
  intent: WriteIntent,
  proof: WriteProof | null,
): Promise<AuthFailure | null> {
  if (!proof) return { status: 'auth_required' }
  // Consume the challenge first: whatever happens next, this nonce can never be used again.
  const consumed = await tx
    .delete(writeChallenges)
    .where(
      and(
        eq(writeChallenges.ownerId, ownerId),
        eq(writeChallenges.nonce, proof.challenge),
        gt(writeChallenges.expiresAt, new Date()),
      ),
    )
    .returning({ nonce: writeChallenges.nonce })
  if (consumed.length === 0) return { status: 'auth_invalid' }
  const ok = await verifyWrite(vault.writeKey, { ...intent, vaultId: vault.id, challenge: proof.challenge }, proof.signature)
  return ok ? null : { status: 'auth_invalid' }
}

const lockVault = (tx: Tx, ownerId: string) =>
  tx.select(vaultColumns).from(vaults).where(eq(vaults.ownerId, ownerId)).for('update')

export async function getVault(db: Database, ownerId: string): Promise<VaultRecord | null> {
  const [row] = await db.select(vaultColumns).from(vaults).where(eq(vaults.ownerId, ownerId)).limit(1)
  return row ?? null
}

/**
 * Creates the owner's vault with its complete cryptographic initialisation: the wrapped DEK and
 * the write-authorisation key pair arrive together and are stored in one INSERT (the columns are
 * NOT NULL), so a vault without write protection cannot exist. Returns null if the owner already
 * has one: the unique constraint makes concurrent initialisation safe, exactly one caller wins.
 *
 * Residual risk (docs/account-takeover-protection.md): whoever controls the Telegram account
 * before the owner's first initialisation can create the vault first.
 */
export async function createVault(
  db: Database,
  ownerId: string,
  input: { id: string; wrappedKey: string; writeKey: string; sealedWriteKey: string },
): Promise<VaultRecord | null> {
  const [row] = await db
    .insert(vaults)
    .values({ id: input.id, ownerId, wrappedKey: input.wrappedKey, writeKey: input.writeKey, sealedWriteKey: input.sealedWriteKey })
    .onConflictDoNothing()
    .returning(vaultColumns)
  return row ?? null
}

export type ReplaceWrappedKeyResult =
  | { status: 'ok'; vault: VaultRecord }
  | { status: 'not_found' }
  | { status: 'conflict'; currentRevision: number }
  | AuthFailure

/** Compare-and-swap on the wrapped key revision, authorised by a write signature. */
export async function replaceWrappedKey(
  db: Database,
  ownerId: string,
  input: { wrappedKey: string; expectedRevision: number },
  proof: WriteProof | null,
): Promise<ReplaceWrappedKeyResult> {
  return db.transaction(async (tx): Promise<ReplaceWrappedKeyResult> => {
    const [vault] = await lockVault(tx, ownerId)
    if (!vault) return { status: 'not_found' }
    const denied = await authorize(
      tx,
      ownerId,
      vault,
      { op: 'replace-wrapped-key', recordId: '', expectedRevision: input.expectedRevision, payload: input.wrappedKey },
      proof,
    )
    if (denied) return denied
    if (vault.wrappedKeyRevision !== input.expectedRevision) {
      return { status: 'conflict', currentRevision: vault.wrappedKeyRevision }
    }
    const [updated] = await tx
      .update(vaults)
      .set({
        wrappedKey: input.wrappedKey,
        wrappedKeyRevision: sql`${vaults.wrappedKeyRevision} + 1`,
        updatedAt: new Date(),
      })
      .where(and(eq(vaults.ownerId, ownerId), eq(vaults.wrappedKeyRevision, input.expectedRevision)))
      .returning(vaultColumns)
    return updated ? { status: 'ok', vault: updated } : { status: 'conflict', currentRevision: vault.wrappedKeyRevision }
  })
}

export type SetRecoveryResult =
  | { status: 'ok'; vault: VaultRecord }
  | { status: 'not_found' }
  | { status: 'conflict'; currentRevision: number }
  | AuthFailure

/**
 * Stores (revision 0 -> 1) or replaces (n -> n+1) the recovery envelope. Authorised by a write
 * signature, so a Telegram session alone can neither set, replace nor remove it; compare-and-swap
 * on `recoveryRevision` so a concurrent replacement is never overwritten silently.
 */
export async function setRecovery(
  db: Database,
  ownerId: string,
  input: { envelope: string; expectedRevision: number },
  proof: WriteProof | null,
): Promise<SetRecoveryResult> {
  return db.transaction(async (tx): Promise<SetRecoveryResult> => {
    const [vault] = await lockVault(tx, ownerId)
    if (!vault) return { status: 'not_found' }
    const denied = await authorize(
      tx,
      ownerId,
      vault,
      { op: 'set-recovery', recordId: '', expectedRevision: input.expectedRevision, payload: input.envelope },
      proof,
    )
    if (denied) return denied
    if (vault.recoveryRevision !== input.expectedRevision) {
      return { status: 'conflict', currentRevision: vault.recoveryRevision }
    }
    const [updated] = await tx
      .update(vaults)
      .set({ recoveryEnvelope: input.envelope, recoveryRevision: sql`${vaults.recoveryRevision} + 1`, updatedAt: new Date() })
      .where(and(eq(vaults.ownerId, ownerId), eq(vaults.recoveryRevision, input.expectedRevision)))
      .returning(vaultColumns)
    return updated ? { status: 'ok', vault: updated } : { status: 'conflict', currentRevision: vault.recoveryRevision }
  })
}

export const CHALLENGE_TTL_SECONDS = 120
export const MAX_OUTSTANDING_CHALLENGES = 32

/** Issues a single-use write challenge, or null when the owner has too many outstanding. */
export async function issueChallenge(
  db: Database,
  ownerId: string,
  now: Date = new Date(),
): Promise<{ challenge: string; expiresAt: Date } | null> {
  return db.transaction(async (tx) => {
    await tx.delete(writeChallenges).where(lt(writeChallenges.expiresAt, now))
    const [usage] = await tx
      .select({ count: sql<number>`count(*)::int` })
      .from(writeChallenges)
      .where(eq(writeChallenges.ownerId, ownerId))
    if ((usage?.count ?? 0) >= MAX_OUTSTANDING_CHALLENGES) return null
    const challenge = toBase64Url(randomBytes(16))
    const expiresAt = new Date(now.getTime() + CHALLENGE_TTL_SECONDS * 1000)
    await tx.insert(writeChallenges).values({ ownerId, nonce: challenge, expiresAt })
    return { challenge, expiresAt }
  })
}

export async function listEntries(
  db: Database,
  ownerId: string,
  page: { after?: string; limit: number },
): Promise<{ entries: EntryRecord[]; nextCursor: string | null }> {
  const rows = await db
    .select(entryColumns)
    .from(vaultEntries)
    .where(and(eq(vaultEntries.ownerId, ownerId), page.after ? gt(vaultEntries.id, page.after) : undefined))
    .orderBy(asc(vaultEntries.id))
    .limit(page.limit + 1)
  const entries = rows.slice(0, page.limit)
  return { entries, nextCursor: rows.length > page.limit ? entries.at(-1)!.id : null }
}

export async function getEntry(db: Database, ownerId: string, id: string): Promise<EntryRecord | null> {
  const [row] = await db
    .select(entryColumns)
    .from(vaultEntries)
    .where(and(eq(vaultEntries.ownerId, ownerId), eq(vaultEntries.id, id)))
    .limit(1)
  return row ?? null
}

export type CreateEntryResult =
  | { status: 'created'; entry: EntryRecord }
  | { status: 'no_vault' }
  | { status: 'conflict' }
  | { status: 'limit_exceeded' }
  | AuthFailure

/**
 * Creates an entry. The vault row is locked (`FOR UPDATE`) for the duration of the transaction,
 * which serialises all writes of one user so the count/size limits cannot be raced.
 */
export async function createEntry(
  db: Database,
  ownerId: string,
  limits: Readonly<VaultLimits>,
  input: { id: string; envelope: string },
  proof: WriteProof | null,
): Promise<CreateEntryResult> {
  return db.transaction(async (tx): Promise<CreateEntryResult> => {
    const [vault] = await lockVault(tx, ownerId)
    if (!vault) return { status: 'no_vault' }
    const denied = await authorize(
      tx,
      ownerId,
      vault,
      { op: 'create-entry', recordId: input.id, expectedRevision: 0, payload: input.envelope },
      proof,
    )
    if (denied) return denied

    const [usage] = await tx
      .select({
        count: sql<number>`count(*)::int`,
        chars: sql<number>`coalesce(sum(char_length(${vaultEntries.envelope})), 0)::int`,
      })
      .from(vaultEntries)
      .where(eq(vaultEntries.ownerId, ownerId))
    if (
      !usage ||
      usage.count >= limits.maxEntries ||
      usage.chars + input.envelope.length > limits.maxTotalChars
    ) {
      return { status: 'limit_exceeded' }
    }

    const [entry] = await tx
      .insert(vaultEntries)
      .values({ id: input.id, ownerId, vaultId: vault.id, envelope: input.envelope })
      .onConflictDoNothing()
      .returning(entryColumns)
    return entry ? { status: 'created', entry } : { status: 'conflict' }
  })
}

export type CreateEntriesResult =
  | { status: 'created'; entries: EntryRecord[] }
  | { status: 'no_vault' }
  | { status: 'conflict' }
  | { status: 'limit_exceeded' }
  | AuthFailure

/**
 * Signed bulk creation (backup import): all entries or none, one challenge, one transaction under
 * the vault lock, the same limits as single creation. If any id already exists the whole batch is
 * a conflict and nothing is written, so nothing is ever overwritten.
 */
export async function createEntries(
  db: Database,
  ownerId: string,
  limits: Readonly<VaultLimits>,
  input: { entries: { id: string; envelope: string }[] },
  proof: WriteProof | null,
): Promise<CreateEntriesResult> {
  return db.transaction(async (tx): Promise<CreateEntriesResult> => {
    const [vault] = await lockVault(tx, ownerId)
    if (!vault) return { status: 'no_vault' }
    const denied = await authorize(
      tx,
      ownerId,
      vault,
      { op: 'import-entries', recordId: '', expectedRevision: 0, payload: batchPayload(input.entries) },
      proof,
    )
    if (denied) return denied

    const ids = input.entries.map((e) => e.id)
    const existing = await tx
      .select({ id: vaultEntries.id })
      .from(vaultEntries)
      .where(and(eq(vaultEntries.ownerId, ownerId), inArray(vaultEntries.id, ids)))
    if (existing.length > 0) return { status: 'conflict' }

    const [usage] = await tx
      .select({
        count: sql<number>`count(*)::int`,
        chars: sql<number>`coalesce(sum(char_length(${vaultEntries.envelope})), 0)::int`,
      })
      .from(vaultEntries)
      .where(eq(vaultEntries.ownerId, ownerId))
    const addedChars = input.entries.reduce((n, e) => n + e.envelope.length, 0)
    if (!usage || usage.count + input.entries.length > limits.maxEntries || usage.chars + addedChars > limits.maxTotalChars) {
      return { status: 'limit_exceeded' }
    }
    const rows = await tx
      .insert(vaultEntries)
      .values(input.entries.map((e) => ({ id: e.id, ownerId, vaultId: vault.id, envelope: e.envelope })))
      .returning(entryColumns)
    return { status: 'created', entries: rows }
  })
}

export type UpdateEntryResult =
  | { status: 'ok'; entry: EntryRecord }
  | { status: 'not_found' }
  | { status: 'conflict'; currentRevision: number }
  | { status: 'limit_exceeded' }
  | AuthFailure

export async function updateEntry(
  db: Database,
  ownerId: string,
  limits: Readonly<VaultLimits>,
  input: { id: string; envelope: string; expectedRevision: number },
  proof: WriteProof | null,
): Promise<UpdateEntryResult> {
  return db.transaction(async (tx): Promise<UpdateEntryResult> => {
    const [vault] = await lockVault(tx, ownerId)
    if (!vault) return { status: 'not_found' }
    const denied = await authorize(
      tx,
      ownerId,
      vault,
      { op: 'update-entry', recordId: input.id, expectedRevision: input.expectedRevision, payload: input.envelope },
      proof,
    )
    if (denied) return denied

    const [current] = await tx
      .select({ revision: vaultEntries.revision })
      .from(vaultEntries)
      .where(and(eq(vaultEntries.ownerId, ownerId), eq(vaultEntries.id, input.id)))
    if (!current) return { status: 'not_found' }
    if (current.revision !== input.expectedRevision) {
      return { status: 'conflict', currentRevision: current.revision }
    }

    const [others] = await tx
      .select({ chars: sql<number>`coalesce(sum(char_length(${vaultEntries.envelope})), 0)::int` })
      .from(vaultEntries)
      .where(and(eq(vaultEntries.ownerId, ownerId), ne(vaultEntries.id, input.id)))
    if ((others?.chars ?? 0) + input.envelope.length > limits.maxTotalChars) {
      return { status: 'limit_exceeded' }
    }

    const [entry] = await tx
      .update(vaultEntries)
      .set({
        envelope: input.envelope,
        revision: sql`${vaultEntries.revision} + 1`,
        updatedAt: new Date(),
      })
      .where(
        and(
          eq(vaultEntries.ownerId, ownerId),
          eq(vaultEntries.id, input.id),
          eq(vaultEntries.revision, input.expectedRevision),
        ),
      )
      .returning(entryColumns)
    return entry ? { status: 'ok', entry } : { status: 'conflict', currentRevision: current.revision }
  })
}

export type DeleteEntryResult =
  | { status: 'ok' }
  | { status: 'not_found' }
  | { status: 'conflict'; currentRevision: number }
  | AuthFailure

export async function deleteEntry(
  db: Database,
  ownerId: string,
  input: { id: string; expectedRevision: number },
  proof: WriteProof | null,
): Promise<DeleteEntryResult> {
  return db.transaction(async (tx): Promise<DeleteEntryResult> => {
    const [vault] = await lockVault(tx, ownerId)
    if (!vault) return { status: 'not_found' }
    const denied = await authorize(
      tx,
      ownerId,
      vault,
      { op: 'delete-entry', recordId: input.id, expectedRevision: input.expectedRevision, payload: '' },
      proof,
    )
    if (denied) return denied
    const deleted = await tx
      .delete(vaultEntries)
      .where(
        and(
          eq(vaultEntries.ownerId, ownerId),
          eq(vaultEntries.id, input.id),
          eq(vaultEntries.revision, input.expectedRevision),
        ),
      )
      .returning({ id: vaultEntries.id })
    if (deleted.length > 0) return { status: 'ok' }
    const [current] = await tx
      .select({ revision: vaultEntries.revision })
      .from(vaultEntries)
      .where(and(eq(vaultEntries.ownerId, ownerId), eq(vaultEntries.id, input.id)))
    return current ? { status: 'conflict', currentRevision: current.revision } : { status: 'not_found' }
  })
}
