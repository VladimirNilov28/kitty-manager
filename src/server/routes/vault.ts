import { Elysia, t } from 'elysia'
import type {
  ConflictResponse,
  EntriesBatchResponse,
  EntryDto,
  EntryListResponse,
  EntryResponse,
  ErrorResponse,
  VaultDto,
  VaultResponse,
} from '../../shared/api'
import { checkWritePublicKey } from '../../crypto/writeauth'
import { MAX_BATCH_ENTRIES } from '../../shared/batch'
import { requireAuth } from '../auth/middleware'
import type { Database } from '../database'
import type { RateLimiter } from '../security/rate-limit'
import {
  createEntries,
  createEntry,
  createVault,
  deleteEntry,
  getEntry,
  getVault,
  issueChallenge,
  listEntries,
  replaceWrappedKey,
  setRecovery,
  updateEntry,
  type AuthFailure,
  type EntryRecord,
  type VaultRecord,
  type WriteProof,
} from '../vault/service'
import {
  checkEnvelope,
  checkRecoveryEnvelope,
  checkSealedWriteKey,
  checkWrappedKey,
  isUuid,
  UUID_V4,
  type PayloadProblem,
  type VaultLimits,
} from '../vault/validation'

export interface VaultDeps {
  db: Database
  /** Controlled-alpha allowlist; sessions of other users stop working. Undefined = open. */
  allowedTelegramIds?: ReadonlySet<bigint>
  limits: Readonly<VaultLimits>
  /** Per-user limiters; omitted to disable rate limiting (tests only). */
  limiters?: { read: RateLimiter; write: RateLimiter }
}

const toVaultDto = (v: VaultRecord): VaultDto => ({
  id: v.id,
  wrappedKey: v.wrappedKey,
  wrappedKeyRevision: v.wrappedKeyRevision,
  writeKey: v.writeKey,
  sealedWriteKey: v.sealedWriteKey,
  recoveryEnvelope: v.recoveryEnvelope,
  recoveryRevision: v.recoveryRevision,
  formatVersion: v.formatVersion,
  createdAt: v.createdAt.toISOString(),
  updatedAt: v.updatedAt.toISOString(),
})

const toEntryDto = (e: EntryRecord): EntryDto => ({
  id: e.id,
  envelope: e.envelope,
  revision: e.revision,
  formatVersion: e.formatVersion,
  createdAt: e.createdAt.toISOString(),
  updatedAt: e.updatedAt.toISOString(),
})

const notFound = { error: 'not_found' } satisfies ErrorResponse

/** The challenge and signature of a write, from headers. Verified later, inside the transaction. */
function proofOf(request: Request): WriteProof | null {
  const challenge = request.headers.get('x-kitty-challenge')
  const signature = request.headers.get('x-kitty-signature')
  if (!challenge || !signature || challenge.length > 64 || signature.length > 100) return null
  return { challenge, signature }
}

// 403, not 401: the client treats 401 as an expired Telegram session.
const authDenied = (failure: AuthFailure) =>
  ({ error: failure.status === 'auth_required' ? 'write_auth_required' : 'write_auth_invalid' }) satisfies ErrorResponse
const conflict = (currentRevision?: number): ConflictResponse => ({
  error: 'conflict',
  ...(currentRevision === undefined ? {} : { currentRevision }),
})

function problemResponse(problem: PayloadProblem): { status: 400 | 413; body: ErrorResponse } {
  return problem === 'too_large'
    ? { status: 413, body: { error: 'payload_too_large' } }
    : { status: 400, body: { error: problem } }
}

// Request schemas are strict: unknown properties (for example a plaintext `username`, `url`,
// `notes`, `password`, or an `ownerId`) make the request invalid instead of being ignored.
const strict = { additionalProperties: false } as const
const idSchema = t.String({ pattern: UUID_V4.source })
const revisionSchema = t.Integer({ minimum: 1, maximum: 2_147_483_647 })
const wrappedKeySchema = t.String({ minLength: 1, maxLength: 256 })
const writeKeySchema = t.String({ minLength: 1, maxLength: 200 })
const sealedWriteKeySchema = t.String({ minLength: 1, maxLength: 1024 })
// Hard schema cap equals the database CHECK; the configurable limit yields 413 below it.
const envelopeSchema = t.String({ minLength: 1, maxLength: 131_072 })
const revisionQuery = t.String({ pattern: '^[1-9][0-9]{0,9}$' })

export const vaultRoutes = (deps: VaultDeps) => {
  const { db, limits } = deps
  // normalize: false makes `additionalProperties: false` reject unknown fields instead of
  // silently stripping them.
  return new Elysia({ prefix: '/api/vault', normalize: false })
    // Per-user rate limiting runs right after authentication and before body validation, so
    // malformed requests from an authenticated user count against that user's budget too.
    .use(
      requireAuth(deps, {
        afterAuth: (user, request) => {
          const limiter = request.method === 'GET' ? deps.limiters?.read : deps.limiters?.write
          const result = limiter?.hit(user.id)
          if (result && !result.allowed) {
            return {
              status: 429,
              body: { error: 'rate_limited' },
              headers: { 'retry-after': String(result.retryAfterSeconds) },
            }
          }
        },
      }),
    )

    .get('/', async ({ user, status }) => {
      const vault = await getVault(db, user.id)
      return vault ? ({ vault: toVaultDto(vault) } satisfies VaultResponse) : status(404, notFound)
    })

    .post(
      '/',
      async ({ user, body, status }) => {
        const checked = checkWrappedKey(body.wrappedKey)
        if (!checked.ok) {
          const { status: code, body: error } = problemResponse(checked.problem)
          return status(code, error)
        }
        // The write key and its sealed private half are mandatory and stored with the vault in one
        // INSERT: a vault without write protection can never exist.
        if (!(await checkWritePublicKey(body.writeKey)) || !checkSealedWriteKey(body.sealedWriteKey).ok) {
          return status(400, { error: 'invalid_write_key' } satisfies ErrorResponse)
        }
        const vault = await createVault(db, user.id, body)
        // One vault per user; this also covers concurrent initialisation (exactly one wins).
        return vault ? status(201, { vault: toVaultDto(vault) } satisfies VaultResponse) : status(409, conflict())
      },
      {
        body: t.Object(
          {
            id: idSchema,
            wrappedKey: wrappedKeySchema,
            writeKey: writeKeySchema,
            sealedWriteKey: sealedWriteKeySchema,
          },
          strict,
        ),
      },
    )

    .put(
      '/wrapped-key',
      async ({ user, body, request, status }) => {
        const checked = checkWrappedKey(body.wrappedKey)
        if (!checked.ok) {
          const { status: code, body: error } = problemResponse(checked.problem)
          return status(code, error)
        }
        const result = await replaceWrappedKey(db, user.id, body, proofOf(request))
        if (result.status === 'ok') return { vault: toVaultDto(result.vault) } satisfies VaultResponse
        if (result.status === 'auth_required' || result.status === 'auth_invalid') return status(403, authDenied(result))
        return result.status === 'conflict' ? status(409, conflict(result.currentRevision)) : status(404, notFound)
      },
      { body: t.Object({ wrappedKey: wrappedKeySchema, expectedRevision: revisionSchema }, strict) },
    )

    .put(
      '/recovery',
      async ({ user, body, request, status }) => {
        const checked = checkRecoveryEnvelope(body.envelope)
        if (!checked.ok) {
          const { status: code, body: error } = problemResponse(checked.problem)
          return status(code, error)
        }
        const result = await setRecovery(db, user.id, body, proofOf(request))
        if (result.status === 'ok') return { vault: toVaultDto(result.vault) } satisfies VaultResponse
        if (result.status === 'auth_required' || result.status === 'auth_invalid') return status(403, authDenied(result))
        return result.status === 'conflict' ? status(409, conflict(result.currentRevision)) : status(404, notFound)
      },
      {
        body: t.Object(
          { envelope: t.String({ minLength: 1, maxLength: 256 }), expectedRevision: t.Integer({ minimum: 0, maximum: 2_147_483_647 }) },
          strict,
        ),
      },
    )

    // Single-use challenge to be signed together with one write.
    .post('/challenges', async ({ user, status }) => {
      if (!(await getVault(db, user.id))) return status(404, notFound)
      const issued = await issueChallenge(db, user.id)
      if (!issued) return status(429, { error: 'too_many_challenges' } satisfies ErrorResponse)
      return { challenge: issued.challenge, expiresAt: issued.expiresAt.toISOString() }
    })

    .get(
      '/entries',
      async ({ user, query, status }) => {
        const limit = Math.min(Number(query.limit ?? limits.maxPageSize), limits.maxPageSize)
        if (limit < 1) return status(400, { error: 'bad_request' } satisfies ErrorResponse)
        const page = await listEntries(db, user.id, { after: query.after, limit })
        return {
          entries: page.entries.map(toEntryDto),
          nextCursor: page.nextCursor,
        } satisfies EntryListResponse
      },
      { query: t.Object({ after: t.Optional(idSchema), limit: t.Optional(t.String({ pattern: '^[0-9]{1,4}$' })) }) },
    )

    .get('/entries/:id', async ({ user, params, status }) => {
      // A malformed id and an id that belongs to someone else are indistinguishable from "absent".
      if (!isUuid(params.id)) return status(404, notFound)
      const entry = await getEntry(db, user.id, params.id)
      return entry ? ({ entry: toEntryDto(entry) } satisfies EntryResponse) : status(404, notFound)
    })

    .post(
      '/entries',
      async ({ user, body, request, status }) => {
        const checked = checkEnvelope(body.envelope, limits)
        if (!checked.ok) {
          const { status: code, body: error } = problemResponse(checked.problem)
          return status(code, error)
        }
        const result = await createEntry(db, user.id, limits, body, proofOf(request))
        switch (result.status) {
          case 'auth_required':
          case 'auth_invalid':
            return status(403, authDenied(result))
          case 'created':
            return status(201, { entry: toEntryDto(result.entry) } satisfies EntryResponse)
          case 'no_vault':
            return status(404, notFound)
          case 'conflict':
            return status(409, conflict())
          case 'limit_exceeded':
            return status(422, { error: 'limit_exceeded' } satisfies ErrorResponse)
        }
      },
      { body: t.Object({ id: idSchema, envelope: envelopeSchema }, strict) },
    )

    // Signed bulk creation for backup import: all or nothing, one challenge per batch.
    .post(
      '/entries/batch',
      async ({ user, body, request, status }) => {
        const ids = new Set(body.entries.map((e) => e.id))
        if (ids.size !== body.entries.length) return status(400, { error: 'bad_request' } satisfies ErrorResponse)
        for (const entry of body.entries) {
          const checked = checkEnvelope(entry.envelope, limits)
          if (!checked.ok) {
            const { status: code, body: error } = problemResponse(checked.problem)
            return status(code, error)
          }
        }
        const result = await createEntries(db, user.id, limits, body, proofOf(request))
        switch (result.status) {
          case 'auth_required':
          case 'auth_invalid':
            return status(403, authDenied(result))
          case 'created':
            return status(201, { entries: result.entries.map(toEntryDto) } satisfies EntriesBatchResponse)
          case 'no_vault':
            return status(404, notFound)
          case 'conflict':
            return status(409, conflict())
          case 'limit_exceeded':
            return status(422, { error: 'limit_exceeded' } satisfies ErrorResponse)
        }
      },
      {
        body: t.Object(
          { entries: t.Array(t.Object({ id: idSchema, envelope: envelopeSchema }, strict), { minItems: 1, maxItems: MAX_BATCH_ENTRIES }) },
          strict,
        ),
      },
    )

    .put(
      '/entries/:id',
      async ({ user, params, body, request, status }) => {
        if (!isUuid(params.id)) return status(404, notFound)
        const checked = checkEnvelope(body.envelope, limits)
        if (!checked.ok) {
          const { status: code, body: error } = problemResponse(checked.problem)
          return status(code, error)
        }
        const result = await updateEntry(
          db,
          user.id,
          limits,
          { id: params.id, envelope: body.envelope, expectedRevision: body.expectedRevision },
          proofOf(request),
        )
        switch (result.status) {
          case 'auth_required':
          case 'auth_invalid':
            return status(403, authDenied(result))
          case 'ok':
            return { entry: toEntryDto(result.entry) } satisfies EntryResponse
          case 'conflict':
            return status(409, conflict(result.currentRevision))
          case 'limit_exceeded':
            return status(422, { error: 'limit_exceeded' } satisfies ErrorResponse)
          case 'not_found':
            return status(404, notFound)
        }
      },
      { body: t.Object({ envelope: envelopeSchema, expectedRevision: revisionSchema }, strict) },
    )

    .delete(
      '/entries/:id',
      async ({ user, params, query, request, status }) => {
        const expectedRevision = Number(query.expectedRevision)
        if (!isUuid(params.id)) return status(404, notFound)
        if (expectedRevision > 2_147_483_647) return status(400, { error: 'bad_request' } satisfies ErrorResponse)
        const result = await deleteEntry(db, user.id, { id: params.id, expectedRevision }, proofOf(request))
        switch (result.status) {
          case 'auth_required':
          case 'auth_invalid':
            return status(403, authDenied(result))
          case 'ok':
            return status(204, undefined)
          case 'conflict':
            return status(409, conflict(result.currentRevision))
          case 'not_found':
            return status(404, notFound)
        }
      },
      { query: t.Object({ expectedRevision: revisionQuery }) },
    )
}
