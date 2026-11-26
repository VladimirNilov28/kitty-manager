// Vault state: lock status, wrapped-key metadata and decrypted records (memory only).
//
// Rules this module enforces:
// - Decrypted data lives only in `records`, only while status === 'unlocked'.
// - Every async continuation re-checks the crypto client's epoch and the status, so a late
//   response (HTTP or worker) can never repopulate state after the vault was locked.
// - Locking terminates the crypto worker (dropping the DEK and any pending Argon2id run).

import { ApiError } from '../../services/http'
import { CryptoClient, CryptoClientError, createBrowserWorker } from '../../services/crypto-client'
import {
  deleteEntry,
  getEntry,
  getVault,
  listEntries,
  postChallenge,
  postEntry,
  postEntriesBatch,
  postVault,
  putEntry,
  putRecovery,
  putWrappedKey,
  type WriteProof,
} from '../../services/backend'
import type { EntryDto, VaultDto } from '../../../shared/api'
import type { BiometricBinding, DecryptedItem, WriteKeyState } from '../../workers/protocol'
import type { WriteOp } from '../../../crypto'
import type { RecordData } from '../entries/record'
import { batchPayload, encodeBackupPayload, IMPORT_BATCH_CHARS, IMPORT_BATCH_ENTRIES, parseBackupPayload, type BackupPayload } from '../backup/payload'

export type VaultStatus = 'idle' | 'checking' | 'none' | 'locked' | 'unlocking' | 'unlocked' | 'error'
export type LockReason = 'manual' | 'auto' | 'background' | 'session' | 'account'
export type UnlockError = 'wrong_password' | 'invalid_vault' | 'network' | 'unknown'

/** Why recovery with a recovery key did not complete (nothing was changed on the server). */
export type RecoverError =
  | 'wrong_recovery_key'
  | 'invalid_recovery_key'
  | 'recovery_typo'
  | 'no_recovery'
  | 'invalid_vault'
  | 'network'
  | 'conflict'
  | 'auth'
  | 'locked'
  | 'server'

/**
 * 'ready': writes are signed with the vault's write key. 'blocked': the registered key is not the
 * one sealed under this vault's DEK (possible tampering); the vault is read-only (fail closed).
 */
export type WriteState = 'ready' | 'blocked'

export interface RecordView {
  id: string
  revision: number
  createdAt: string
  updatedAt: string
  /** null when the record could not be decrypted or parsed. */
  data: RecordData | null
  problem: 'decrypt_failed' | 'invalid_record' | null
}

export type SaveFailure = 'network' | 'limit' | 'locked' | 'server' | 'readonly' | 'auth'

export type BackupFailure = 'wrong_backup_password' | 'invalid_backup' | 'locked' | 'server'

export type SaveResult =
  | { ok: true; record: RecordView }
  | { ok: false; reason: SaveFailure }
  | { ok: false; reason: 'conflict'; latest: RecordView | null }

export type DeleteResult =
  | { ok: true }
  | { ok: false; reason: SaveFailure }
  | { ok: false; reason: 'conflict'; latest: RecordView }

export type RotateResult =
  | { ok: true }
  | { ok: false; reason: 'wrong_password' | 'network' | 'conflict' | 'locked' | 'server' | 'invalid_vault' | 'readonly' | 'auth' }

export type ImportResult =
  | { ok: true; imported: number }
  | { ok: false; reason: SaveFailure; imported: number; remaining: RecordData[] }

export type CreateResult = { ok: true } | { ok: false; reason: 'exists' | 'network' | 'locked' | 'server' }

function toView(dto: EntryDto, item: DecryptedItem | undefined): RecordView {
  return {
    id: dto.id,
    revision: dto.revision,
    createdAt: dto.createdAt,
    updatedAt: dto.updatedAt,
    data: item?.ok ? item.record : null,
    problem: item?.ok ? null : (item?.reason ?? 'decrypt_failed'),
  }
}

function failureOf(err: unknown): SaveFailure {
  if (err instanceof CryptoClientError) return err.code === 'cancelled' ? 'locked' : 'server'
  if (err instanceof ApiError) {
    if (err.isNetwork) return 'network'
    if (err.status === 422 || err.status === 413) return 'limit'
    if (err.status === 403) return 'auth' // write authorisation refused (stale or missing proof)
  }
  return 'server'
}

/** Key metadata of the vault, as stored on the server (all of it ciphertext or public). */
export interface VaultMeta {
  id: string
  wrappedKey: string
  revision: number
  writeKey: string
  sealedWriteKey: string
  recoveryEnvelope: string | null
  recoveryRevision: number
}

const toMeta = (v: VaultDto): VaultMeta => ({
  id: v.id,
  wrappedKey: v.wrappedKey,
  revision: v.wrappedKeyRevision,
  writeKey: v.writeKey,
  sealedWriteKey: v.sealedWriteKey,
  recoveryEnvelope: v.recoveryEnvelope,
  recoveryRevision: v.recoveryRevision,
})

class VaultStore {
  status = $state<VaultStatus>('idle')
  meta = $state.raw<VaultMeta | null>(null)
  writeState = $state<WriteState | null>(null)
  /**
   * Lifecycle generation: incremented on every lock and reset. Asynchronous work that started
   * under an earlier generation (biometric prompts, enrollment) must discard its result.
   */
  generation = $state(0)
  records = $state<RecordView[]>([])
  recordsStatus = $state<'idle' | 'loading' | 'ready' | 'error'>('idle')
  unlockError = $state<UnlockError | null>(null)
  checkError = $state<'network' | 'server' | null>(null)
  lockReason = $state<LockReason | null>(null)
  /** True after a concurrent initialisation on another device was detected. */
  vaultAlreadyExisted = $state(false)

  readonly #client: CryptoClient

  constructor(client: CryptoClient = new CryptoClient(createBrowserWorker)) {
    this.#client = client
  }

  #live(epoch: number): boolean {
    return this.#client.epoch === epoch && this.status === 'unlocked'
  }

  /** Looks up the user's vault on the server (no key needed). */
  async check(): Promise<void> {
    this.status = 'checking'
    this.checkError = null
    try {
      const vault = await getVault()
      this.meta = vault ? toMeta(vault) : null
      this.status = vault ? 'locked' : 'none'
    } catch (err) {
      this.checkError = err instanceof ApiError && err.isNetwork ? 'network' : 'server'
      this.status = 'error'
    }
  }

  /** Creates a vault: key generation and wrapping happen in the worker; only id + wrapped key are sent. */
  async create(password: string): Promise<CreateResult> {
    const epoch = this.#client.epoch
    const vaultId = crypto.randomUUID()
    try {
      const { wrappedKey, writeKey, sealedWriteKey } = await this.#client.call('create', { password, vaultId })
      if (this.#client.epoch !== epoch) return { ok: false, reason: 'locked' }
      const vault = await postVault(vaultId, wrappedKey, writeKey, sealedWriteKey)
      if (this.#client.epoch !== epoch) return { ok: false, reason: 'locked' }
      this.meta = toMeta(vault)
      this.writeState = 'ready'
      this.records = []
      this.recordsStatus = 'ready'
      this.unlockError = null
      this.lockReason = null
      this.status = 'unlocked'
      return { ok: true }
    } catch (err) {
      this.#client.reset() // drop the just-generated DEK; the vault was not stored
      if (err instanceof CryptoClientError) return { ok: false, reason: err.code === 'cancelled' ? 'locked' : 'server' }
      if (err instanceof ApiError && err.status === 409) {
        // Another device created the vault first. Never replace it: switch to unlocking it.
        this.vaultAlreadyExisted = true
        await this.check()
        return { ok: false, reason: 'exists' }
      }
      return { ok: false, reason: err instanceof ApiError && err.isNetwork ? 'network' : 'server' }
    }
  }

  /** Re-reads the vault so a wrapped key or write key changed on another device is picked up. */
  async #refreshMeta(epoch: number): Promise<boolean> {
    try {
      const fresh = await getVault()
      if (this.#client.epoch !== epoch || this.status !== 'unlocking') return false
      if (fresh) this.meta = toMeta(fresh)
    } catch {
      // offline: try the cached copy
    }
    return this.meta !== null
  }

  /** Common tail of every unlock path: the cryptographic work already succeeded in the worker. */
  #finishUnlock(epoch: number, writeKeyState: WriteKeyState): void {
    if (this.#client.epoch !== epoch || this.status !== 'unlocking') return
    this.status = 'unlocked'
    this.lockReason = null
    this.writeState = writeKeyState === 'ready' ? 'ready' : 'blocked'
    void this.loadRecords()
  }

  #failUnlock(epoch: number, err: unknown): void {
    if (this.#client.epoch !== epoch || this.status !== 'unlocking') return // cancelled or locked meanwhile
    this.#client.reset()
    this.status = 'locked'
    this.unlockError =
      err instanceof CryptoClientError && (err.code === 'wrong_password' || err.code === 'wrong_biometric')
        ? 'wrong_password'
        : err instanceof CryptoClientError && err.code === 'invalid_vault'
          ? 'invalid_vault'
          : 'unknown'
  }

  async unlock(password: string): Promise<void> {
    if (!this.meta || this.status === 'unlocking') return
    const epoch = this.#client.epoch
    this.status = 'unlocking'
    this.unlockError = null
    let result: { writeKeyState: WriteKeyState }
    try {
      if (!(await this.#refreshMeta(epoch))) return
      const meta = this.meta!
      result = await this.#client.call('unlock', {
        password,
        vaultId: meta.id,
        wrappedKey: meta.wrappedKey,
        writeKey: meta.writeKey,
        sealedWriteKey: meta.sealedWriteKey,
      })
    } catch (err) {
      this.#failUnlock(epoch, err)
      return
    }
    this.#finishUnlock(epoch, result.writeKeyState)
  }

  /**
   * Unlocks with the token Telegram returned after native biometric authentication. The token is
   * only a key: the worker must open the biometric envelope with it (AES-GCM, bound to this
   * account, vault, device and enrollment), so a token that is wrong for any reason unlocks nothing.
   */
  async unlockWithBiometric(token: string, envelope: string, binding: BiometricBinding): Promise<'ok' | 'failed' | 'cancelled'> {
    if (!this.meta || this.status === 'unlocking' || this.status === 'unlocked') return 'cancelled'
    const epoch = this.#client.epoch
    this.status = 'unlocking'
    this.unlockError = null
    let result: { writeKeyState: WriteKeyState }
    try {
      if (!(await this.#refreshMeta(epoch))) return 'cancelled'
      const meta = this.meta!
      result = await this.#client.call('bioUnlock', {
        token,
        envelope,
        vaultId: meta.id,
        binding,
        writeKey: meta.writeKey,
        sealedWriteKey: meta.sealedWriteKey,
      })
    } catch (err) {
      if (this.#client.epoch !== epoch || this.status !== 'unlocking') return 'cancelled'
      this.#failUnlock(epoch, err)
      this.unlockError = null // the caller shows the biometric-specific message
      return 'failed'
    }
    if (this.#client.epoch !== epoch || this.status !== 'unlocking') return 'cancelled'
    this.#finishUnlock(epoch, result.writeKeyState)
    return 'ok'
  }

  /** Builds the write proof for one mutation: a single-use challenge, signed in the worker. */
  async #proof(epoch: number, op: WriteOp, recordId: string, expectedRevision: number, payload: string): Promise<WriteProof> {
    const meta = this.meta
    if (!meta) throw new CryptoClientError('cancelled')
    const challenge = await postChallenge()
    if (this.#client.epoch !== epoch) throw new CryptoClientError('cancelled')
    const { signature } = await this.#client.call('sign', { op, vaultId: meta.id, recordId, expectedRevision, payload, challenge })
    return { challenge, signature }
  }

  #writable(): Promise<boolean> {
    return Promise.resolve(this.writeState === 'ready')
  }

  /**
   * Biometric enrollment step that needs the worker: re-verifies the master password against the
   * server's current wrapped key and builds the biometric envelope. Nothing is stored here.
   */
  async enrollBiometric(
    password: string,
    binding: BiometricBinding,
  ): Promise<{ ok: true; token: string; envelope: string } | { ok: false; reason: 'wrong_password' | 'locked' | 'readonly' | 'server' }> {
    const meta = this.meta
    if (this.status !== 'unlocked' || !meta) return { ok: false, reason: 'locked' }
    const epoch = this.#client.epoch
    try {
      let wrappedKey = meta.wrappedKey
      try {
        const fresh = await getVault()
        if (fresh) wrappedKey = fresh.wrappedKey
      } catch {
        // offline: verify against the cached copy
      }
      if (!this.#live(epoch)) return { ok: false, reason: 'locked' }
      const result = await this.#client.call('bioEnroll', { password, vaultId: meta.id, wrappedKey, binding })
      return this.#live(epoch) ? { ok: true, ...result } : { ok: false, reason: 'locked' }
    } catch (err) {
      if (!this.#live(epoch)) return { ok: false, reason: 'locked' }
      if (err instanceof CryptoClientError && err.code === 'wrong_password') return { ok: false, reason: 'wrong_password' }
      return { ok: false, reason: 'server' }
    }
  }

  /**
   * Recovery key setup, step 1: re-verifies the master password in the worker and builds a NEW
   * recovery key and its envelope. Nothing is stored: the caller shows the key once, and only after
   * the user confirmed saving it calls `saveRecovery` (so "configured" always means "saved").
   */
  async prepareRecovery(
    password: string,
  ): Promise<{ ok: true; recoveryKey: string; envelope: string } | { ok: false; reason: 'wrong_password' | 'locked' | 'readonly' | 'server' }> {
    const meta = this.meta
    if (this.status !== 'unlocked' || !meta) return { ok: false, reason: 'locked' }
    if (this.writeState !== 'ready') return { ok: false, reason: 'readonly' }
    const epoch = this.#client.epoch
    try {
      let wrappedKey = meta.wrappedKey
      try {
        const fresh = await getVault()
        if (fresh) wrappedKey = fresh.wrappedKey
      } catch {
        // offline: verify against the cached copy
      }
      if (!this.#live(epoch)) return { ok: false, reason: 'locked' }
      const result = await this.#client.call('recoverySetup', { password, vaultId: meta.id, wrappedKey })
      return this.#live(epoch) ? { ok: true, ...result } : { ok: false, reason: 'locked' }
    } catch (err) {
      if (!this.#live(epoch)) return { ok: false, reason: 'locked' }
      if (err instanceof CryptoClientError && err.code === 'wrong_password') return { ok: false, reason: 'wrong_password' }
      return { ok: false, reason: 'server' }
    }
  }

  /** Recovery key setup, step 2: persists the envelope (signed, compare-and-swap on the recovery revision). */
  async saveRecovery(envelope: string): Promise<{ ok: true } | { ok: false; reason: 'locked' | 'readonly' | 'network' | 'conflict' | 'auth' | 'server' }> {
    const meta = this.meta
    if (this.status !== 'unlocked' || !meta) return { ok: false, reason: 'locked' }
    if (this.writeState !== 'ready') return { ok: false, reason: 'readonly' }
    const epoch = this.#client.epoch
    try {
      const vault = await putRecovery(envelope, meta.recoveryRevision, await this.#proof(epoch, 'set-recovery', '', meta.recoveryRevision, envelope))
      if (!this.#live(epoch)) return { ok: false, reason: 'locked' }
      this.meta = toMeta(vault)
      return { ok: true }
    } catch (err) {
      if (!this.#live(epoch)) return { ok: false, reason: 'locked' }
      if (err instanceof ApiError && err.status === 409) {
        try {
          const fresh = await getVault()
          if (fresh && this.#live(epoch)) this.meta = toMeta(fresh) // someone else changed it: never overwrite silently
        } catch {
          // keep the cached metadata
        }
        return { ok: false, reason: 'conflict' }
      }
      const failure = failureOf(err)
      return { ok: false, reason: failure === 'network' || failure === 'auth' ? failure : 'server' }
    }
  }

  /**
   * Recovery with the recovery key (locked screen). The worker restores the DEK and the write key from
   * the recovery envelope and wraps the DEK under the NEW master password; the replacement of the
   * stored wrapped key is a signed write. Any failure leaves the server untouched and the vault locked.
   */
  async recoverWithKey(recoveryKey: string, newPassword: string): Promise<{ ok: true } | { ok: false; reason: RecoverError }> {
    if (!this.meta || this.status === 'unlocking' || this.status === 'unlocked') return { ok: false, reason: 'locked' }
    const epoch = this.#client.epoch
    this.status = 'unlocking'
    this.unlockError = null
    const fail = (reason: RecoverError): { ok: false; reason: RecoverError } => {
      if (this.#client.epoch === epoch && this.status === 'unlocking') {
        this.#client.reset() // drops the recovered DEK; nothing was stored
        this.status = 'locked'
      }
      return { ok: false, reason: this.#client.epoch === epoch || this.status === 'locked' ? reason : 'locked' }
    }
    try {
      if (!(await this.#refreshMeta(epoch))) return { ok: false, reason: 'locked' }
      const meta = this.meta!
      if (meta.recoveryEnvelope === null) return fail('no_recovery')
      const { wrappedKey } = await this.#client.call('recover', {
        recoveryKey,
        newPassword,
        vaultId: meta.id,
        envelope: meta.recoveryEnvelope,
        writeKey: meta.writeKey,
        sealedWriteKey: meta.sealedWriteKey,
      })
      if (this.#client.epoch !== epoch || this.status !== 'unlocking') return { ok: false, reason: 'locked' }
      const vault = await putWrappedKey(wrappedKey, meta.revision, await this.#proof(epoch, 'replace-wrapped-key', '', meta.revision, wrappedKey))
      if (this.#client.epoch !== epoch || this.status !== 'unlocking') return { ok: false, reason: 'locked' }
      this.meta = toMeta(vault)
      this.#finishUnlock(epoch, 'ready')
      return { ok: true }
    } catch (err) {
      if (this.#client.epoch !== epoch || this.status !== 'unlocking') return { ok: false, reason: 'locked' }
      if (err instanceof CryptoClientError) {
        if (err.code === 'wrong_recovery_key' || err.code === 'invalid_recovery_key' || err.code === 'recovery_typo' || err.code === 'invalid_vault') return fail(err.code)
        return fail('server')
      }
      if (err instanceof ApiError) {
        if (err.status === 409) {
          try {
            const fresh = await getVault()
            if (fresh && this.#client.epoch === epoch) this.meta = toMeta(fresh)
          } catch {
            // keep the cached metadata; the user can retry
          }
          return fail('conflict')
        }
        return fail(err.status === 403 ? 'auth' : err.isNetwork ? 'network' : 'server')
      }
      return fail('server')
    }
  }

  /** Encrypts the current records into a backup file (worker: Argon2id + AES-GCM) and verifies it by opening it again. */
  async createBackup(
    password: string,
    onStage?: (stage: 'encrypting' | 'verifying') => void,
  ): Promise<{ ok: true; file: Uint8Array<ArrayBuffer>; count: number } | { ok: false; reason: BackupFailure | 'incomplete' }> {
    if (this.status !== 'unlocked') return { ok: false, reason: 'locked' }
    const epoch = this.#client.epoch
    if (this.recordsStatus !== 'ready' || this.records.some((r) => r.data === null)) return { ok: false, reason: 'incomplete' }
    const payload = encodeBackupPayload(this.records.map((r) => r.data!))
    try {
      onStage?.('encrypting')
      const { file } = await this.#client.call('backupSeal', { password, payload })
      if (!this.#live(epoch)) return { ok: false, reason: 'locked' }
      onStage?.('verifying')
      const check = await this.#client.call('backupOpen', { password, file })
      if (!this.#live(epoch)) return { ok: false, reason: 'locked' }
      if (check.payload.length !== payload.length || check.payload.some((byte, i) => byte !== payload[i])) return { ok: false, reason: 'server' }
      payload.fill(0)
      check.payload.fill(0)
      return { ok: true, file, count: this.records.length }
    } catch (err) {
      return { ok: false, reason: this.#live(epoch) ? 'server' : 'locked' }
    }
  }

  /** Authenticates and decrypts a backup file; the payload is parsed and validated, never trusted. */
  async openBackupFile(
    password: string,
    file: Uint8Array,
  ): Promise<{ ok: true; payload: BackupPayload } | { ok: false; reason: BackupFailure }> {
    if (this.status !== 'unlocked') return { ok: false, reason: 'locked' }
    const epoch = this.#client.epoch
    try {
      const { payload } = await this.#client.call('backupOpen', { password, file })
      if (!this.#live(epoch)) return { ok: false, reason: 'locked' }
      const parsed = parseBackupPayload(payload)
      payload.fill(0)
      return parsed.ok ? { ok: true, payload: parsed.payload } : { ok: false, reason: 'invalid_backup' }
    } catch (err) {
      if (!this.#live(epoch)) return { ok: false, reason: 'locked' }
      if (err instanceof CryptoClientError && (err.code === 'wrong_backup_password' || err.code === 'invalid_backup')) return { ok: false, reason: err.code }
      return { ok: false, reason: 'server' }
    }
  }

  /**
   * Imports records into this vault: every record is encrypted under THIS vault's DEK with its own
   * new id, then written in signed batches (one challenge each, all-or-nothing per batch). Nothing
   * existing is overwritten or deleted. Resumable: after a failure the caller gets the records that
   * were not stored; a batch whose outcome is unknown (lost response) is reconciled against the
   * server before anything is retried, so a retry never duplicates.
   */
  async importRecords(
    items: RecordData[],
    onProgress?: (done: number, total: number) => void,
  ): Promise<ImportResult> {
    const meta = this.meta
    if (this.status !== 'unlocked' || !meta) return { ok: false, reason: 'locked', imported: 0, remaining: items }
    if (this.writeState !== 'ready') return { ok: false, reason: 'readonly', imported: 0, remaining: items }
    const epoch = this.#client.epoch
    let imported = 0
    let index = 0
    onProgress?.(0, items.length)
    while (index < items.length) {
      const batch: { id: string; envelope: string; record: RecordData }[] = []
      let chars = 0
      while (index + batch.length < items.length && batch.length < IMPORT_BATCH_ENTRIES) {
        const record = items[index + batch.length]!
        const id = crypto.randomUUID()
        let envelope: string
        try {
          envelope = (await this.#client.call('encrypt', { vaultId: meta.id, recordId: id, record })).envelope
        } catch {
          return { ok: false, reason: this.#live(epoch) ? 'server' : 'locked', imported, remaining: items.slice(index) }
        }
        if (batch.length > 0 && chars + envelope.length > IMPORT_BATCH_CHARS) {
          break // keep this record for the next batch (it is re-encrypted there with a fresh nonce)
        }
        batch.push({ id, envelope, record })
        chars += envelope.length
      }
      if (!this.#live(epoch)) return { ok: false, reason: 'locked', imported, remaining: items.slice(index) }
      try {
        const entries = batch.map(({ id, envelope }) => ({ id, envelope }))
        const dtos = await postEntriesBatch(entries, await this.#proof(epoch, 'import-entries', '', 0, batchPayload(entries)))
        if (!this.#live(epoch)) return { ok: false, reason: 'locked', imported, remaining: items.slice(index) }
        const byId = new Map(batch.map((b) => [b.id, b.record]))
        for (const dto of dtos) this.#upsert({ id: dto.id, revision: dto.revision, createdAt: dto.createdAt, updatedAt: dto.updatedAt, data: { ...byId.get(dto.id)! }, problem: null })
      } catch (err) {
        if (!this.#live(epoch)) return { ok: false, reason: 'locked', imported, remaining: items.slice(index) }
        // Unknown outcome (network, 5xx): did the batch land? Never retry blindly.
        const landed = err instanceof ApiError && !err.isNetwork && err.status < 500 ? false : await this.#batchLanded(batch.map((b) => b.id), epoch)
        if (landed === undefined) return { ok: false, reason: 'locked', imported, remaining: items.slice(index) }
        if (!landed) {
          const reason = failureOf(err)
          return { ok: false, reason, imported, remaining: items.slice(index) }
        }
        await this.loadRecords() // adopt what the server has
        if (!this.#live(epoch)) return { ok: false, reason: 'locked', imported, remaining: items.slice(index) }
      }
      imported += batch.length
      index += batch.length
      onProgress?.(imported, items.length)
    }
    return { ok: true, imported }
  }

  /** true if every id of an interrupted batch is stored, false if none, undefined if locked meanwhile. */
  async #batchLanded(ids: string[], epoch: number): Promise<boolean | undefined> {
    try {
      const seen = new Set<string>()
      let after: string | undefined
      do {
        const page = await listEntries(after)
        if (!this.#live(epoch)) return undefined
        for (const entry of page.entries) seen.add(entry.id)
        after = page.nextCursor ?? undefined
      } while (after)
      return ids.every((id) => seen.has(id))
    } catch {
      return this.#live(epoch) ? false : undefined
    }
  }

  /**
   * Invalidates asynchronous work that started while the vault was locked (a pending biometric
   * prompt, enrollment) without changing the lock state. Used when the app is backgrounded.
   */
  cancelPending(): void {
    this.generation++
  }

  /** Abort a running unlock (terminates the worker mid-Argon2id). */
  cancelUnlock(): void {
    if (this.status === 'unlocking') this.lock()
  }

  /** Locks immediately: terminates the worker and discards all decrypted state. */
  lock(reason: LockReason | null = null): void {
    this.generation++
    this.#client.reset()
    this.records = []
    this.recordsStatus = 'idle'
    this.writeState = null
    if (this.status === 'unlocked' || this.status === 'unlocking') this.status = this.meta ? 'locked' : 'none'
    if (reason) this.lockReason = reason
  }

  /** Forgets everything about the current account (account switch, sign-out). */
  reset(): void {
    this.lock()
    this.meta = null
    this.unlockError = null
    this.checkError = null
    this.lockReason = null
    this.vaultAlreadyExisted = false
    this.status = 'idle'
  }

  async loadRecords(): Promise<void> {
    const meta = this.meta
    if (this.status !== 'unlocked' || !meta) return
    const epoch = this.#client.epoch
    this.recordsStatus = 'loading'
    const collected: RecordView[] = []
    try {
      let after: string | undefined
      do {
        const page = await listEntries(after)
        if (!this.#live(epoch)) return
        const { items } = await this.#client.call('decrypt', {
          vaultId: meta.id,
          items: page.entries.map((entry) => ({ id: entry.id, envelope: entry.envelope })),
        })
        if (!this.#live(epoch)) return
        const byId = new Map(items.map((item) => [item.id, item]))
        for (const entry of page.entries) collected.push(toView(entry, byId.get(entry.id)))
        this.records = [...collected] // progressive: the list fills as pages arrive
        after = page.nextCursor ?? undefined
      } while (after)
      this.recordsStatus = 'ready'
    } catch (err) {
      if (!this.#live(epoch)) return
      if (!(err instanceof CryptoClientError && err.code === 'cancelled')) this.recordsStatus = 'error'
    }
  }

  async #fetchLatest(id: string, epoch: number): Promise<RecordView | null | undefined> {
    const meta = this.meta
    if (!meta) return undefined
    const dto = await getEntry(id)
    if (!dto) return null
    const { items } = await this.#client.call('decrypt', { vaultId: meta.id, items: [{ id: dto.id, envelope: dto.envelope }] })
    return this.#live(epoch) ? toView(dto, items[0]) : undefined
  }

  #upsert(view: RecordView): void {
    const index = this.records.findIndex((r) => r.id === view.id)
    if (index === -1) this.records = [...this.records, view]
    else this.records = this.records.map((r) => (r.id === view.id ? view : r))
  }

  #remove(id: string): void {
    this.records = this.records.filter((r) => r.id !== id)
  }

  /** Accepts the server's newer version (or its absence) after a conflict. */
  adoptLatest(id: string, latest: RecordView | null): void {
    if (this.status !== 'unlocked') return
    if (latest) this.#upsert(latest)
    else this.#remove(id)
  }

  async saveNew(data: RecordData): Promise<SaveResult> {
    const meta = this.meta
    if (this.status !== 'unlocked' || !meta) return { ok: false, reason: 'locked' }
    const epoch = this.#client.epoch
    if (!(await this.#writable())) return { ok: false, reason: this.status === 'unlocked' ? 'readonly' : 'locked' }
    const id = crypto.randomUUID()
    try {
      const { envelope } = await this.#client.call('encrypt', { vaultId: meta.id, recordId: id, record: data })
      const dto = await postEntry(id, envelope, await this.#proof(epoch, 'create-entry', id, 0, envelope))
      if (!this.#live(epoch)) return { ok: false, reason: 'locked' }
      const record: RecordView = { id, revision: dto.revision, createdAt: dto.createdAt, updatedAt: dto.updatedAt, data: { ...data }, problem: null }
      this.#upsert(record)
      return { ok: true, record }
    } catch (err) {
      return { ok: false, reason: this.#live(epoch) ? failureOf(err) : 'locked' }
    }
  }

  async saveEdit(id: string, data: RecordData, expectedRevision: number): Promise<SaveResult> {
    const meta = this.meta
    if (this.status !== 'unlocked' || !meta) return { ok: false, reason: 'locked' }
    const epoch = this.#client.epoch
    if (!(await this.#writable())) return { ok: false, reason: this.status === 'unlocked' ? 'readonly' : 'locked' }
    try {
      const { envelope } = await this.#client.call('encrypt', { vaultId: meta.id, recordId: id, record: data })
      const dto = await putEntry(id, envelope, expectedRevision, await this.#proof(epoch, 'update-entry', id, expectedRevision, envelope))
      if (!this.#live(epoch)) return { ok: false, reason: 'locked' }
      const record: RecordView = { id, revision: dto.revision, createdAt: dto.createdAt, updatedAt: dto.updatedAt, data: { ...data }, problem: null }
      this.#upsert(record)
      return { ok: true, record }
    } catch (err) {
      if (!this.#live(epoch)) return { ok: false, reason: 'locked' }
      if (err instanceof ApiError && (err.status === 409 || err.status === 404)) {
        try {
          const latest = await this.#fetchLatest(id, epoch)
          if (latest === undefined) return { ok: false, reason: 'locked' }
          return { ok: false, reason: 'conflict', latest }
        } catch (inner) {
          return { ok: false, reason: this.#live(epoch) ? failureOf(inner) : 'locked' }
        }
      }
      return { ok: false, reason: failureOf(err) }
    }
  }

  async remove(id: string, expectedRevision: number): Promise<DeleteResult> {
    if (this.status !== 'unlocked') return { ok: false, reason: 'locked' }
    const epoch = this.#client.epoch
    if (!(await this.#writable())) return { ok: false, reason: this.status === 'unlocked' ? 'readonly' : 'locked' }
    try {
      await deleteEntry(id, expectedRevision, await this.#proof(epoch, 'delete-entry', id, expectedRevision, ''))
      if (!this.#live(epoch)) return { ok: false, reason: 'locked' }
      this.#remove(id)
      return { ok: true }
    } catch (err) {
      if (!this.#live(epoch)) return { ok: false, reason: 'locked' }
      if (err instanceof ApiError && err.status === 404) {
        this.#remove(id) // already deleted elsewhere
        return { ok: true }
      }
      if (err instanceof ApiError && err.status === 409) {
        try {
          const latest = await this.#fetchLatest(id, epoch)
          if (latest === undefined) return { ok: false, reason: 'locked' }
          if (latest === null) {
            this.#remove(id)
            return { ok: true }
          }
          return { ok: false, reason: 'conflict', latest }
        } catch (inner) {
          return { ok: false, reason: this.#live(epoch) ? failureOf(inner) : 'locked' }
        }
      }
      return { ok: false, reason: failureOf(err) }
    }
  }

  /**
   * Master password rotation: re-wraps the SAME DEK under a new password in the worker and
   * replaces the wrapped key on the server with compare-and-swap on its revision.
   */
  async rotatePassword(currentPassword: string, newPassword: string): Promise<RotateResult> {
    const meta = this.meta
    if (this.status !== 'unlocked' || !meta) return { ok: false, reason: 'locked' }
    const epoch = this.#client.epoch
    if (!(await this.#writable())) return { ok: false, reason: this.status === 'unlocked' ? 'readonly' : 'locked' }
    try {
      const { wrappedKey } = await this.#client.call('rotate', { currentPassword, newPassword, vaultId: meta.id, wrappedKey: meta.wrappedKey })
      const vault = await putWrappedKey(wrappedKey, meta.revision, await this.#proof(epoch, 'replace-wrapped-key', '', meta.revision, wrappedKey))
      if (this.#client.epoch !== epoch) return { ok: false, reason: 'locked' }
      this.meta = toMeta(vault)
      return { ok: true }
    } catch (err) {
      if (this.#client.epoch !== epoch) return { ok: false, reason: 'locked' }
      if (err instanceof CryptoClientError) {
        if (err.code === 'wrong_password') return { ok: false, reason: 'wrong_password' }
        if (err.code === 'invalid_vault') return { ok: false, reason: 'invalid_vault' }
        return { ok: false, reason: 'server' }
      }
      if (err instanceof ApiError) {
        if (err.status === 409) {
          try {
            const fresh = await getVault()
            if (fresh) this.meta = toMeta(fresh)
          } catch {
            // keep the cached metadata; the user can retry
          }
          return { ok: false, reason: 'conflict' }
        }
        if (err.status === 403) return { ok: false, reason: 'auth' }
        return { ok: false, reason: err.isNetwork ? 'network' : 'server' }
      }
      return { ok: false, reason: 'server' }
    }
  }
}

export const vault = new VaultStore()
export type { VaultStore }
