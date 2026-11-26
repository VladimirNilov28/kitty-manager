// Crypto worker: runs Argon2id off the UI thread and keeps the unlocked DEK (a non-extractable
// CryptoKey) out of the UI thread's reach. Terminating the worker is the strongest way to drop
// the key and any in-flight derivation; the UI does so on every lock.
//
// Secrets that arrive here (passwords, plaintext records) are never logged or echoed back in
// errors: failures are reported as short codes only.

import {
  CryptoError,
  changeMasterPassword,
  createVault,
  decryptRecord,
  encodeRecoveryKey,
  encryptRecord,
  generateBiometricSecret,
  generateRecoverySecret,
  generateWriteKey,
  openBackup,
  openWriteKey,
  parseRecoveryKey,
  sealBackup,
  sealWriteKey,
  secretToToken,
  signWrite,
  tokenToSecret,
  unlockVault,
  unwrapDek,
  unwrapDekForBiometric,
  unwrapDekForRecovery,
  wrapDekForBiometric,
  wrapDekForRecovery,
  wrapDekWithPassword,
} from '../../crypto'
import { importAesKey } from '../../crypto/aead'
import { KDF_LIMITS } from '../../crypto/kdf'
import { toBase64Url } from '../../crypto/encoding'
import { decodeRecord, encodeRecord } from '../features/entries/record'
import type { DecryptedItem, RequestMap, RequestType, ServerWriteKey, WorkerErrorCode, WorkerRequest, WorkerResponse, WriteKeyState } from './protocol'

interface WorkerScope {
  onmessage: ((event: MessageEvent<WorkerRequest>) => void) | null
  postMessage(message: WorkerResponse): void
}

const scope = globalThis as unknown as WorkerScope

let key: CryptoKey | null = null
let unlockedVaultId: string | null = null
/** Non-extractable ECDSA key that signs vault writes; present only while unlocked. */
let signingKey: CryptoKey | null = null

/**
 * Bumped by every clearKeys(): a handler that started before a lock (or before another unlock) must
 * not install its result afterwards, otherwise a slow unlock could repopulate a vault that was locked
 * while it ran. The UI also terminates the worker on lock; this makes the worker fail closed on its own.
 */
let generation = 0

function clearKeys(): void {
  generation++
  key = null
  unlockedVaultId = null
  signingKey = null
}

/** Opens the vault's sealed write key and compares it with the one the server has registered. */
async function loadWriteKey(
  dek: CryptoKey,
  vaultId: string,
  server: ServerWriteKey,
): Promise<{ state: WriteKeyState; signing: CryptoKey | null }> {
  try {
    const opened = await openWriteKey(dek, vaultId, server.sealedWriteKey)
    if (toBase64Url(opened.spki) !== server.writeKey) return { state: 'mismatch', signing: null }
    return { state: 'ready', signing: opened.signingKey }
  } catch {
    return { state: 'mismatch', signing: null } // sealed under another DEK, tampered or malformed
  }
}

/** Installs an unlocked state, unless a lock or another unlock happened since `mine` was taken. */
function install(mine: number, dek: CryptoKey, vaultId: string, signing: CryptoKey | null): void {
  if (mine !== generation) throw new WorkerFailure('locked')
  key = dek
  unlockedVaultId = vaultId
  signingKey = signing
}

class WorkerFailure extends Error {
  readonly code: WorkerErrorCode
  constructor(code: WorkerErrorCode) {
    super(code)
    this.code = code
  }
}

function toFailure(err: unknown, type: RequestType): WorkerFailure {
  if (err instanceof WorkerFailure) return err
  if (err instanceof CryptoError) {
    switch (err.code) {
      case 'decryption_failed':
        return new WorkerFailure(
          type === 'bioUnlock'
            ? 'wrong_biometric'
            : type === 'backupOpen'
              ? 'wrong_backup_password'
              : type === 'recover'
                ? 'wrong_recovery_key'
                : 'wrong_password',
        )
      case 'invalid_argument':
        return new WorkerFailure('invalid_argument')
      default:
        // A malformed or unsupported backup is the user's file; anything else is a damaged vault.
        return new WorkerFailure(type === 'backupOpen' ? 'invalid_backup' : 'invalid_vault')
    }
  }
  return new WorkerFailure('internal')
}

function requireUnlocked(): void {
  if (key === null) throw new WorkerFailure('locked')
}

function requireKey(vaultId: string): CryptoKey {
  if (key === null || unlockedVaultId !== vaultId) throw new WorkerFailure('locked')
  return key
}

type Handlers = { [K in RequestType]: (params: RequestMap[K]['params']) => Promise<RequestMap[K]['result']> }

const handlers: Handlers = {
  async create({ password, vaultId }) {
    clearKeys()
    const mine = generation
    const created = await createVault(password, vaultId)
    const generated = await generateWriteKey()
    try {
      const sealedWriteKey = await sealWriteKey(created.key, vaultId, generated)
      const writeKey = toBase64Url(generated.spki)
      const opened = await openWriteKey(created.key, vaultId, sealedWriteKey)
      install(mine, created.key, vaultId, opened.signingKey)
      return { wrappedKey: created.wrappedKey, writeKey, sealedWriteKey }
    } finally {
      generated.pkcs8.fill(0)
    }
  },
  async unlock({ password, vaultId, wrappedKey, writeKey, sealedWriteKey }) {
    clearKeys()
    const mine = generation
    const dek = await unlockVault(password, vaultId, wrappedKey)
    const { state, signing } = await loadWriteKey(dek, vaultId, { writeKey, sealedWriteKey })
    install(mine, dek, vaultId, signing)
    return { writeKeyState: state }
  },
  async bioUnlock({ token, envelope, vaultId, binding, writeKey, sealedWriteKey }) {
    clearKeys()
    const mine = generation
    const secret = tokenToSecret(token)
    try {
      const dek = await unwrapDekForBiometric(secret, { vaultId, ...binding }, envelope)
      const { state, signing } = await loadWriteKey(dek, vaultId, { writeKey, sealedWriteKey })
      install(mine, dek, vaultId, signing)
      return { writeKeyState: state }
    } finally {
      secret.fill(0)
    }
  },
  async bioEnroll({ password, vaultId, wrappedKey, binding }) {
    const unlocked = requireKey(vaultId)
    // Fresh master password verification. The raw DEK exists only inside this function.
    const dek = await unwrapDek(password, vaultId, wrappedKey, KDF_LIMITS)
    const secret = generateBiometricSecret()
    try {
      const envelope = await wrapDekForBiometric(dek, secret, { vaultId, ...binding })
      // Consistency check: the envelope must open to the very DEK that is unlocked right now.
      const reopened = await unwrapDekForBiometric(secret, { vaultId, ...binding }, envelope)
      const probe = crypto.getRandomValues(new Uint8Array(16))
      const ctx = { vaultId, recordId: 'enrollment-check' }
      const sealed = await encryptRecord(unlocked, ctx, probe)
      const opened = await decryptRecord(reopened, ctx, sealed)
      if (opened.length !== probe.length || opened.some((byte, i) => byte !== probe[i])) throw new WorkerFailure('internal')
      return { token: secretToToken(secret), envelope }
    } finally {
      dek.fill(0)
      secret.fill(0)
    }
  },
  async sign({ op, vaultId, recordId, expectedRevision, payload, challenge }) {
    if (signingKey === null || unlockedVaultId !== vaultId) throw new WorkerFailure('locked')
    return { signature: await signWrite(signingKey, { op, vaultId, recordId, expectedRevision, payload, challenge }) }
  },
  async recoverySetup({ password, vaultId, wrappedKey }) {
    const unlocked = requireKey(vaultId)
    // Fresh master password verification. The raw DEK exists only inside this function.
    const dek = await unwrapDek(password, vaultId, wrappedKey, KDF_LIMITS)
    const secret = generateRecoverySecret()
    try {
      const envelope = await wrapDekForRecovery(dek, secret, vaultId)
      // Consistency check: the envelope must open to the very DEK that is unlocked right now.
      const reopened = await unwrapDekForRecovery(secret, vaultId, envelope)
      const probe = crypto.getRandomValues(new Uint8Array(16))
      const ctx = { vaultId, recordId: 'recovery-check' }
      const sealed = await encryptRecord(unlocked, ctx, probe)
      const opened = await decryptRecord(await importAesKey(reopened), ctx, sealed)
      reopened.fill(0)
      if (opened.length !== probe.length || opened.some((byte, i) => byte !== probe[i])) throw new WorkerFailure('internal')
      return { recoveryKey: await encodeRecoveryKey(secret), envelope }
    } finally {
      dek.fill(0)
      secret.fill(0)
    }
  },
  async recover({ recoveryKey, newPassword, vaultId, envelope, writeKey, sealedWriteKey }) {
    clearKeys()
    const mine = generation
    let secret: Uint8Array<ArrayBuffer>
    try {
      secret = await parseRecoveryKey(recoveryKey)
    } catch (err) {
      throw new WorkerFailure(err instanceof CryptoError && err.code === 'invalid_checksum' ? 'recovery_typo' : 'invalid_recovery_key')
    }
    let dek: Uint8Array<ArrayBuffer>
    try {
      dek = await unwrapDekForRecovery(secret, vaultId, envelope)
    } finally {
      secret.fill(0)
    }
    try {
      const recovered = await importAesKey(dek)
      // Recovering the DEK also recovers write authority: the write key is sealed under it.
      const loaded = await loadWriteKey(recovered, vaultId, { writeKey, sealedWriteKey })
      if (loaded.state !== 'ready') throw new WorkerFailure('invalid_vault')
      const wrappedKey = await wrapDekWithPassword(dek, newPassword, vaultId)
      install(mine, recovered, vaultId, loaded.signing)
      return { wrappedKey }
    } catch (err) {
      if (mine === generation) clearKeys() // never wipe a newer state that superseded this attempt
      throw err
    } finally {
      dek.fill(0)
    }
  },
  async backupSeal({ password, payload }) {
    requireUnlocked()
    return { file: await sealBackup(password, payload as Uint8Array<ArrayBuffer>) }
  },
  async backupOpen({ password, file }) {
    requireUnlocked()
    return { payload: await openBackup(password, file) }
  },
  async rotate(params) {
    return { wrappedKey: await changeMasterPassword(params) }
  },
  async encrypt({ vaultId, recordId, record }) {
    return { envelope: await encryptRecord(requireKey(vaultId), { vaultId, recordId }, encodeRecord(record)) }
  },
  async decrypt({ vaultId, items }) {
    const dek = requireKey(vaultId)
    const out: DecryptedItem[] = []
    for (const item of items) {
      try {
        const bytes = await decryptRecord(dek, { vaultId, recordId: item.id }, item.envelope)
        const record = decodeRecord(bytes)
        bytes.fill(0)
        out.push(record ? { id: item.id, ok: true, record } : { id: item.id, ok: false, reason: 'invalid_record' })
      } catch {
        out.push({ id: item.id, ok: false, reason: 'decrypt_failed' })
      }
    }
    return { items: out }
  },
  async lock() {
    clearKeys()
    return {}
  },
}

scope.onmessage = (event) => {
  const request = event.data
  const run = handlers[request.type] as (params: unknown) => Promise<unknown>
  run(request.params).then(
    (result) => scope.postMessage({ id: request.id, ok: true, result }),
    (err: unknown) => scope.postMessage({ id: request.id, ok: false, code: toFailure(err, request.type).code }),
  )
}
