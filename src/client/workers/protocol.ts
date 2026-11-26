// Typed message protocol between the UI thread and the crypto worker.
// The worker owns the unlocked DEK (a non-extractable CryptoKey); the UI thread never holds it.
// Requests carry a numeric id that the worker echoes, so responses can be matched and stale
// ones ignored.

import type { WriteOp } from '../../crypto'
import type { RecordData } from '../features/entries/record'

/** Where the vault's write-authorisation key stands after an unlock (docs/account-takeover-protection.md). */
export type WriteKeyState =
  /** The sealed key opened and matches the key registered on the server: writes can be signed. */
  | 'ready'
  /** The registered key is not the one sealed under this vault's DEK: possible tampering; read-only. */
  | 'mismatch'

/** The write-key material the server returned with the vault. Every vault has it from creation. */
export interface ServerWriteKey {
  writeKey: string
  sealedWriteKey: string
}

/** Non-secret identifiers a biometric envelope is bound to. */
export interface BiometricBinding {
  telegramId: string
  deviceId: string
  enrollmentId: string
}

export interface RequestMap {
  /** Generate a new vault (DEK + Argon2id-wrapped key + write key). The worker keeps both keys. */
  create: {
    params: { password: string; vaultId: string }
    result: { wrappedKey: string; writeKey: string; sealedWriteKey: string }
  }
  /** Unwrap an existing vault key with the master password; the worker keeps the DEK. */
  unlock: {
    params: { password: string; vaultId: string; wrappedKey: string } & ServerWriteKey
    result: { writeKeyState: WriteKeyState }
  }
  /**
   * Unlock with a biometric token returned by Telegram. The worker authenticates the envelope
   * cryptographically (AES-GCM with the account/vault/device/enrollment as AAD); a successful
   * native biometric prompt alone proves nothing.
   */
  bioUnlock: {
    params: { token: string; envelope: string; vaultId: string; binding: BiometricBinding } & ServerWriteKey
    result: { writeKeyState: WriteKeyState }
  }
  /**
   * Biometric enrollment. Re-verifies the master password inside the worker (the raw DEK exists
   * only transiently here), creates an independent 256-bit secret and the biometric envelope, and
   * checks the envelope opens to the DEK that is currently unlocked. Returns the token to hand to
   * Telegram (`updateBiometricToken`) and the envelope to store on this device.
   */
  bioEnroll: {
    params: { password: string; vaultId: string; wrappedKey: string; binding: BiometricBinding }
    result: { token: string; envelope: string }
  }
  /**
   * Recovery key setup. Re-verifies the master password inside the worker, generates an independent
   * 256-bit recovery secret and the recovery envelope (the DEK wrapped under it), and checks that the
   * envelope opens to the DEK that is unlocked right now. Nothing is stored: the UI shows the key once
   * and sends only the envelope (never the key) to the server after the user confirmed saving it.
   */
  recoverySetup: {
    params: { password: string; vaultId: string; wrappedKey: string }
    result: { recoveryKey: string; envelope: string }
  }
  /**
   * Recovery: open the recovery envelope with the user's recovery key, restore the DEK AND the write
   * key (sealed under the DEK) and wrap the DEK under a NEW master password. The worker is then
   * unlocked and can sign the wrapped-key replacement. Authentication alone never reaches this.
   */
  recover: {
    params: { recoveryKey: string; newPassword: string; vaultId: string; envelope: string } & ServerWriteKey
    result: { wrappedKey: string }
  }
  /** Encrypt a plaintext backup payload under the user's backup password (needs an unlocked vault). */
  backupSeal: { params: { password: string; payload: Uint8Array }; result: { file: Uint8Array<ArrayBuffer> } }
  /** Authenticate and decrypt a backup file (needs an unlocked vault); the payload is validated by the caller. */
  backupOpen: { params: { password: string; file: Uint8Array }; result: { payload: Uint8Array } }
  /** Sign one vault write (see src/crypto/writeauth.ts). */
  sign: {
    params: { op: WriteOp; vaultId: string; recordId: string; expectedRevision: number; payload: string; challenge: string }
    result: { signature: string }
  }
  /** Re-wrap the same DEK under a new password (does not change the worker's unlocked state). */
  rotate: {
    params: { currentPassword: string; newPassword: string; vaultId: string; wrappedKey: string }
    result: { wrappedKey: string }
  }
  encrypt: { params: { vaultId: string; recordId: string; record: RecordData }; result: { envelope: string } }
  decrypt: {
    params: { vaultId: string; items: { id: string; envelope: string }[] }
    result: { items: DecryptedItem[] }
  }
  /** Drop the DEK. (The UI also terminates the worker, which is the stronger guarantee.) */
  lock: { params: Record<string, never>; result: Record<string, never> }
}

export type RequestType = keyof RequestMap

export type DecryptedItem =
  | { id: string; ok: true; record: RecordData }
  | { id: string; ok: false; reason: 'decrypt_failed' | 'invalid_record' }

export type WorkerRequest = {
  [K in RequestType]: { id: number; type: K; params: RequestMap[K]['params'] }
}[RequestType]

/** Failure categories safe to show to users; they never contain secrets or ciphertext. */
export type WorkerErrorCode =
  | 'wrong_password'
  | 'wrong_biometric'
  /** The recovery key does not open the stored envelope. */
  | 'wrong_recovery_key'
  /** Not a recovery key (shape or version). */
  | 'invalid_recovery_key'
  /** Looks like a recovery key but the checksum fails: a typing mistake. */
  | 'recovery_typo'
  | 'wrong_backup_password'
  /** Not a (supported) backup file, or a KDF cost outside the accepted range. */
  | 'invalid_backup'
  | 'invalid_vault'
  | 'invalid_argument'
  | 'locked'
  | 'unsupported'
  | 'internal'

export type WorkerResponse =
  | { id: number; ok: true; result: unknown }
  | { id: number; ok: false; code: WorkerErrorCode }
