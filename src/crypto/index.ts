// Public API of the client-side cryptographic core. Browser-compatible; depends only on the
// Web Crypto API and libsodium (Argon2id). Must not import Telegram, Svelte, Elysia, Bun or
// Node.js APIs. See docs/cryptography.md.

export { CryptoError, type CryptoErrorCode } from './errors'
export { generateNonce, generateSalt, randomBytes } from './random'
export {
  DEFAULT_KDF_PARAMS,
  KDF_LIMITS,
  deriveKek,
  validateKdfParams,
  type KdfLimits,
  type KdfParams,
} from './kdf'
export { MAX_PLAINTEXT_BYTES, type RecordContext } from './format'
export {
  changeMasterPassword,
  createVault,
  decryptRecord,
  encryptRecord,
  unlockVault,
  type VaultOptions,
} from './vault'
export {
  MAX_PASSWORD_LENGTH,
  MIN_PASSWORD_LENGTH,
  generatePassword,
  type PasswordOptions,
} from './password'
export {
  BIOMETRIC_ENVELOPE_LENGTH,
  BIOMETRIC_SECRET_LENGTH,
  generateBiometricSecret,
  secretToToken,
  tokenToSecret,
  unwrapDekForBiometric,
  wrapDekForBiometric,
  type BiometricContext,
} from './biometric'
export { unwrapDek, wrapDekWithPassword } from './vault'
export {
  RECOVERY_ENVELOPE_LENGTH,
  RECOVERY_SECRET_LENGTH,
  decodeRecoveryEnvelope,
  encodeRecoveryKey,
  generateRecoverySecret,
  parseRecoveryKey,
  unwrapDekForRecovery,
  wrapDekForRecovery,
} from './recovery'
export {
  BACKUP_HEADER_LENGTH,
  MAX_BACKUP_FILE_BYTES,
  MAX_BACKUP_PAYLOAD_BYTES,
  openBackup,
  parseBackupHeader,
  sealBackup,
  type BackupOptions,
} from './backup'
export {
  WRITE_OPS,
  checkWritePublicKey,
  generateWriteKey,
  openWriteKey,
  sealWriteKey,
  signWrite,
  verifyWrite,
  writeMessage,
  type GeneratedWriteKey,
  type WriteFields,
  type WriteOp,
} from './writeauth'
