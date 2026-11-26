export interface HealthResponse {
  status: 'ok'
}

export interface AuthUser {
  /** Internal user id (UUID). */
  id: string
  /** Telegram user id as a decimal string (ids do not fit safely in all JSON consumers). */
  telegramId: string
}

export interface MeResponse {
  user: AuthUser
}

export interface ErrorResponse {
  error: string
}

export interface VaultDto {
  /** Client-generated vault id (random UUID v4); part of every ciphertext's authenticated data. */
  id: string
  /** Wrapped DEK blob (unpadded base64url). */
  wrappedKey: string
  wrappedKeyRevision: number
  /** ECDSA P-256 SPKI (base64url) that authorises writes. Set at creation, immutable. */
  writeKey: string
  /** The matching private key sealed under the DEK (opaque). */
  sealedWriteKey: string
  /** Recovery envelope (opaque; the DEK wrapped under the recovery key), or null if none is configured. */
  recoveryEnvelope: string | null
  /** 0 = no recovery key configured; +1 on every replacement. */
  recoveryRevision: number
  formatVersion: number
  createdAt: string
  updatedAt: string
}

export interface VaultResponse {
  vault: VaultDto
}

export interface EntryDto {
  /** Client-generated record id (random UUID v4); part of the ciphertext's authenticated data. */
  id: string
  /** Record envelope (unpadded base64url). */
  envelope: string
  revision: number
  formatVersion: number
  createdAt: string
  updatedAt: string
}

export interface EntryResponse {
  entry: EntryDto
}

export interface EntriesBatchResponse {
  entries: EntryDto[]
}

export interface EntryListResponse {
  entries: EntryDto[]
  /** Pass as `after` to fetch the next page; null on the last page. */
  nextCursor: string | null
}

export interface ConflictResponse extends ErrorResponse {
  /** The revision currently stored, so the client can re-fetch and retry. */
  currentRevision?: number
}

export interface ChallengeResponse {
  /** Single-use nonce to sign together with one write; expires after two minutes. */
  challenge: string
  expiresAt: string
}
