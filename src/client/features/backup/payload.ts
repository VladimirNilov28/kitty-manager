// Logical content of a backup: what goes INSIDE the encrypted container (src/crypto/backup.ts).
// Plain JSON, strictly validated on the way back in: a backup is untrusted input even after it
// decrypted (it may come from another deployment, another account or a modified client).
//
//   { "format": "kitty-manager-backup", "v": 1, "createdAt": "<ISO 8601>",
//     "records": [ { "title", "username", "password", "url", "notes" }, ... ] }
//
// No vault id, record ids, revisions, keys, sessions, biometric or recovery data: a backup carries
// only what the user typed, so it restores into any vault with independent keys.

import { RECORD_LIMITS, validateRecord, type RecordData } from '../entries/record'

export { MAX_BATCH_ENTRIES as IMPORT_BATCH_ENTRIES, batchPayload } from '../../../shared/batch'

export const BACKUP_FORMAT = 'kitty-manager-backup'
export const BACKUP_PAYLOAD_VERSION = 1
/** Same as the server's per-vault entry limit; a larger backup could never be restored. */
export const MAX_BACKUP_RECORDS = 2000
/** Characters of envelope text per signed batch request (the server caps a request at 128 KiB). */
export const IMPORT_BATCH_CHARS = 90_000

export interface BackupPayload {
  createdAt: string
  records: RecordData[]
}

export const backupFilename = (now: Date = new Date()): string => `kitty-backup-${now.toISOString().slice(0, 10)}.kittybackup`

export function encodeBackupPayload(records: readonly RecordData[], now: Date = new Date()): Uint8Array<ArrayBuffer> {
  const clean = records.map((r) => ({ title: r.title, username: r.username, password: r.password, url: r.url, notes: r.notes }))
  return new TextEncoder().encode(JSON.stringify({ format: BACKUP_FORMAT, v: BACKUP_PAYLOAD_VERSION, createdAt: now.toISOString(), records: clean }))
}

export type ParsedBackup = { ok: true; payload: BackupPayload } | { ok: false; reason: 'invalid' | 'unsupported' | 'too_many' }

const FIELDS = ['title', 'username', 'password', 'url', 'notes'] as const
const sameKeys = (value: object, keys: readonly string[]): boolean => {
  const own = Object.keys(value)
  return own.length === keys.length && keys.every((k) => own.includes(k))
}

export function parseBackupPayload(bytes: Uint8Array): ParsedBackup {
  let value: unknown
  try {
    value = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes))
  } catch {
    return { ok: false, reason: 'invalid' }
  }
  if (typeof value !== 'object' || value === null || Array.isArray(value)) return { ok: false, reason: 'invalid' }
  const v = value as Record<string, unknown>
  if (v.format !== BACKUP_FORMAT) return { ok: false, reason: 'invalid' }
  if (v.v !== BACKUP_PAYLOAD_VERSION) return { ok: false, reason: 'unsupported' }
  if (!sameKeys(v, ['format', 'v', 'createdAt', 'records'])) return { ok: false, reason: 'invalid' }
  if (typeof v.createdAt !== 'string' || v.createdAt.length > 40 || Number.isNaN(Date.parse(v.createdAt))) return { ok: false, reason: 'invalid' }
  if (!Array.isArray(v.records)) return { ok: false, reason: 'invalid' }
  if (v.records.length > MAX_BACKUP_RECORDS) return { ok: false, reason: 'too_many' }
  const records: RecordData[] = []
  for (const item of v.records as unknown[]) {
    if (typeof item !== 'object' || item === null || Array.isArray(item) || !sameKeys(item, FIELDS)) return { ok: false, reason: 'invalid' }
    const r = item as Record<string, unknown>
    const record = {} as RecordData
    for (const field of FIELDS) {
      const text = r[field]
      if (typeof text !== 'string' || text.length > RECORD_LIMITS[field]) return { ok: false, reason: 'invalid' }
      record[field] = text
    }
    if (Object.keys(validateRecord(record)).length > 0) return { ok: false, reason: 'invalid' } // e.g. an empty title
    records.push(record)
  }
  return { ok: true, payload: { createdAt: v.createdAt, records } }
}
