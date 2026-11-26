// Plaintext record model. The whole object is serialised to JSON, encrypted client-side and
// stored as one opaque envelope: the server never sees a title, username, URL or note.

export interface RecordData {
  title: string
  username: string
  password: string
  url: string
  notes: string
}

export const RECORD_LIMITS = { title: 200, username: 200, password: 1024, url: 2048, notes: 10_000 } as const

export const emptyRecord = (): RecordData => ({ title: '', username: '', password: '', url: '', notes: '' })

/** Version of the plaintext JSON layout (independent of the cryptographic envelope version). */
const PLAINTEXT_VERSION = 1

export function encodeRecord(record: RecordData): Uint8Array<ArrayBuffer> {
  return new TextEncoder().encode(JSON.stringify({ v: PLAINTEXT_VERSION, ...record }))
}

/** Strictly parses decrypted bytes; returns null for anything that is not a version-1 record. */
export function decodeRecord(bytes: Uint8Array): RecordData | null {
  let value: unknown
  try {
    value = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes))
  } catch {
    return null
  }
  if (typeof value !== 'object' || value === null) return null
  const v = value as Record<string, unknown>
  if (v.v !== PLAINTEXT_VERSION) return null
  const fields = ['title', 'username', 'password', 'url', 'notes'] as const
  const out = emptyRecord()
  for (const field of fields) {
    const item = v[field]
    if (typeof item !== 'string' || item.length > RECORD_LIMITS[field]) return null
    out[field] = item
  }
  return out
}

export type RecordErrors = Partial<Record<keyof RecordData, string>>

/** Form validation. URL syntax is checked separately in `url.ts`. */
export function validateRecord(record: RecordData): RecordErrors {
  const errors: RecordErrors = {}
  if (record.title.trim() === '') errors.title = 'Enter a title.'
  for (const field of Object.keys(RECORD_LIMITS) as (keyof RecordData)[]) {
    if (record[field].length > RECORD_LIMITS[field]) errors[field] ??= `Too long (maximum ${RECORD_LIMITS[field]} characters).`
  }
  return errors
}

export const recordsEqual = (a: RecordData, b: RecordData): boolean =>
  a.title === b.title && a.username === b.username && a.password === b.password && a.url === b.url && a.notes === b.notes
