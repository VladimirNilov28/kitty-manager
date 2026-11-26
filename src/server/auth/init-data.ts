// Telegram Mini App initData validation.
// https://core.telegram.org/bots/webapps#validating-data-received-via-the-mini-app

const MAX_INIT_DATA_LENGTH = 16 * 1024
const MAX_FUTURE_SKEW_SECONDS = 10
const HASH_PATTERN = /^[0-9a-f]{64}$/
const AUTH_DATE_PATTERN = /^\d{1,12}$/
const encoder = new TextEncoder()

export type InitDataErrorCode =
  | 'malformed'
  | 'duplicate_field'
  | 'missing_field'
  | 'bad_signature'
  | 'invalid_auth_date'
  | 'future_auth_date'
  | 'expired'
  | 'invalid_user'
  | 'replayed'

/** The message is the code only; it never contains any part of the payload. */
export class InitDataError extends Error {
  readonly code: InitDataErrorCode
  constructor(code: InitDataErrorCode) {
    super(code)
    this.name = 'InitDataError'
    this.code = code
  }
}

export interface ValidatedInitData {
  telegramId: bigint
  authDate: Date
  /** Hex HMAC signature of the payload; unique per signed payload, used for replay protection. */
  hash: string
}

export interface ValidateOptions {
  botToken: string
  maxAgeSeconds: number
  now?: Date
}

function parseFields(raw: string): Map<string, string> {
  if (raw.length === 0 || raw.length > MAX_INIT_DATA_LENGTH) throw new InitDataError('malformed')
  const fields = new Map<string, string>()
  for (const part of raw.split('&')) {
    const eq = part.indexOf('=')
    if (eq <= 0) throw new InitDataError('malformed')
    let key: string
    let value: string
    try {
      key = decodeURIComponent(part.slice(0, eq).replaceAll('+', ' '))
      value = decodeURIComponent(part.slice(eq + 1).replaceAll('+', ' '))
    } catch {
      throw new InitDataError('malformed')
    }
    if (fields.has(key)) throw new InitDataError('duplicate_field')
    fields.set(key, value)
  }
  return fields
}

function hexToBytes(hex: string): Uint8Array<ArrayBuffer> {
  const bytes = new Uint8Array(hex.length / 2)
  for (let i = 0; i < bytes.length; i++) bytes[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16)
  return bytes
}

function hmacKey(raw: Uint8Array<ArrayBuffer>): Promise<CryptoKey> {
  return crypto.subtle.importKey('raw', raw, { name: 'HMAC', hash: 'SHA-256' }, false, [
    'sign',
    'verify',
  ])
}

/** Verifies the HMAC with WebCrypto, whose verify() compares in constant time. */
async function signatureMatches(
  fields: Map<string, string>,
  hash: string,
  botToken: string,
): Promise<boolean> {
  // secret_key = HMAC_SHA256(key = "WebAppData", message = bot_token)
  const secret = await crypto.subtle.sign(
    'HMAC',
    await hmacKey(encoder.encode('WebAppData')),
    encoder.encode(botToken),
  )
  // data_check_string: every field except `hash`, sorted by key, as "key=value" lines.
  const dataCheckString = [...fields.keys()]
    .filter((key) => key !== 'hash')
    .sort()
    .map((key) => `${key}=${fields.get(key)}`)
    .join('\n')
  return crypto.subtle.verify(
    'HMAC',
    await hmacKey(new Uint8Array(secret)),
    hexToBytes(hash),
    encoder.encode(dataCheckString),
  )
}

/**
 * Validates raw `Telegram.WebApp.initData` (never `initDataUnsafe`) and returns the
 * authenticated Telegram user id. Throws InitDataError on any failure.
 */
export async function validateInitData(
  raw: string,
  { botToken, maxAgeSeconds, now = new Date() }: ValidateOptions,
): Promise<ValidatedInitData> {
  const fields = parseFields(raw)

  const hash = fields.get('hash')
  const authDateRaw = fields.get('auth_date')
  const userRaw = fields.get('user')
  if (hash === undefined || authDateRaw === undefined || userRaw === undefined) {
    throw new InitDataError('missing_field')
  }
  if (!HASH_PATTERN.test(hash)) throw new InitDataError('malformed')

  if (!(await signatureMatches(fields, hash, botToken))) throw new InitDataError('bad_signature')

  // Only parse the signed content after the signature has been verified.
  if (!AUTH_DATE_PATTERN.test(authDateRaw)) throw new InitDataError('invalid_auth_date')
  const authDateSeconds = Number(authDateRaw)
  const ageSeconds = now.getTime() / 1000 - authDateSeconds
  if (ageSeconds < -MAX_FUTURE_SKEW_SECONDS) throw new InitDataError('future_auth_date')
  if (ageSeconds > maxAgeSeconds) throw new InitDataError('expired')

  let user: unknown
  try {
    user = JSON.parse(userRaw)
  } catch {
    throw new InitDataError('invalid_user')
  }
  const id = typeof user === 'object' && user !== null ? (user as { id?: unknown }).id : undefined
  if (typeof id !== 'number' || !Number.isSafeInteger(id) || id <= 0) {
    throw new InitDataError('invalid_user')
  }

  return { telegramId: BigInt(id), authDate: new Date(authDateSeconds * 1000), hash }
}
