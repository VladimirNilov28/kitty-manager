import { createHmac } from 'node:crypto'

/** Synthetic bot token for tests; not a real credential. */
export const TEST_BOT_TOKEN = '123456:TEST-synthetic-token-not-real'

export interface SignOptions {
  botToken?: string
  authDate?: number
  user?: Record<string, unknown>
  extra?: Record<string, string>
}

/**
 * Builds a signed initData string using Node's crypto, i.e. an implementation independent
 * of the server's WebCrypto validator.
 */
export function signInitData({
  botToken = TEST_BOT_TOKEN,
  authDate = Math.floor(Date.now() / 1000),
  user = { id: 42, first_name: 'Test' },
  extra = {},
}: SignOptions = {}): string {
  const fields: Record<string, string> = {
    auth_date: String(authDate),
    query_id: 'AAH-synthetic',
    user: JSON.stringify(user),
    ...extra,
  }
  const secret = createHmac('sha256', 'WebAppData').update(botToken).digest()
  const dataCheckString = Object.keys(fields)
    .sort()
    .map((key) => `${key}=${fields[key]}`)
    .join('\n')
  const hash = createHmac('sha256', secret).update(dataCheckString).digest('hex')
  return new URLSearchParams({ ...fields, hash }).toString()
}

/** Replaces one field's value without re-signing (simulates tampering). */
export function tamper(initData: string, key: string, value: string): string {
  const params = new URLSearchParams(initData)
  params.set(key, value)
  return params.toString()
}
