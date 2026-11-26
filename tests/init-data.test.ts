import { describe, expect, test } from 'bun:test'
import { InitDataError, validateInitData } from '../src/server/auth/init-data'
import { signInitData, tamper, TEST_BOT_TOKEN } from './helpers/telegram'

const NOW = new Date('2026-01-01T12:00:00Z')
const nowSec = NOW.getTime() / 1000
const options = { botToken: TEST_BOT_TOKEN, maxAgeSeconds: 300, now: NOW }

async function codeOf(raw: string, opts = options): Promise<string> {
  try {
    await validateInitData(raw, opts)
  } catch (err) {
    if (err instanceof InitDataError) return err.code
    throw err
  }
  return 'accepted'
}

describe('validateInitData', () => {
  test('accepts validly signed fresh initData', async () => {
    const raw = signInitData({ authDate: nowSec - 10, user: { id: 42 } })
    const result = await validateInitData(raw, options)
    expect(result.telegramId).toBe(42n)
    expect(result.authDate.getTime()).toBe((nowSec - 10) * 1000)
    expect(result.hash).toMatch(/^[0-9a-f]{64}$/)
  })

  test('does not truncate ids above 32 bits', async () => {
    const id = 5_000_000_000
    const raw = signInitData({ authDate: nowSec, user: { id } })
    expect((await validateInitData(raw, options)).telegramId).toBe(5_000_000_000n)
    const big = 2 ** 52 + 12345
    const result = await validateInitData(signInitData({ authDate: nowSec, user: { id: big } }), options)
    expect(result.telegramId).toBe(BigInt(big))
  })

  test('rejects a signature made with another bot token', async () => {
    const raw = signInitData({ authDate: nowSec, botToken: '999:other-synthetic-token' })
    expect(await codeOf(raw)).toBe('bad_signature')
  })

  test('rejects a modified user id', async () => {
    const raw = signInitData({ authDate: nowSec, user: { id: 42 } })
    expect(await codeOf(tamper(raw, 'user', JSON.stringify({ id: 43 })))).toBe('bad_signature')
  })

  test('rejects a modified auth_date', async () => {
    const raw = signInitData({ authDate: nowSec - 1000 })
    expect(await codeOf(tamper(raw, 'auth_date', String(nowSec)))).toBe('bad_signature')
  })

  test('rejects a modified or extra field', async () => {
    const raw = signInitData({ authDate: nowSec })
    expect(await codeOf(tamper(raw, 'query_id', 'other'))).toBe('bad_signature')
    expect(await codeOf(tamper(raw, 'injected', '1'))).toBe('bad_signature')
  })

  test('rejects expired timestamps and honours the configured max age', async () => {
    const raw = signInitData({ authDate: nowSec - 301 })
    expect(await codeOf(raw)).toBe('expired')
    expect(await codeOf(raw, { ...options, maxAgeSeconds: 600 })).toBe('accepted')
  })

  test('rejects future timestamps', async () => {
    expect(await codeOf(signInitData({ authDate: nowSec + 3600 }))).toBe('future_auth_date')
  })

  test('rejects malformed auth_date even when correctly signed', async () => {
    const raw = signInitData({ extra: { auth_date: 'yesterday' } })
    expect(await codeOf(raw)).toBe('invalid_auth_date')
  })

  test('rejects malformed payloads', async () => {
    for (const raw of ['', 'garbage', 'a=1&&b=2', '=x', 'user=%E0%A4%A&hash=00', 'x'.repeat(20_000)]) {
      expect(await codeOf(raw)).toBe('malformed')
    }
  })

  test('rejects duplicate fields', async () => {
    const raw = signInitData({ authDate: nowSec })
    expect(await codeOf(raw + '&auth_date=' + nowSec)).toBe('duplicate_field')
    expect(await codeOf(raw + '&' + raw.split('&').find((p) => p.startsWith('hash='))!)).toBe(
      'duplicate_field',
    )
  })

  test('rejects missing required fields', async () => {
    const raw = signInitData({ authDate: nowSec })
    for (const key of ['hash', 'auth_date', 'user']) {
      const params = new URLSearchParams(raw)
      params.delete(key)
      expect(await codeOf(params.toString())).toBe('missing_field')
    }
  })

  test('rejects a malformed hash', async () => {
    const raw = signInitData({ authDate: nowSec })
    expect(await codeOf(tamper(raw, 'hash', 'ABC'))).toBe('malformed')
    expect(await codeOf(tamper(raw, 'hash', 'z'.repeat(64)))).toBe('malformed')
  })

  test('rejects signed but invalid user payloads', async () => {
    for (const user of ['not json', '[]', 'null', '{}', '{"id":"42"}', '{"id":-1}', '{"id":1.5}', '{"id":9007199254740993}']) {
      expect(await codeOf(signInitData({ authDate: nowSec, extra: { user } }))).toBe('invalid_user')
    }
  })

  test('errors never contain the payload', async () => {
    const raw = signInitData({ authDate: nowSec, botToken: 'x:y' })
    try {
      await validateInitData(raw, options)
      throw new Error('expected rejection')
    } catch (err) {
      const text = String(err) + (err as Error).stack
      expect(text).not.toContain(raw.slice(0, 20))
      expect(text).not.toContain(TEST_BOT_TOKEN)
    }
  })
})
