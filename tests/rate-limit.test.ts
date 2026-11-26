import { describe, expect, test } from 'bun:test'
import { clientIp, hostsOf, isCrossSiteWrite } from '../src/server/security/guards'
import { RateLimiter } from '../src/server/security/rate-limit'
import { base64UrlLength, checkEnvelope, checkWrappedKey, DEFAULT_VAULT_LIMITS, isUuid } from '../src/server/vault/validation'

describe('RateLimiter', () => {
  test('allows up to the limit per key, then blocks with a retry hint', () => {
    let now = 1_000_000
    const limiter = new RateLimiter({ limit: 3, windowMs: 10_000 }, () => now)
    expect([1, 2, 3].map(() => limiter.hit('a').allowed)).toEqual([true, true, true])
    const blocked = limiter.hit('a')
    expect(blocked).toEqual({ allowed: false, retryAfterSeconds: 10 })
    now += 4_500
    expect(limiter.hit('a')).toEqual({ allowed: false, retryAfterSeconds: 6 })
    expect(limiter.hit('b').allowed).toBe(true) // independent key
  })

  test('the window resets after windowMs', () => {
    let now = 0
    const limiter = new RateLimiter({ limit: 1, windowMs: 1000 }, () => now)
    expect(limiter.hit('k').allowed).toBe(true)
    expect(limiter.hit('k').allowed).toBe(false)
    now = 1000
    expect(limiter.hit('k').allowed).toBe(true)
  })

  test('memory stays bounded when many distinct keys arrive', () => {
    const limiter = new RateLimiter({ limit: 1, windowMs: 60_000 })
    for (let i = 0; i < 60_000; i++) limiter.hit(`ip-${i}`)
    // @ts-expect-error inspecting private state in a test
    expect(limiter.windows.size).toBeLessThanOrEqual(50_000)
  })
})

describe('request guards', () => {
  const req = (method: string, headers: Record<string, string> = {}) =>
    new Request('https://app.example.com/api/vault', { method, headers })
  const none = new Set<string>()

  test('safe methods are never blocked', () => {
    expect(isCrossSiteWrite(req('GET', { origin: 'https://evil.example' }), none)).toBe(false)
  })

  test('cross-site writes are detected from Fetch Metadata and Origin', () => {
    expect(isCrossSiteWrite(req('POST', { 'sec-fetch-site': 'cross-site' }), none)).toBe(true)
    expect(isCrossSiteWrite(req('DELETE', { origin: 'https://evil.example' }), none)).toBe(true)
    expect(isCrossSiteWrite(req('PUT', { origin: 'null' }), none)).toBe(true)
    expect(isCrossSiteWrite(req('POST', { origin: 'https://app.example.com' }), none)).toBe(false)
    expect(isCrossSiteWrite(req('POST', { origin: 'https://tunnel.example' }), hostsOf(['https://tunnel.example']))).toBe(false)
    expect(isCrossSiteWrite(req('POST'), none)).toBe(false)
  })

  test('clientIp only trusts X-Forwarded-For when configured, and uses the rightmost entry', () => {
    const request = req('POST', { 'x-forwarded-for': '1.1.1.1, 2.2.2.2' })
    const server = { requestIP: () => ({ address: '10.0.0.5' }) }
    expect(clientIp(request, server, false)).toBe('10.0.0.5')
    expect(clientIp(request, server, true)).toBe('2.2.2.2')
    expect(clientIp(req('POST'), null, false)).toBe('unknown')
  })
})

describe('payload validation without keys', () => {
  test('ids must be canonical lowercase UUID v4', () => {
    expect(isUuid(crypto.randomUUID())).toBe(true)
    for (const bad of [crypto.randomUUID().toUpperCase(), '6ba7b810-9dad-11d1-80b4-00c04fd430c8', '', 'x', 1, null]) {
      expect(isUuid(bad)).toBe(false)
    }
  })

  test('size helpers match base64url', () => {
    expect(base64UrlLength(3)).toBe(4)
    expect(base64UrlLength(89)).toBe(119)
    expect(checkEnvelope('A'.repeat(base64UrlLength(DEFAULT_VAULT_LIMITS.maxEnvelopeBytes) + 1), DEFAULT_VAULT_LIMITS)).toEqual({
      ok: false,
      problem: 'too_large',
    })
    expect(checkEnvelope('', DEFAULT_VAULT_LIMITS)).toEqual({ ok: false, problem: 'invalid_envelope' })
    expect(checkWrappedKey('AAAA')).toEqual({ ok: false, problem: 'invalid_envelope' })
  })
})
