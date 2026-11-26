import { describe, expect, test } from 'bun:test'
import { createApp } from '../src/server'
import { contentSecurityPolicy, securityHeaders, staticCacheControl } from '../src/server/security/headers'

const deps = { db: {} as never, botToken: 'synthetic', maxAgeSeconds: 300, sessionTtlSeconds: 3600, secureCookies: true }

describe('content security policy', () => {
  const csp = contentSecurityPolicy()
  const directive = (name: string) => csp.split('; ').find((d) => d.startsWith(name + ' ')) ?? ''

  test('denies by default and allows only what the app needs', () => {
    expect(csp).toContain("default-src 'none'")
    expect(directive('script-src')).toBe("script-src 'self' https://telegram.org 'wasm-unsafe-eval'")
    expect(directive('connect-src')).toBe("connect-src 'self'")
    expect(directive('worker-src')).toBe("worker-src 'self'")
    expect(directive('object-src')).toBe("object-src 'none'")
    expect(directive('base-uri')).toBe("base-uri 'none'")
  })

  test('no unsafe-inline, no unsafe-eval (only wasm-unsafe-eval), no wildcards', () => {
    expect(csp).not.toContain('unsafe-inline')
    expect(csp.replace("'wasm-unsafe-eval'", '')).not.toContain('unsafe-eval')
    expect(csp).not.toContain('*')
    expect(csp).not.toContain('blob:')
  })

  test('only the Telegram Web origins may frame the app', () => {
    expect(directive('frame-ancestors')).toBe('frame-ancestors https://web.telegram.org https://webk.telegram.org https://webz.telegram.org')
    expect(securityHeaders()['x-frame-options']).toBeUndefined()
  })

  test('upgrade-insecure-requests only on request', () => {
    expect(csp).not.toContain('upgrade-insecure-requests')
    expect(contentSecurityPolicy({ upgradeInsecure: true })).toContain('upgrade-insecure-requests')
  })
})

describe('headers on responses', () => {
  test('every response carries the policy, nosniff and a strict referrer policy; /api is not cacheable', async () => {
    const app = createApp(deps, { rateLimits: false })
    const res = await app.handle(new Request('http://localhost/api/health'))
    expect(res.headers.get('content-security-policy')).toBe(contentSecurityPolicy())
    expect(res.headers.get('x-content-type-options')).toBe('nosniff')
    expect(res.headers.get('referrer-policy')).toBe('no-referrer')
    expect(res.headers.get('cache-control')).toBe('no-store')
    const notFound = await app.handle(new Request('http://localhost/api/nope'))
    expect(notFound.headers.get('content-security-policy')).not.toBeNull()
  })

  test('HSTS only when enabled AND the request is HTTPS', async () => {
    const on = createApp(deps, { rateLimits: false, hsts: true })
    expect((await on.handle(new Request('http://localhost/api/health'))).headers.get('strict-transport-security')).toBeNull()
    expect((await on.handle(new Request('https://localhost/api/health'))).headers.get('strict-transport-security')).toContain('max-age=')
    const off = createApp(deps, { rateLimits: false })
    expect((await off.handle(new Request('https://localhost/api/health'))).headers.get('strict-transport-security')).toBeNull()
  })

  test('X-Forwarded-Proto is honoured only behind a trusted proxy', async () => {
    const headers = { 'x-forwarded-proto': 'https' }
    const untrusted = createApp(deps, { rateLimits: false, hsts: true })
    expect((await untrusted.handle(new Request('http://localhost/api/health', { headers }))).headers.get('strict-transport-security')).toBeNull()
    const trusted = createApp(deps, { rateLimits: false, hsts: true, trustProxy: true })
    expect((await trusted.handle(new Request('http://localhost/api/health', { headers }))).headers.get('strict-transport-security')).not.toBeNull()
  })

  test('static cache policy', () => {
    expect(staticCacheControl('/assets/index-abc.js')).toContain('immutable')
    expect(staticCacheControl('/index.html')).toBe('no-cache')
    expect(staticCacheControl('/')).toBe('no-cache')
  })
})
