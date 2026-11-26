import { expect } from 'bun:test'
import { createVault, encryptRecord } from '../../src/crypto'
import { toBase64Url } from '../../src/crypto/encoding'
import { generateWriteKey, openWriteKey, sealWriteKey, signWrite, type WriteFields } from '../../src/crypto/writeauth'
import { createApp, type AppOptions } from '../../src/server'
import type { AuthDeps } from '../../src/server/auth/service'
import type { Database } from '../../src/server/database'
import { signInitData, TEST_BOT_TOKEN } from './telegram'

/** KDF cost at the accepted floor, so fixtures stay cheap but valid. */
export const FLOOR = { memoryKiB: 19456, iterations: 2, parallelism: 1 }
export const enc = (text: string) => new TextEncoder().encode(text)
export type Json = Record<string, any>

/**
 * A real app instance plus a legitimate client and an attacker's tools, all against one database.
 * Used by the account-takeover, recovery and import suites.
 */
export function createHarness(db: Database, options: AppOptions = {}) {
  const deps: AuthDeps = { db, botToken: TEST_BOT_TOKEN, maxAgeSeconds: 300, sessionTtlSeconds: 3600, secureCookies: true }
  const app = createApp(deps, { rateLimits: false, ...options })

  async function call(method: string, path: string, opts: { cookie?: string; body?: unknown; headers?: Record<string, string> } = {}) {
    const hasBody = opts.body !== undefined
    return app.handle(
      new Request(`http://localhost${path}`, {
        method,
        headers: {
          ...(hasBody ? { 'content-type': 'application/json' } : {}),
          ...(opts.cookie ? { cookie: opts.cookie } : {}),
          ...opts.headers,
        },
        body: hasBody ? JSON.stringify(opts.body) : undefined,
      }),
    )
  }

  /** A new session for a Telegram user: calling twice gives two independent valid sessions. */
  async function login(telegramId: number): Promise<string> {
    const res = await call('POST', '/api/auth/telegram', {
      body: { initData: signInitData({ user: { id: telegramId }, extra: { query_id: crypto.randomUUID() } }) },
    })
    expect(res.status).toBe(200)
    return res.headers.get('set-cookie')!.split(';')[0]!
  }

  /** What a legitimate client holds after unlocking: the DEK, the signing key and the public key. */
  async function legitimateClient(password = 'correct horse battery staple') {
    const vaultId = crypto.randomUUID()
    const { wrappedKey, key } = await createVault(password, vaultId, { kdfParams: FLOOR })
    const generated = await generateWriteKey()
    const sealedWriteKey = await sealWriteKey(key, vaultId, generated)
    const { signingKey } = await openWriteKey(key, vaultId, sealedWriteKey)
    return { vaultId, wrappedKey, key, password, signingKey, writeKey: toBase64Url(generated.spki), sealedWriteKey }
  }
  type Client = Awaited<ReturnType<typeof legitimateClient>>

  async function challenge(cookie: string): Promise<string> {
    const res = await call('POST', '/api/vault/challenges', { cookie })
    expect(res.status).toBe(200)
    return ((await res.json()) as Json).challenge
  }

  /** Signed headers for one write, exactly as the real client builds them. */
  async function proof(cookie: string, c: Pick<Client, 'vaultId' | 'signingKey'>, fields: Omit<WriteFields, 'vaultId' | 'challenge'>, signer = c.signingKey) {
    const ch = await challenge(cookie)
    const signature = await signWrite(signer, { ...fields, vaultId: c.vaultId, challenge: ch })
    return { 'x-kitty-challenge': ch, 'x-kitty-signature': signature }
  }

  async function createProtectedVault(cookie: string, password?: string) {
    const c = await legitimateClient(password)
    const res = await call('POST', '/api/vault', {
      cookie,
      body: { id: c.vaultId, wrappedKey: c.wrappedKey, writeKey: c.writeKey, sealedWriteKey: c.sealedWriteKey },
    })
    expect(res.status).toBe(201)
    return c
  }

  async function sealedEntry(c: Client, text = 'secret') {
    const id = crypto.randomUUID()
    return { id, envelope: await encryptRecord(c.key, { vaultId: c.vaultId, recordId: id }, enc(text)) }
  }

  async function signedCreate(cookie: string, c: Client, text = 'secret') {
    const { id, envelope } = await sealedEntry(c, text)
    const headers = await proof(cookie, c, { op: 'create-entry', recordId: id, expectedRevision: 0, payload: envelope })
    const res = await call('POST', '/api/vault/entries', { cookie, body: { id, envelope }, headers })
    expect(res.status).toBe(201)
    return { id, envelope }
  }

  return { app, deps, call, login, legitimateClient, challenge, proof, createProtectedVault, sealedEntry, signedCreate }
}
