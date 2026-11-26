import { beforeAll, describe, expect, test } from 'bun:test'
import { CryptoClient, CryptoClientError, type WorkerLike } from '../../src/client/services/crypto-client'
import { encodeRecoveryKey, generateRecoverySecret } from '../../src/crypto'
import { toBase64Url } from '../../src/crypto/encoding'
import type { WorkerRequest, WorkerResponse } from '../../src/client/workers/protocol'

// ---- A controllable fake worker (the lifecycle rules live in CryptoClient) ----

class FakeWorker implements WorkerLike {
  sent: WorkerRequest[] = []
  terminated = false
  throwOnPost = false
  onmessage: WorkerLike['onmessage'] = null
  onerror: WorkerLike['onerror'] = null
  onmessageerror: WorkerLike['onmessageerror'] = null
  postMessage(message: WorkerRequest) {
    if (this.throwOnPost) throw new Error('DataCloneError')
    this.sent.push(message)
  }
  terminate() {
    this.terminated = true
  }
  reply(response: WorkerResponse) {
    this.onmessage?.({ data: response })
  }
}

function setup() {
  const workers: FakeWorker[] = []
  const client = new CryptoClient(() => {
    const w = new FakeWorker()
    workers.push(w)
    return w
  })
  return { client, workers }
}

const settled = (p: Promise<unknown>) =>
  p.then(
    () => 'resolved',
    (e: unknown) => (e instanceof CryptoClientError ? e.code : 'other'),
  )

describe('CryptoClient lifecycle', () => {
  test('matches responses to requests by id', async () => {
    const { client, workers } = setup()
    const a = client.call('lock', {})
    const b = client.call('lock', {})
    const w = workers[0]!
    w.reply({ id: w.sent[1]!.id, ok: true, result: { n: 2 } })
    w.reply({ id: w.sent[0]!.id, ok: true, result: { n: 1 } })
    expect(await a).toEqual({ n: 1 } as never)
    expect(await b).toEqual({ n: 2 } as never)
  })

  test('maps worker failure codes to CryptoClientError', async () => {
    const { client, workers } = setup()
    const p = client.call('unlock', { password: 'x', vaultId: 'v', wrappedKey: 'w', writeKey: 'k', sealedWriteKey: 's' })
    workers[0]!.reply({ id: workers[0]!.sent[0]!.id, ok: false, code: 'wrong_password' })
    expect(await settled(p)).toBe('wrong_password')
  })

  test('reset() cancels pending calls, terminates the worker and bumps the epoch', async () => {
    const { client, workers } = setup()
    const before = client.epoch
    const p = client.call('unlock', { password: 'x', vaultId: 'v', wrappedKey: 'w', writeKey: 'k', sealedWriteKey: 's' })
    client.reset()
    expect(await settled(p)).toBe('cancelled')
    expect(workers[0]!.terminated).toBe(true)
    expect(client.epoch).toBe(before + 1)
  })

  test('a late response from a terminated worker is ignored', async () => {
    const { client, workers } = setup()
    const stale = client.call('lock', {})
    const old = workers[0]!
    const staleId = old.sent[0]!.id
    client.reset()
    await settled(stale)
    const fresh = client.call('lock', {}) // new worker, ids may overlap
    expect(workers).toHaveLength(2)
    old.reply({ id: staleId, ok: true, result: { leaked: true } }) // must go nowhere
    let state = 'pending'
    void settled(fresh).then((s) => (state = s))
    await Promise.resolve()
    expect(state).toBe('pending')
    workers[1]!.reply({ id: workers[1]!.sent[0]!.id, ok: true, result: {} })
    expect(await settled(fresh)).toBe('resolved')
  })

  test('a worker crash rejects pending calls and a new worker is created on demand', async () => {
    const { client, workers } = setup()
    const before = client.epoch
    const p = client.call('lock', {})
    workers[0]!.onerror?.({})
    expect(await settled(p)).toBe('worker_failed')
    expect(client.epoch).toBe(before + 1)
    void client.call('lock', {}).catch(() => {})
    expect(workers).toHaveLength(2)
  })

  test('a request that cannot be posted rejects instead of hanging', async () => {
    const { client, workers } = setup()
    void client.call('lock', {}).catch(() => {})
    workers[0]!.throwOnPost = true
    const p = client.call('lock', {})
    expect(await Promise.race([settled(p), new Promise((r) => setTimeout(() => r('hung'), 200))])).toBe('worker_failed')
  })

  test('unknown ids are ignored', () => {
    const { client, workers } = setup()
    void client.call('lock', {}).catch(() => {})
    expect(() => workers[0]!.reply({ id: 9999, ok: true, result: {} })).not.toThrow()
  })
})

// ---- The real worker module, driven through its message handler (real Argon2id/AES-GCM) ----

const newRecoveryKey = async (): Promise<string> => encodeRecoveryKey(generateRecoverySecret())

describe('crypto worker (real handlers)', () => {
  const responses: WorkerResponse[] = []
  let handler: (event: { data: WorkerRequest }) => void
  let nextId = 1

  beforeAll(async () => {
    const scope = globalThis as unknown as { postMessage: (m: WorkerResponse) => void; onmessage: typeof handler }
    scope.postMessage = (message) => void responses.push(message)
    await import('../../src/client/workers/crypto.worker')
    handler = scope.onmessage
  })

  async function call<K extends WorkerRequest['type']>(type: K, params: Extract<WorkerRequest, { type: K }>['params']) {
    const id = nextId++
    handler({ data: { id, type, params } as WorkerRequest })
    for (let tries = 0; tries < 400; tries++) {
      const found = responses.find((r) => r.id === id)
      if (found) return found
      await new Promise((r) => setTimeout(r, 10))
    }
    throw new Error('worker did not answer')
  }

  const record = { title: 'T', username: 'u', password: 'secret-pw', url: '', notes: '' }
  const vaultId = crypto.randomUUID()
  let wrappedKey = ''
  let serverKey = { writeKey: '', sealedWriteKey: '' }

  test('create, encrypt, decrypt', async () => {
    const created = await call('create', { password: 'correct horse battery', vaultId })
    expect(created.ok).toBe(true)
    const result = (created as { result: { wrappedKey: string; writeKey: string; sealedWriteKey: string } }).result
    wrappedKey = result.wrappedKey
    serverKey = { writeKey: result.writeKey, sealedWriteKey: result.sealedWriteKey }
    const recordId = crypto.randomUUID()
    const enc = await call('encrypt', { vaultId, recordId, record })
    expect(enc.ok).toBe(true)
    const envelope = (enc as { result: { envelope: string } }).result.envelope
    expect(envelope).not.toContain('secret-pw')
    const dec = await call('decrypt', { vaultId, items: [{ id: recordId, envelope }, { id: crypto.randomUUID(), envelope }] })
    const items = (dec as { result: { items: { ok: boolean; record?: unknown }[] } }).result.items
    expect(items[0]).toMatchObject({ ok: true, record })
    expect(items[1]!.ok).toBe(false) // same ciphertext under another record id: bound by AAD
  })

  test('after lock nothing can be encrypted or decrypted', async () => {
    await call('lock', {})
    const enc = await call('encrypt', { vaultId, recordId: crypto.randomUUID(), record })
    expect(enc).toMatchObject({ ok: false, code: 'locked' })
    const dec = await call('decrypt', { vaultId, items: [] })
    expect(dec).toMatchObject({ ok: false, code: 'locked' })
  })

  test('wrong password is reported without detail; the right one unlocks', async () => {
    const bad = await call('unlock', { password: 'wrong wrong wrong', vaultId, wrappedKey, ...serverKey })
    expect(bad).toEqual({ id: bad.id, ok: false, code: 'wrong_password' })
    expect(JSON.stringify(bad)).not.toContain('wrong wrong')
    const good = await call('unlock', { password: 'correct horse battery', vaultId, wrappedKey, ...serverKey })
    expect(good.ok).toBe(true)
  })

  test('a key unlocked for one vault is refused for another vault id', async () => {
    const enc = await call('encrypt', { vaultId: crypto.randomUUID(), recordId: crypto.randomUUID(), record })
    expect(enc).toMatchObject({ ok: false, code: 'locked' })
  })

  test('a failed unlock clears the previously unlocked key', async () => {
    await call('unlock', { password: 'wrong wrong wrong', vaultId, wrappedKey, ...serverKey })
    const enc = await call('encrypt', { vaultId, recordId: crypto.randomUUID(), record })
    expect(enc).toMatchObject({ ok: false, code: 'locked' })
  })

  test('password rotation re-wraps the same key', async () => {
    const rotated = await call('rotate', { currentPassword: 'correct horse battery', newPassword: 'a different long passphrase', vaultId, wrappedKey })
    expect(rotated.ok).toBe(true)
    const next = (rotated as { result: { wrappedKey: string } }).result.wrappedKey
    expect(next).not.toBe(wrappedKey)
    expect((await call('unlock', { password: 'a different long passphrase', vaultId, wrappedKey: next, ...serverKey })).ok).toBe(true)
    expect((await call('unlock', { password: 'correct horse battery', vaultId, wrappedKey: next, ...serverKey })).ok).toBe(false)
  })

  test('recovery: setup needs the master password; the key restores DEK and write authority under a new password', async () => {
    const unlocked = await call('unlock', { password: 'correct horse battery', vaultId, wrappedKey, ...serverKey })
    expect(unlocked).toMatchObject({ ok: true, result: { writeKeyState: 'ready' } })
    expect(await call('recoverySetup', { password: 'not the password', vaultId, wrappedKey })).toMatchObject({ ok: false, code: 'wrong_password' })
    const setup = await call('recoverySetup', { password: 'correct horse battery', vaultId, wrappedKey })
    const { recoveryKey, envelope } = (setup as { result: { recoveryKey: string; envelope: string } }).result
    expect(recoveryKey).toMatch(/^KRK1(-[A-Z2-7]{4}){14}$/)
    expect(JSON.stringify(envelope)).not.toContain(recoveryKey)

    // A device with nothing but the session and the recovery key.
    await call('lock', {})
    const recoverParams = { newPassword: 'brand new long passphrase', vaultId, envelope, ...serverKey }
    const wrong = await call('recover', { recoveryKey: await newRecoveryKey(), ...recoverParams })
    expect(wrong).toMatchObject({ ok: false, code: 'wrong_recovery_key' })
    const typo = recoveryKey.slice(0, -1) + (recoveryKey.endsWith('A') ? 'B' : 'A')
    expect(await call('recover', { recoveryKey: typo, ...recoverParams })).toMatchObject({ ok: false, code: 'recovery_typo' })
    expect(await call('recover', { recoveryKey: 'hello', ...recoverParams })).toMatchObject({ ok: false, code: 'invalid_recovery_key' })
    expect(await call('encrypt', { vaultId, recordId: crypto.randomUUID(), record })).toMatchObject({ ok: false, code: 'locked' }) // failures leave it locked
    expect(await call('recover', { recoveryKey, ...recoverParams, sealedWriteKey: serverKey.sealedWriteKey.slice(0, -2) + 'AA' })).toMatchObject({ ok: false, code: 'invalid_vault' })
    expect(await call('encrypt', { vaultId, recordId: crypto.randomUUID(), record })).toMatchObject({ ok: false, code: 'locked' })

    const done = await call('recover', { recoveryKey: recoveryKey.toLowerCase(), ...recoverParams })
    expect(done.ok).toBe(true)
    const newWrapped = (done as { result: { wrappedKey: string } }).result.wrappedKey
    // The worker is unlocked and holds the recovered write key: it can sign the wrapped-key replacement.
    const sig = await call('sign', { op: 'replace-wrapped-key', vaultId, recordId: '', expectedRevision: 1, payload: newWrapped, challenge: toBase64Url(new Uint8Array(32)) })
    expect(sig.ok).toBe(true)
    expect((await call('encrypt', { vaultId, recordId: crypto.randomUUID(), record })).ok).toBe(true)
    // Same DEK: the old ciphertext still decrypts after a normal unlock with the NEW password.
    expect((await call('unlock', { password: 'brand new long passphrase', vaultId, wrappedKey: newWrapped, ...serverKey })).ok).toBe(true)
    expect((await call('unlock', { password: 'correct horse battery', vaultId, wrappedKey: newWrapped, ...serverKey })).ok).toBe(false)
    wrappedKey = newWrapped
  })

  test('backup: needs an unlocked vault; wrong passwords and junk files are told apart; round trip', async () => {
    const payload = new TextEncoder().encode('{"synthetic":"payload secret-bk"}')
    expect(await call('backupSeal', { password: 'backup passphrase', payload })).toMatchObject({ ok: false, code: 'locked' })
    expect(await call('backupOpen', { password: 'backup passphrase', file: new Uint8Array(100) })).toMatchObject({ ok: false, code: 'locked' })
    expect((await call('unlock', { password: 'brand new long passphrase', vaultId, wrappedKey, ...serverKey })).ok).toBe(true)

    const sealed = await call('backupSeal', { password: 'backup passphrase', payload })
    const file = (sealed as { result: { file: Uint8Array } }).result.file
    expect(new TextDecoder('latin1').decode(file)).not.toContain('secret-bk')
    expect(await call('backupOpen', { password: 'another passphrase', file })).toMatchObject({ ok: false, code: 'wrong_backup_password' })
    expect(await call('backupOpen', { password: 'backup passphrase', file: new Uint8Array(200) })).toMatchObject({ ok: false, code: 'invalid_backup' })
    const tampered = file.slice()
    tampered[tampered.length - 1] = tampered[tampered.length - 1]! ^ 1
    expect(await call('backupOpen', { password: 'backup passphrase', file: tampered })).toMatchObject({ ok: false, code: 'wrong_backup_password' })
    const opened = await call('backupOpen', { password: 'backup passphrase', file })
    expect(new TextDecoder().decode((opened as { result: { payload: Uint8Array } }).result.payload)).toBe('{"synthetic":"payload secret-bk"}')
    // the password never comes back in an error
    expect(JSON.stringify(responses.filter((r) => !r.ok))).not.toContain('backup passphrase')
  })

  test('a lock that arrives while an unlock is still deriving wins: the late result is never installed', async () => {
    await call('lock', {})
    const slowUnlock = call('unlock', { password: 'brand new long passphrase', vaultId, wrappedKey, ...serverKey })
    const lock = call('lock', {}) // arrives while Argon2id is running
    expect((await lock).ok).toBe(true)
    expect(await slowUnlock).toMatchObject({ ok: false, code: 'locked' })
    expect(await call('encrypt', { vaultId, recordId: crypto.randomUUID(), record })).toMatchObject({ ok: false, code: 'locked' })
    expect(await call('sign', { op: 'create-entry', vaultId, recordId: '', expectedRevision: 0, payload: 'x', challenge: 'c' })).toMatchObject({ ok: false, code: 'locked' })
    // and a normal unlock afterwards still works
    expect((await call('unlock', { password: 'brand new long passphrase', vaultId, wrappedKey, ...serverKey })).ok).toBe(true)
  })

  test('responses never echo secrets', () => {
    const everything = JSON.stringify(responses.filter((r) => !r.ok))
    for (const secret of ['secret-pw', 'correct horse', 'wrong wrong', 'different long', 'brand new long', 'backup passphrase', 'KRK1']) expect(everything).not.toContain(secret)
  })
})
