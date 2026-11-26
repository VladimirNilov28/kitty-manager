import { describe, expect, test } from 'bun:test'
import {
  ENROLLMENT_PREFIX,
  EnrollmentStore,
  checkEnrollment,
  enrollmentKey,
  type Enrollment,
} from '../../src/client/features/biometrics/enrollment'
import { BiometricService, biometricLabel, redactTelegramSdkLogs, type TelegramBiometricManager } from '../../src/client/services/biometric'

const UUID_A = '11111111-1111-4111-8111-111111111111'
const UUID_B = '22222222-2222-4222-8222-222222222222'

const enrollment = (overrides: Partial<Enrollment> = {}): Enrollment => ({
  v: 1,
  state: 'active',
  telegramId: '1001',
  vaultId: UUID_A,
  deviceId: 'device-1',
  enrollmentId: UUID_B,
  envelope: 'A'.repeat(83),
  createdAt: '2026-11-26T00:00:00.000Z',
  ...overrides,
})

function memoryStorage(initial: Record<string, string> = {}) {
  const data = new Map(Object.entries(initial))
  return {
    data,
    getItem: (k: string) => data.get(k) ?? null,
    setItem: (k: string, v: string) => void data.set(k, v),
    removeItem: (k: string) => void data.delete(k),
  }
}

describe('enrollment records', () => {
  test('round trip, scoped by Telegram account', () => {
    const storage = memoryStorage()
    const store = new EnrollmentStore(storage)
    expect(store.save(enrollment())).toBe(true)
    expect(store.save(enrollment({ telegramId: '2002' }))).toBe(true)
    expect(store.load('1001')).toEqual(enrollment())
    expect(store.load('2002')?.telegramId).toBe('2002')
    expect(store.load('3003')).toBeNull()
    expect([...storage.data.keys()].sort()).toEqual([enrollmentKey('1001'), enrollmentKey('2002')])
    expect(enrollmentKey('1001').startsWith(ENROLLMENT_PREFIX)).toBe(true)
  })

  test("a record stored under another account's key is never honoured", () => {
    const storage = memoryStorage({ [enrollmentKey('1001')]: JSON.stringify(enrollment({ telegramId: '2002' })) })
    expect(new EnrollmentStore(storage).load('1001')).toBeNull()
  })

  test('malformed, oversized or tampered records are rejected', () => {
    const bad: unknown[] = [
      { ...enrollment(), v: 2 },
      { ...enrollment(), state: 'done' },
      { ...enrollment(), vaultId: 'not-a-uuid' },
      { ...enrollment(), enrollmentId: 5 },
      { ...enrollment(), envelope: 'has spaces!' },
      { ...enrollment(), deviceId: 'x'.repeat(257) },
      { ...enrollment(), telegramId: 'abc' },
      { ...enrollment(), createdAt: undefined },
      [1, 2],
      null,
    ]
    for (const record of bad) {
      const store = new EnrollmentStore(memoryStorage({ [enrollmentKey('1001')]: JSON.stringify(record) }))
      expect(store.load('1001')).toBeNull()
    }
    for (const raw of ['not json', '', 'x'.repeat(3000)]) {
      expect(new EnrollmentStore(memoryStorage({ [enrollmentKey('1001')]: raw })).load('1001')).toBeNull()
    }
    // Unknown fields are dropped, not carried along.
    const extra = new EnrollmentStore(memoryStorage({ [enrollmentKey('1001')]: JSON.stringify({ ...enrollment(), secret: 'x' }) })).load('1001')
    expect(extra).toEqual(enrollment())
  })

  test('only well-formed numeric Telegram ids are used as storage keys', () => {
    const store = new EnrollmentStore(memoryStorage())
    expect(store.load('../evil')).toBeNull()
    expect(store.load('')).toBeNull()
  })

  test('blocked or failing storage fails closed', () => {
    expect(new EnrollmentStore(null).available).toBe(false)
    expect(new EnrollmentStore(null).save(enrollment())).toBe(false)
    expect(new EnrollmentStore(null).load('1001')).toBeNull()
    const throwing = {
      getItem: () => {
        throw new Error('blocked')
      },
      setItem: () => {
        throw new Error('quota')
      },
      removeItem: () => {
        throw new Error('blocked')
      },
    }
    const store = new EnrollmentStore(throwing)
    expect(store.save(enrollment())).toBe(false)
    expect(store.load('1001')).toBeNull()
    expect(store.remove('1001')).toBe(false)
  })

  test('remove reports whether deletion was confirmed', () => {
    const storage = memoryStorage()
    const store = new EnrollmentStore(storage)
    store.save(enrollment())
    expect(store.remove('1001')).toBe(true)
    expect(storage.data.size).toBe(0)
    const sticky = { ...memoryStorage({ [enrollmentKey('1001')]: '{}' }), removeItem: () => {} }
    expect(new EnrollmentStore(sticky).remove('1001')).toBe(false)
  })

  test('context checks: account, vault, device, and unfinished enrollments', () => {
    const ctx = { telegramId: '1001', vaultId: UUID_A, deviceId: 'device-1' }
    expect(checkEnrollment(enrollment(), ctx)).toBeNull()
    expect(checkEnrollment(enrollment(), { ...ctx, telegramId: '2002' })).toBe('other_account')
    expect(checkEnrollment(enrollment(), { ...ctx, vaultId: UUID_B })).toBe('other_vault')
    expect(checkEnrollment(enrollment(), { ...ctx, deviceId: 'device-2' })).toBe('other_device')
    expect(checkEnrollment(enrollment({ state: 'pending' }), ctx)).toBe('pending')
  })
})

type Calls = string[]

function fakeManager(overrides: Partial<TelegramBiometricManager> = {}, calls: Calls = []): TelegramBiometricManager {
  const m: TelegramBiometricManager = {
    isInited: true,
    isBiometricAvailable: true,
    biometricType: 'face',
    isAccessRequested: true,
    isAccessGranted: true,
    isBiometricTokenSaved: true,
    deviceId: 'device-1',
    init(cb) {
      calls.push('init')
      cb?.()
      return m
    },
    requestAccess(_p, cb) {
      calls.push('requestAccess')
      cb?.(true)
      return m
    },
    authenticate(_p, cb) {
      calls.push('authenticate')
      cb?.(true, 'token-from-telegram')
      return m
    },
    updateBiometricToken(token, cb) {
      calls.push(`update:${token}`)
      cb?.(true)
      return m
    },
    openSettings() {
      calls.push('openSettings')
      return m
    },
    ...overrides,
  }
  return m
}

const service = (manager: TelegramBiometricManager | undefined, extra: Record<string, unknown> = {}, timeoutMs = 50) =>
  new BiometricService({ webApp: () => ({ BiometricManager: manager, isVersionAtLeast: () => true, ...extra }), timeoutMs })

describe('BiometricService (fake Telegram SDK)', () => {
  test('unsupported: no manager, or Bot API older than 7.2', async () => {
    expect(service(undefined).supported).toBe(false)
    expect(await service(undefined).init()).toBeNull()
    const old = new BiometricService({ webApp: () => ({ BiometricManager: fakeManager(), isVersionAtLeast: () => false }) })
    expect(old.supported).toBe(false)
    expect(await old.init()).toBeNull()
    expect(await old.authenticate('x')).toEqual({ ok: false, reason: 'unavailable' })
    expect(await old.updateToken('t')).toBe(false)
  })

  test('init returns a normalised snapshot', async () => {
    const snap = await service(fakeManager({ biometricType: 'iris' as never, deviceId: undefined as never })).init()
    expect(snap).toEqual({ available: true, type: 'unknown', accessRequested: true, accessGranted: true, tokenSaved: true, deviceId: '' })
  })

  test('an SDK that never answers init times out instead of hanging', async () => {
    const hung = fakeManager({ isInited: false, init: () => hung })
    expect(await service(hung, {}, 20).init()).toBeNull()
  })

  test('authenticate: success returns the token; refusal and empty token are distinguished', async () => {
    expect(await service(fakeManager()).authenticate('r')).toEqual({ ok: true, token: 'token-from-telegram' })
    expect(await service(fakeManager({ authenticate: (_p, cb) => (cb?.(false), undefined as never) })).authenticate('r')).toEqual({
      ok: false,
      reason: 'cancelled',
    })
    // Authenticated but Telegram holds no token: success without a secret must never unlock.
    expect(await service(fakeManager({ authenticate: (_p, cb) => (cb?.(true, ''), undefined as never) })).authenticate('r')).toEqual({
      ok: true,
      token: null,
    })
    expect(await service(fakeManager({ authenticate: (_p, cb) => (cb?.(true), undefined as never) })).authenticate('r')).toEqual({
      ok: true,
      token: null,
    })
  })

  test('a prompt that never completes times out', async () => {
    expect(await service(fakeManager({ authenticate: () => undefined as never }), {}, 20).authenticate('r')).toEqual({ ok: false, reason: 'timeout' })
  })

  test('SDK methods that throw (not inited, no access, ...) fail closed', async () => {
    const boom = () => {
      throw new Error('WebAppBiometricManagerAccessRequested')
    }
    const s = service(fakeManager({ authenticate: boom, updateBiometricToken: boom, requestAccess: boom, openSettings: boom }))
    expect((await s.authenticate('r')).ok).toBe(false) // never a token
    expect(await s.updateToken('t')).toBe(false)
    expect(await s.requestAccess('r')).toBe(false)
    expect(() => s.openSettings()).not.toThrow()
  })

  test("tokens are passed to Telegram verbatim and '' deletes", async () => {
    const calls: Calls = []
    const s = service(fakeManager({}, calls))
    await s.updateToken('abc')
    await s.updateToken('')
    expect(calls.filter((c) => c.startsWith('update:'))).toEqual(['update:abc', 'update:'])
  })
})

describe('biometric labels', () => {
  test('never more specific than what Telegram reports', () => {
    expect(biometricLabel('face', 'ios')).toBe('Face ID')
    expect(biometricLabel('finger', 'ios')).toBe('Touch ID')
    expect(biometricLabel('face', 'android')).toBe('Face unlock')
    expect(biometricLabel('finger', 'android')).toBe('Fingerprint')
    expect(biometricLabel('finger', 'tdesktop')).toBe('Fingerprint')
    expect(biometricLabel('unknown', 'ios')).toBe('Biometric unlock')
    expect(biometricLabel(null)).toBe('Biometric unlock')
  })
})

describe('SDK log redaction', () => {
  test("hides the biometric token in the Telegram SDK's own console lines and nothing else", () => {
    const lines: unknown[][] = []
    const fake = { log: (...args: unknown[]) => void lines.push(args) }
    redactTelegramSdkLogs(fake)
    redactTelegramSdkLogs(fake) // idempotent: not wrapped twice
    fake.log('[Telegram.WebView] > postEvent', 'web_app_biometry_update_token', { token: 'SECRET-TOKEN' })
    fake.log('[Telegram.WebView] < receiveEvent', 'biometry_auth_requested', { status: 'authorized', token: 'SECRET-TOKEN' })
    fake.log('[Telegram.WebView] > postEvent', 'web_app_biometry_update_token', '{"token":"SECRET-TOKEN"}')
    fake.log('[Telegram.WebView] > postEvent', 'web_app_ready', '')
    fake.log('app message', { token: 'not an sdk line' })
    expect(JSON.stringify(lines)).not.toContain('SECRET-TOKEN')
    expect(lines).toHaveLength(5)
    expect(lines[1]![2]).toEqual({ status: 'authorized', token: '[redacted]' })
    expect(lines[3]).toEqual(['[Telegram.WebView] > postEvent', 'web_app_ready', ''])
    expect(lines[4]).toEqual(['app message', { token: 'not an sdk line' }]) // untouched
  })
})
