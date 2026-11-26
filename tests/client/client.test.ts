import { describe, expect, test } from 'bun:test'
import { checkCapabilities } from '../../src/client/features/auth/capabilities'
import { estimateStrength, MIN_MASTER_PASSWORD_LENGTH } from '../../src/client/features/auth/strength'
import { decodeRecord, emptyRecord, encodeRecord, RECORD_LIMITS, recordsEqual, validateRecord } from '../../src/client/features/entries/record'
import { avatarTone, filterAndSort, initials, matchesQuery } from '../../src/client/features/entries/search'
import { displayHost, isOpenable, normalizeUrl } from '../../src/client/features/entries/url'
import { AUTO_LOCK_MINUTES, DEFAULT_AUTO_LOCK_MINUTES, parsePrefs } from '../../src/client/features/settings/prefs-model'
import { InactivityTimer, type Clock } from '../../src/client/features/vault/autolock'

describe('record codec', () => {
  const sample = { title: 'T', username: 'u', password: 'p', url: 'https://x.test/', notes: 'n\nline' }

  test('round trips every field', () => {
    expect(decodeRecord(encodeRecord(sample))).toEqual(sample)
  })

  test('rejects anything that is not a strict version-1 record', () => {
    const enc = (v: unknown) => new TextEncoder().encode(JSON.stringify(v))
    expect(decodeRecord(enc({ ...sample, v: 2 }))).toBeNull()
    expect(decodeRecord(enc({ v: 1, ...sample, title: 5 }))).toBeNull()
    expect(decodeRecord(enc({ v: 1, title: 'only title' }))).toBeNull()
    expect(decodeRecord(enc({ v: 1, ...sample, notes: 'x'.repeat(RECORD_LIMITS.notes + 1) }))).toBeNull()
    expect(decodeRecord(enc([1, 2]))).toBeNull()
    expect(decodeRecord(new TextEncoder().encode('not json'))).toBeNull()
    expect(decodeRecord(new Uint8Array([0xff, 0xfe, 0xfd]))).toBeNull()
  })

  test('drops unknown fields instead of carrying them along', () => {
    const decoded = decodeRecord(new TextEncoder().encode(JSON.stringify({ v: 1, ...sample, extra: 'x' })))
    expect(decoded).toEqual(sample)
  })

  test('validation: title required, limits enforced', () => {
    expect(validateRecord(emptyRecord()).title).toBeDefined()
    expect(validateRecord({ ...sample, title: '   ' }).title).toBeDefined()
    expect(validateRecord(sample)).toEqual({})
    expect(validateRecord({ ...sample, password: 'x'.repeat(RECORD_LIMITS.password + 1) }).password).toBeDefined()
  })

  test('recordsEqual compares every field', () => {
    expect(recordsEqual(sample, { ...sample })).toBe(true)
    for (const key of Object.keys(sample) as (keyof typeof sample)[]) expect(recordsEqual(sample, { ...sample, [key]: 'changed' })).toBe(false)
  })
})

describe('website URLs', () => {
  test('accepts http(s) and adds https to bare hosts', () => {
    expect(normalizeUrl('https://example.com/a?b=1')).toEqual({ ok: true, url: 'https://example.com/a?b=1' })
    expect(normalizeUrl('http://example.com')).toEqual({ ok: true, url: 'http://example.com/' })
    expect(normalizeUrl('example.com/login')).toEqual({ ok: true, url: 'https://example.com/login' })
    expect(normalizeUrl('localhost:3000')).toEqual({ ok: true, url: 'https://localhost:3000/' })
    expect(normalizeUrl('  ')).toEqual({ ok: true, url: '' })
  })

  test('rejects dangerous or unsupported schemes', () => {
    for (const bad of ['javascript:alert(1)', 'JaVaScRiPt:alert(1)', 'data:text/html,<script>1</script>', 'file:///etc/passwd', 'intent://x#Intent;end', 'tg://resolve?domain=x', 'ftp://example.com', 'vbscript:x', 'blob:https://x/1']) {
      expect(normalizeUrl(bad).ok, bad).toBe(false)
      expect(isOpenable(bad), bad).toBe(false)
    }
  })

  test('rejects embedded credentials and malformed addresses', () => {
    expect(normalizeUrl('https://user:pass@example.com').ok).toBe(false)
    expect(normalizeUrl('https://').ok).toBe(false)
    expect(normalizeUrl('http://exa mple.com').ok).toBe(false)
  })

  test('display host', () => {
    expect(displayHost('https://www.example.com/path')).toBe('example.com')
    expect(displayHost('javascript:alert(1)')).toBeNull()
    expect(displayHost('')).toBeNull()
  })
})

describe('local search', () => {
  const rec = (title: string, extra: Partial<ReturnType<typeof emptyRecord>> = {}) => ({ ...emptyRecord(), title, ...extra })

  test('matches title, username, url and notes case-insensitively, but never the password', () => {
    const r = rec('GitHub', { username: 'Octo', url: 'https://github.com', notes: 'Work', password: 'hunter2-secret' })
    for (const q of ['github', 'OCTO', 'github.com', 'work', '  git  ', '']) expect(matchesQuery(r, q), q).toBe(true)
    expect(matchesQuery(r, 'hunter2')).toBe(false)
  })

  test('sorts by title; undecryptable records go last and never match a query', () => {
    const items = [
      { id: 'c', data: null },
      { id: 'b', data: rec('banana') },
      { id: 'a', data: rec('Apple') },
    ]
    expect(filterAndSort(items, '').map((i) => i.id)).toEqual(['a', 'b', 'c'])
    expect(filterAndSort(items, 'an').map((i) => i.id)).toEqual(['b'])
  })

  test('initials and avatar tone are deterministic', () => {
    expect(initials('GitHub')).toBe('GI')
    expect(initials('my bank')).toBe('MB')
    expect(initials('   ')).toBe('?')
    expect(initials('éa')).toBe('ÉA')
    expect(avatarTone('Mail')).toBe(avatarTone('mail'))
    expect(avatarTone('x')).toBeGreaterThanOrEqual(0)
    expect(avatarTone('x')).toBeLessThan(5)
  })
})

describe('master password guidance', () => {
  test('empty, short and common passwords are not rated strong', () => {
    expect(estimateStrength('').percent).toBe(0)
    expect(estimateStrength('password').level).toBe(0)
    expect(estimateStrength('aaaaaaaaaaaaaaaa').level).toBeLessThanOrEqual(1)
    expect(estimateStrength('Abc12').hint).toContain(String(MIN_MASTER_PASSWORD_LENGTH))
  })

  test('long passphrases rate higher than short mixed passwords', () => {
    expect(estimateStrength('correct horse battery staple').level).toBeGreaterThan(estimateStrength('Tr0ub4d!').level)
    expect(estimateStrength('correct horse battery staple').level).toBeGreaterThanOrEqual(3)
  })

  test('is monotonic in length for the same character set', () => {
    let previous = -1
    for (let n = 1; n <= 30; n++) {
      const { percent } = estimateStrength('kT3vmQx9LpW2zYb7NcRf4HgJd6sAe5'.slice(0, n))
      expect(percent).toBeGreaterThanOrEqual(previous)
      previous = percent
    }
  })
})

describe('preferences', () => {
  test('defaults for missing, corrupt or hostile storage', () => {
    for (const raw of [null, '', 'not json', 'null', '[]', '{"theme":"neon","autoLockMinutes":-5,"lockOnBackground":"yes"}']) {
      expect(parsePrefs(raw), String(raw)).toEqual({ theme: 'telegram', autoLockMinutes: DEFAULT_AUTO_LOCK_MINUTES, lockOnBackground: true })
    }
  })

  test('the default auto-lock is one minute, and an old stored default of five is migrated', () => {
    expect(DEFAULT_AUTO_LOCK_MINUTES).toBe(1)
    expect(parsePrefs('{"theme":"dark","autoLockMinutes":5,"lockOnBackground":true}').autoLockMinutes).toBe(1) // unversioned
    expect(parsePrefs('{"v":2,"theme":"dark","autoLockMinutes":5,"lockOnBackground":true}').autoLockMinutes).toBe(5) // deliberate
    expect(parsePrefs('{"theme":"dark","autoLockMinutes":15,"lockOnBackground":true}').autoLockMinutes).toBe(15)
  })

  test('keeps valid values', () => {
    expect(parsePrefs('{"theme":"dark","autoLockMinutes":15,"lockOnBackground":false}')).toEqual({ theme: 'dark', autoLockMinutes: 15, lockOnBackground: false })
    expect(AUTO_LOCK_MINUTES).toContain(DEFAULT_AUTO_LOCK_MINUTES)
  })
})

describe('capability check', () => {
  const full = { isSecureContext: true, crypto: { subtle: {}, getRandomValues() {}, randomUUID() {} }, Worker: class {}, WebAssembly: {} }
  test('passes in a complete environment', () => {
    expect(checkCapabilities(full)).toEqual({ ok: true, missing: [] })
  })
  test('names every missing capability', () => {
    const report = checkCapabilities({ isSecureContext: false, crypto: {}, Worker: undefined, WebAssembly: undefined })
    expect(report.ok).toBe(false)
    expect(report.missing).toEqual(['a secure (HTTPS) connection', 'the Web Crypto API', 'secure random number generation', 'Web Workers', 'WebAssembly'])
  })
})

describe('inactivity timer', () => {
  function fakeClock() {
    let now = 0
    let next = 1
    const timers = new Map<number, { at: number; fn: () => void }>()
    const clock: Clock = {
      now: () => now,
      setTimeout: (fn, ms) => {
        timers.set(next, { at: now + ms, fn })
        return next++
      },
      clearTimeout: (h) => void timers.delete(h as number),
    }
    const advance = (ms: number) => {
      const target = now + ms
      for (;;) {
        const due = [...timers.entries()].filter(([, t]) => t.at <= target).sort((a, b) => a[1].at - b[1].at)[0]
        if (!due) break
        now = due[1].at
        timers.delete(due[0])
        due[1].fn()
      }
      now = target
    }
    const jump = (ms: number) => void (now += ms) // time passes without timers firing (frozen background tab)
    return { clock, advance, jump, timers }
  }

  test('fires after the timeout and stops', () => {
    const { clock, advance } = fakeClock()
    let locks = 0
    const timer = new InactivityTimer(() => 300_000, () => locks++, clock)
    timer.start()
    advance(299_999)
    expect(locks).toBe(0)
    advance(1)
    expect(locks).toBe(1)
    expect(timer.running).toBe(false)
    advance(1_000_000)
    expect(locks).toBe(1)
  })

  test('activity postpones the deadline without piling up timers', () => {
    const { clock, advance, timers } = fakeClock()
    let locks = 0
    const timer = new InactivityTimer(() => 1000, () => locks++, clock)
    timer.start()
    for (let n = 0; n < 50; n++) {
      advance(900)
      timer.poke()
    }
    expect(locks).toBe(0)
    expect(timers.size).toBe(1)
    advance(1000)
    expect(locks).toBe(1)
  })

  test('check() locks at once when the deadline passed while timers were frozen', () => {
    const { clock, jump } = fakeClock()
    let locks = 0
    const timer = new InactivityTimer(() => 1000, () => locks++, clock)
    timer.start()
    jump(5000)
    expect(locks).toBe(0)
    timer.check()
    expect(locks).toBe(1)
  })

  test('stop() cancels; poke() while stopped does nothing; timeout changes apply on the next poke', () => {
    const { clock, advance } = fakeClock()
    let locks = 0
    let timeout = 1000
    const timer = new InactivityTimer(() => timeout, () => locks++, clock)
    timer.start()
    timer.stop()
    timer.poke()
    advance(10_000)
    expect(locks).toBe(0)
    timeout = 100
    timer.start()
    advance(100)
    expect(locks).toBe(1)
  })
})
