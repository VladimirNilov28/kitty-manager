import { describe, expect, test } from 'bun:test'
import { CryptoError, MAX_PASSWORD_LENGTH, generatePassword, generateNonce, generateSalt, randomBytes } from '../../src/crypto'
import { randomInt } from '../../src/crypto/password'

describe('random bytes', () => {
  test('lengths, chunking beyond 64 KiB, and argument validation', () => {
    expect(randomBytes(0).length).toBe(0)
    expect(randomBytes(32).length).toBe(32)
    expect(randomBytes(200_000).length).toBe(200_000)
    expect(generateSalt().length).toBe(16)
    expect(generateNonce().length).toBe(12)
    for (const n of [-1, 1.5, NaN, Infinity]) expect(() => randomBytes(n)).toThrow(CryptoError)
  })

  test('outputs differ and are not all zero', () => {
    const a = randomBytes(32)
    const b = randomBytes(32)
    expect(a).not.toEqual(b)
    expect(a.some((x) => x !== 0)).toBe(true)
    // all chunks of a large request are filled
    const big = randomBytes(131_072)
    expect(big.subarray(131_072 - 64).some((x) => x !== 0)).toBe(true)
  })

  test('20,000 nonces are all distinct', () => {
    const seen = new Set<string>()
    for (let i = 0; i < 20_000; i++) seen.add(Buffer.from(generateNonce()).toString('hex'))
    expect(seen.size).toBe(20_000)
  })
})

describe('randomInt (rejection sampling)', () => {
  test('rejects draws in the biased tail', () => {
    // 2^32 mod 3 = 1, so only 0xFFFFFFFF lies above the largest multiple of 3.
    const draws = [0xffffffff, 0xffffffff, 7]
    let used = 0
    const value = randomInt(3, () => draws[used++]!)
    expect(used).toBe(3)
    expect(value).toBe(7 % 3)
  })

  test('accepts the last unbiased value and rejects the first biased one', () => {
    const max = 10
    const limit = Math.floor(2 ** 32 / max) * max // 4294967290
    expect(randomInt(max, () => limit - 1)).toBe((limit - 1) % max)
    let calls = 0
    randomInt(max, () => (calls++ === 0 ? limit : 5))
    expect(calls).toBe(2)
  })

  test('boundaries and invalid arguments', () => {
    expect(randomInt(1)).toBe(0)
    expect(randomInt(2 ** 32, () => 123456789)).toBe(123456789)
    for (const max of [0, -1, 1.5, NaN, 2 ** 32 + 1]) expect(() => randomInt(max)).toThrow(CryptoError)
  })

  test('is statistically uniform for a non-power-of-two range', () => {
    const n = 60_000
    const counts = [0, 0, 0]
    for (let i = 0; i < n; i++) counts[randomInt(3)]!++
    const sigma = Math.sqrt(n * (1 / 3) * (2 / 3))
    for (const c of counts) expect(Math.abs(c - n / 3)).toBeLessThan(5 * sigma)
  })
})

describe('generatePassword', () => {
  const classes = {
    lower: /[a-z]/,
    upper: /[A-Z]/,
    digit: /[0-9]/,
    symbol: /[!@#$%^&*()\-_=+[\]{};:,.<>/?]/,
  }

  test('default: 20 characters with every class present', () => {
    for (let i = 0; i < 300; i++) {
      const pw = generatePassword()
      expect(pw.length).toBe(20)
      for (const re of Object.values(classes)) expect(pw).toMatch(re)
    }
  })

  test('length bounds', () => {
    expect(generatePassword({ length: 8 }).length).toBe(8)
    expect(generatePassword({ length: MAX_PASSWORD_LENGTH }).length).toBe(MAX_PASSWORD_LENGTH)
    for (const length of [7, 129, 0, -1, 12.5, NaN]) {
      expect(() => generatePassword({ length })).toThrow(CryptoError)
    }
  })

  test('only enabled classes are used, and each enabled class appears', () => {
    for (let i = 0; i < 200; i++) {
      const pw = generatePassword({ length: 8, symbols: false, uppercase: false })
      expect(pw).toMatch(classes.lower)
      expect(pw).toMatch(classes.digit)
      expect(pw).not.toMatch(classes.upper)
      expect(pw).not.toMatch(classes.symbol)
    }
    expect(generatePassword({ lowercase: false, uppercase: false, symbols: false })).toMatch(/^[0-9]{20}$/)
    expect(() =>
      generatePassword({ lowercase: false, uppercase: false, digits: false, symbols: false }),
    ).toThrow(CryptoError)
  })

  test('excludeAmbiguous removes look-alike characters', () => {
    for (let i = 0; i < 300; i++) {
      expect(generatePassword({ length: 64, excludeAmbiguous: true })).not.toMatch(/[0O1lI|]/)
    }
  })

  test('characters are uniformly distributed (no modulo bias)', () => {
    // 10 symbols, 256k draws: each digit expected 25.6k times.
    const counts = new Array<number>(10).fill(0)
    for (let i = 0; i < 2000; i++) {
      for (const ch of generatePassword({ length: 128, lowercase: false, uppercase: false, symbols: false })) {
        counts[Number(ch)]!++
      }
    }
    const total = counts.reduce((a, b) => a + b, 0)
    const sigma = Math.sqrt(total * 0.1 * 0.9)
    for (const c of counts) expect(Math.abs(c - total / 10)).toBeLessThan(5 * sigma)
  })

  test('consecutive passwords differ', () => {
    const seen = new Set(Array.from({ length: 1000 }, () => generatePassword()))
    expect(seen.size).toBe(1000)
  })

  test('positions are shuffled: the first character is not systematically a lowercase letter', () => {
    let firstIsLower = 0
    for (let i = 0; i < 4000; i++) if (/[a-z]/.test(generatePassword({ length: 8 })[0]!)) firstIsLower++
    // Lowercase is 26 of 88 characters (~29.5%); an unshuffled layout would give ~100% or ~0%.
    expect(firstIsLower / 4000).toBeGreaterThan(0.25)
    expect(firstIsLower / 4000).toBeLessThan(0.35)
  })
})
