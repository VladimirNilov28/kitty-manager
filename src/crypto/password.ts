import { CryptoError } from './errors'
import { randomUint32 } from './random'

const LOWER = 'abcdefghijklmnopqrstuvwxyz'
const UPPER = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ'
const DIGITS = '0123456789'
const SYMBOLS = '!@#$%^&*()-_=+[]{};:,.<>/?'
const AMBIGUOUS = new Set('0O1lI|')

export const MIN_PASSWORD_LENGTH = 8
export const MAX_PASSWORD_LENGTH = 128

export interface PasswordOptions {
  /** Default 20. */
  length?: number
  /** Character classes; all default to true. At least one must be enabled. */
  lowercase?: boolean
  uppercase?: boolean
  digits?: boolean
  symbols?: boolean
  /** Drop look-alike characters (0 O 1 l I |). Default false. */
  excludeAmbiguous?: boolean
}

/**
 * Uniform integer in [0, max) by rejection sampling: 32-bit draws at or above the largest
 * multiple of `max` are discarded, so there is no modulo bias.
 * `nextUint32` is injectable for testing only.
 */
export function randomInt(max: number, nextUint32: () => number = randomUint32): number {
  if (!Number.isSafeInteger(max) || max < 1 || max > 2 ** 32) {
    throw new CryptoError('invalid_argument', 'max must be an integer in [1, 2^32]')
  }
  const limit = Math.floor(2 ** 32 / max) * max
  for (;;) {
    const x = nextUint32()
    if (x < limit) return x % max
  }
}

/**
 * Generates a random password. Every enabled class contributes at least one character
 * (the positions are then shuffled with an unbiased Fisher-Yates), the rest are drawn
 * uniformly from the union of enabled classes.
 * `nextUint32` is injectable for testing only.
 */
export function generatePassword(options: PasswordOptions = {}, nextUint32?: () => number): string {
  const { length = 20, excludeAmbiguous = false } = options
  if (!Number.isSafeInteger(length) || length < MIN_PASSWORD_LENGTH || length > MAX_PASSWORD_LENGTH) {
    throw new CryptoError(
      'invalid_argument',
      `length must be an integer from ${MIN_PASSWORD_LENGTH} to ${MAX_PASSWORD_LENGTH}`,
    )
  }
  const enabled: string[] = []
  if (options.lowercase ?? true) enabled.push(LOWER)
  if (options.uppercase ?? true) enabled.push(UPPER)
  if (options.digits ?? true) enabled.push(DIGITS)
  if (options.symbols ?? true) enabled.push(SYMBOLS)
  const classes = enabled
    .map((chars) => [...chars].filter((c) => !(excludeAmbiguous && AMBIGUOUS.has(c))))
    .filter((chars) => chars.length > 0)
  if (classes.length === 0) {
    throw new CryptoError('invalid_argument', 'enable at least one character class')
  }

  const pool = classes.flat()
  const pick = (chars: string[]) => chars[randomInt(chars.length, nextUint32)]!
  const out = classes.map(pick)
  while (out.length < length) out.push(pick(pool))

  for (let i = out.length - 1; i > 0; i--) {
    const j = randomInt(i + 1, nextUint32)
    const tmp = out[i]!
    out[i] = out[j]!
    out[j] = tmp
  }
  return out.join('')
}
