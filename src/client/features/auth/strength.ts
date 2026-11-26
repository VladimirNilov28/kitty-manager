// Master password guidance. This is a rough heuristic, not a guarantee: it cannot know whether
// a password is a leaked or personal one. Length is what actually matters against offline
// guessing, so the policy minimum is on length and the meter nudges towards long passphrases.

export const MIN_MASTER_PASSWORD_LENGTH = 12

export interface Strength {
  /** 0 (very weak) .. 4 (strong) */
  level: 0 | 1 | 2 | 3 | 4
  label: string
  /** 0..100, for a progress bar */
  percent: number
  hint: string
}

const COMMON = new Set(['password', 'password1', 'qwertyuiop', 'qwertyuiopas', '123456789012', 'letmein123', 'iloveyou123', 'admin1234567'])

const LABELS = ['Very weak', 'Weak', 'Fair', 'Good', 'Strong'] as const

export function estimateStrength(password: string): Strength {
  if (password === '') return { level: 0, label: 'Enter a password', percent: 0, hint: '' }
  let pool = 0
  if (/[a-z]/.test(password)) pool += 26
  if (/[A-Z]/.test(password)) pool += 26
  if (/[0-9]/.test(password)) pool += 10
  if (/[^A-Za-z0-9]/.test(password)) pool += 33
  const chars = [...password]
  const unique = new Set(chars).size
  const effectiveLength = unique + (chars.length - unique) * 0.3
  let bits = effectiveLength * Math.log2(Math.max(pool, 2))
  if (COMMON.has(password.toLowerCase()) || /^(.)\1+$/.test(password)) bits = Math.min(bits, 10)
  if (/^(?:0123456789|abcdefghij|qwertyuiop)/i.test(password)) bits = Math.min(bits, 20)

  const level = bits < 28 ? 0 : bits < 40 ? 1 : bits < 60 ? 2 : bits < 80 ? 3 : 4
  const hint =
    chars.length < MIN_MASTER_PASSWORD_LENGTH
      ? 'Use at least ' + MIN_MASTER_PASSWORD_LENGTH + ' characters.'
      : level < 3
        ? 'Try a longer passphrase of several unrelated words.'
        : ''
  return { level, label: LABELS[level], percent: Math.min(100, Math.round((bits / 80) * 100)), hint }
}
