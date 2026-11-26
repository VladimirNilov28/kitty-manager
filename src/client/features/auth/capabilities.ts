// Browser capabilities the app depends on. Checked once at start-up so an unsupported
// environment gets an explanation instead of a broken screen.

export interface CapabilityReport {
  ok: boolean
  missing: string[]
}

export function checkCapabilities(env: {
  isSecureContext?: boolean
  crypto?: { subtle?: unknown; getRandomValues?: unknown; randomUUID?: unknown }
  Worker?: unknown
  WebAssembly?: unknown
} = globalThis as never): CapabilityReport {
  const missing: string[] = []
  if (!env.isSecureContext) missing.push('a secure (HTTPS) connection')
  if (!env.crypto?.subtle) missing.push('the Web Crypto API')
  if (typeof env.crypto?.getRandomValues !== 'function' || typeof env.crypto?.randomUUID !== 'function') {
    missing.push('secure random number generation')
  }
  if (typeof env.Worker !== 'function') missing.push('Web Workers')
  if (typeof env.WebAssembly !== 'object' || env.WebAssembly === null) missing.push('WebAssembly')
  return { ok: missing.length === 0, missing }
}
