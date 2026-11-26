// A safe, short description of why a startup or migration step failed: the error class and the first
// machine-readable code in its cause chain (a Node/TLS code such as SELF_SIGNED_CERT_IN_CHAIN or
// ERR_TLS_CERT_ALTNAME_INVALID, or a PostgreSQL SQLSTATE such as 42501). Never the message, which can
// contain query text, host names or parameters.

const CODE = /^[A-Za-z0-9_]{1,64}$/

export function errorReason(err: unknown): string {
  const name = err instanceof Error ? err.name : 'error'
  let current: unknown = err
  for (let depth = 0; depth < 4 && current && typeof current === 'object'; depth++) {
    const code = (current as { code?: unknown }).code
    if (typeof code === 'string' && CODE.test(code)) return `${name}, ${code}`
    current = (current as { cause?: unknown }).cause
  }
  return name
}
