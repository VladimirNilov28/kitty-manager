// Session cookie helpers. Handled manually (not via Elysia's cookie jar) so the
// token is never auto-decoded and every attribute is explicit.

export const SESSION_COOKIE = 'kitty_session'

export function readSessionToken(request: Request): string | undefined {
  const header = request.headers.get('cookie')
  if (!header) return undefined
  for (const part of header.split(';')) {
    const eq = part.indexOf('=')
    if (eq > 0 && part.slice(0, eq).trim() === SESSION_COOKIE) {
      return part.slice(eq + 1).trim() || undefined
    }
  }
  return undefined
}

function attributes(maxAgeSeconds: number, secure: boolean): string {
  // SameSite=Lax: not sent on cross-site subrequests, which blocks CSRF on POST endpoints.
  return `Path=/; HttpOnly; SameSite=Lax; Max-Age=${maxAgeSeconds}${secure ? '; Secure' : ''}`
}

export function sessionCookie(token: string, maxAgeSeconds: number, secure: boolean): string {
  return `${SESSION_COOKIE}=${token}; ${attributes(maxAgeSeconds, secure)}`
}

export function clearedSessionCookie(secure: boolean): string {
  return `${SESSION_COOKIE}=; ${attributes(0, secure)}`
}
