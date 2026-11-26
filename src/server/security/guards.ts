// Request-level guards for /api: size cap, cross-site write rejection, client IP.

export const MAX_REQUEST_BODY_BYTES = 128 * 1024

const SAFE_METHODS = new Set(['GET', 'HEAD', 'OPTIONS'])

export function jsonResponse(status: number, body: unknown, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json', 'cache-control': 'no-store', ...headers },
  })
}

/**
 * CSRF defence in depth for state-changing requests (the session cookie is already SameSite=Lax):
 * - Fetch Metadata: browsers label cross-site requests with `Sec-Fetch-Site`; anything other than
 *   same-origin / none (direct navigation) is refused.
 * - Origin: when present it must match the host the request was addressed to or a configured
 *   allowed origin (WEBAPP_URL). `Origin: null` is refused.
 * Requests with neither header (non-browser clients) pass; they cannot ride a victim's cookie.
 */
export function isCrossSiteWrite(request: Request, allowedHosts: ReadonlySet<string>): boolean {
  if (SAFE_METHODS.has(request.method)) return false
  const site = request.headers.get('sec-fetch-site')
  if (site !== null && site !== 'same-origin' && site !== 'none') return true
  const origin = request.headers.get('origin')
  if (origin === null) return false
  try {
    const host = new URL(origin).host
    return host !== new URL(request.url).host && !allowedHosts.has(host)
  } catch {
    return true
  }
}

/** Hosts derived from configured origins (e.g. WEBAPP_URL). */
export function hostsOf(origins: readonly string[]): Set<string> {
  const hosts = new Set<string>()
  for (const origin of origins) {
    try {
      hosts.add(new URL(origin).host)
    } catch {
      // ignore malformed configuration entries
    }
  }
  return hosts
}

/**
 * Client address for rate limiting. `X-Forwarded-For` is only honoured when TRUST_PROXY is set
 * (the app runs behind a reverse proxy that appends the real peer); the rightmost entry is the
 * one added by our own proxy, earlier entries are client-controlled and ignored.
 */
export function clientIp(
  request: Request,
  server: { requestIP(request: Request): { address: string } | null } | null,
  trustProxy: boolean,
): string {
  if (trustProxy) {
    const forwarded = request.headers.get('x-forwarded-for')?.split(',').at(-1)?.trim()
    if (forwarded) return forwarded
  }
  return server?.requestIP(request)?.address ?? 'unknown'
}
