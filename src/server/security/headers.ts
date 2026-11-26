// Security headers for everything the server sends. The policy is tested against the real
// production build (tests/e2e/csp.e2e.ts) and documented in docs/account-takeover-protection.md.

/**
 * Origins allowed to embed the Mini App in an iframe. Telegram's native clients use a WebView (no
 * frame ancestor), but Telegram Web renders Mini Apps inside an iframe on these origins. Blocking
 * framing outright (`frame-ancestors 'none'`, X-Frame-Options) would break Telegram Web, so the
 * allowlist is explicit and X-Frame-Options is deliberately not sent (it cannot express it).
 */
export const TELEGRAM_FRAME_ANCESTORS = [
  'https://web.telegram.org',
  'https://webk.telegram.org',
  'https://webz.telegram.org',
] as const

export interface CspOptions {
  /** Add `upgrade-insecure-requests` (HTTPS deployments only; would break plain-HTTP local runs). */
  upgradeInsecure?: boolean
}

/**
 * Production Content Security Policy.
 *
 * - script-src: own bundles plus Telegram's official SDK. No 'unsafe-inline', no 'unsafe-eval'.
 *   'wasm-unsafe-eval' is required for libsodium's WebAssembly (Argon2id) in the crypto worker and
 *   permits only WebAssembly compilation, not eval()/new Function().
 * - style-src: own stylesheets only. Svelte and Bits UI set styles through the CSSOM, which CSP does
 *   not restrict; no inline <style> or style="" markup is needed (verified by the e2e CSP test).
 * - connect-src 'self': the API only. The Telegram SDK talks to the client through postMessage /
 *   the WebView bridge, not the network.
 * - worker-src 'self': the crypto worker is a hashed same-origin asset (no blob: workers).
 * - default-src 'none' blocks everything not listed (media, manifests, prefetch, ...).
 */
export function contentSecurityPolicy(options: CspOptions = {}): string {
  const directives = [
    "default-src 'none'",
    "script-src 'self' https://telegram.org 'wasm-unsafe-eval'",
    "style-src 'self'",
    "img-src 'self' data:",
    "font-src 'self'",
    "connect-src 'self'",
    "worker-src 'self'",
    "object-src 'none'",
    "base-uri 'none'",
    "form-action 'self'",
    `frame-ancestors ${TELEGRAM_FRAME_ANCESTORS.join(' ')}`,
  ]
  if (options.upgradeInsecure) directives.push('upgrade-insecure-requests')
  return directives.join('; ')
}

/** Disables powerful features the app never uses. Biometrics go through Telegram, not the web platform. */
export const PERMISSIONS_POLICY = [
  'accelerometer=()',
  'autoplay=()',
  'bluetooth=()',
  'camera=()',
  'display-capture=()',
  'geolocation=()',
  'gyroscope=()',
  'hid=()',
  'microphone=()',
  'magnetometer=()',
  'midi=()',
  'payment=()',
  'publickey-credentials-get=()',
  'serial=()',
  'usb=()',
  'xr-spatial-tracking=()',
  'clipboard-write=(self)',
].join(', ')

export interface HeaderOptions extends CspOptions {
  /** Send Strict-Transport-Security. Only for deployments that are served over HTTPS. */
  hsts?: boolean
}

/** Headers for every response; `/api` additionally gets `Cache-Control: no-store` elsewhere. */
export function securityHeaders(options: HeaderOptions = {}): Record<string, string> {
  const headers: Record<string, string> = {
    'content-security-policy': contentSecurityPolicy(options),
    'x-content-type-options': 'nosniff',
    'referrer-policy': 'no-referrer',
    'permissions-policy': PERMISSIONS_POLICY,
    'cross-origin-resource-policy': 'same-origin',
  }
  if (options.hsts) headers['strict-transport-security'] = 'max-age=31536000; includeSubDomains'
  return headers
}

/** Cache policy for static files: hashed assets are immutable; the HTML shell must always revalidate. */
export function staticCacheControl(pathname: string): string {
  return pathname.startsWith('/assets/') ? 'public, max-age=31536000, immutable' : 'no-cache'
}
