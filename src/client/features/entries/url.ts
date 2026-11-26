export type UrlCheck = { ok: true; url: string } | { ok: false; error: string }

/**
 * Validates a website for storage and for opening. Only http(s) is accepted; a bare host such as
 * "example.com" gets https:// prepended. javascript:, data:, file:, intent: and any other scheme
 * are rejected, as are URLs with embedded credentials.
 */
export function normalizeUrl(input: string): UrlCheck {
  const text = input.trim()
  if (text === '') return { ok: true, url: '' }
  const hasScheme = /^[a-z][a-z0-9+.-]*:/i.test(text) && !/^[^/]*:\d+(\/|$)/.test(text)
  const candidate = hasScheme ? text : `https://${text}`
  let url: URL
  try {
    url = new URL(candidate)
  } catch {
    return { ok: false, error: 'Enter a valid web address.' }
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    return { ok: false, error: 'Only http:// and https:// addresses are allowed.' }
  }
  if (url.username !== '' || url.password !== '') {
    return { ok: false, error: 'Remove the username or password from the address.' }
  }
  if (url.hostname === '') return { ok: false, error: 'Enter a valid web address.' }
  return { ok: true, url: url.href }
}

/** True if a stored value may be opened as a link (re-validated at open time, never trusted). */
export function isOpenable(stored: string): boolean {
  const checked = normalizeUrl(stored)
  return checked.ok && checked.url !== ''
}

/** Host name for display ("example.com"), or null when the value is not a valid http(s) URL. */
export function displayHost(stored: string): string | null {
  const checked = normalizeUrl(stored)
  return checked.ok && checked.url !== '' ? new URL(checked.url).hostname.replace(/^www\./, '') : null
}
