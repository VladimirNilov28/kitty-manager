import type { ErrorResponse } from '../../shared/api'

/**
 * An API failure. It carries only the HTTP status and the server's short error code; never a
 * request or response body, so it can never retain ciphertext or secrets.
 */
export class ApiError extends Error {
  readonly status: number
  readonly code: string
  readonly currentRevision?: number
  constructor(status: number, code: string, currentRevision?: number) {
    super(code)
    this.name = 'ApiError'
    this.status = status
    this.code = code
    this.currentRevision = currentRevision
  }
  /** No HTTP response at all (offline, DNS, connection reset). */
  get isNetwork(): boolean {
    return this.status === 0
  }
}

let unauthorizedHandler: (() => void) | undefined

/** Called once for every 401 on a protected endpoint (session expired or revoked). */
export function setUnauthorizedHandler(handler: (() => void) | undefined): void {
  unauthorizedHandler = handler
}

export interface RequestOptions {
  body?: unknown
  /** Treat 401 as an expected answer instead of an expired session (used for `/api/auth/me`). */
  expectUnauthorized?: boolean
  signal?: AbortSignal
  /** Extra request headers (write-authorisation proof). Never put secrets here. */
  headers?: Record<string, string>
}

/** JSON request helper. Returns the parsed body, or undefined for 204. Throws ApiError. */
export async function api<T>(method: string, path: string, options: RequestOptions = {}): Promise<T | undefined> {
  let response: Response
  try {
    response = await fetch(path, {
      method,
      credentials: 'same-origin',
      cache: 'no-store',
      signal: options.signal,
      headers: {
        ...(options.body === undefined ? {} : { 'content-type': 'application/json' }),
        ...options.headers,
      },
      body: options.body === undefined ? undefined : JSON.stringify(options.body),
    })
  } catch (err) {
    if (err instanceof DOMException && err.name === 'AbortError') throw err
    throw new ApiError(0, 'network')
  }
  if (response.status === 204) return undefined
  let payload: unknown
  try {
    payload = await response.json()
  } catch {
    payload = undefined
  }
  if (!response.ok) {
    if (response.status === 401 && !options.expectUnauthorized) unauthorizedHandler?.()
    const body = (payload ?? {}) as Partial<ErrorResponse> & { currentRevision?: number }
    throw new ApiError(response.status, body.error ?? 'unknown', body.currentRevision)
  }
  return payload as T
}
