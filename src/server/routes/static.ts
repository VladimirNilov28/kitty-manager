import { resolve, sep } from 'node:path'
import { Elysia } from 'elysia'
import { staticCacheControl } from '../security/headers'

const distDir = resolve(import.meta.dir, '../../../dist')

/**
 * Maps a request path to a file below `dist`, or null. A malformed percent-encoding, a NUL byte, a
 * backslash or any path that resolves outside `dist` is "not a file" (the SPA shell is served
 * instead); none of them may reach the filesystem layer or produce a server error.
 */
export function resolveStaticPath(path: string, root: string = distDir): string | null {
  let decoded: string
  try {
    decoded = decodeURIComponent(path)
  } catch {
    return null
  }
  if (decoded.includes('\0') || decoded.includes('\\')) return null
  const requested = resolve(root, '.' + decoded)
  return requested.startsWith(root + sep) ? requested : null
}

// Serves the built frontend in production (`bun run build && bun run start`).
// In development Vite serves the frontend and proxies /api to this server.
export const staticRoutes = new Elysia().get('/*', async ({ path, set }) => {
  if (path === '/api' || path.startsWith('/api/')) {
    set.status = 404
    return { error: 'not_found' }
  }
  const requested = resolveStaticPath(path)
  if (requested) {
    const file = Bun.file(requested)
    if (await file.exists()) {
      set.headers['cache-control'] = staticCacheControl(path)
      return file
    }
  }
  const index = Bun.file(resolve(distDir, 'index.html'))
  if (await index.exists()) {
    set.headers['cache-control'] = 'no-cache'
    return index
  }
  set.status = 404
  return { error: 'not_found' }
})
