import { sql } from 'drizzle-orm'
import { Elysia } from 'elysia'
import type { HealthResponse } from '../../shared/api'
import type { Database } from '../database'

const READY_TIMEOUT_MS = 2_000

/**
 * `/api/health` is liveness: the process answers. `/api/ready` is readiness: the database
 * answers within a bounded time. Neither returns details (no hostnames, versions or errors).
 */
export const healthRoutes = (db: Database) =>
  new Elysia({ prefix: '/api' })
    .get('/health', (): HealthResponse => ({ status: 'ok' }))
    .get('/ready', async ({ set }) => {
      let timer: ReturnType<typeof setTimeout> | undefined
      try {
        await Promise.race([
          db.execute(sql`select 1`),
          new Promise<never>((_, reject) => {
            timer = setTimeout(() => reject(new Error('timeout')), READY_TIMEOUT_MS)
          }),
        ])
        return { status: 'ready' }
      } catch {
        set.status = 503
        return { status: 'unavailable' }
      } finally {
        clearTimeout(timer)
      }
    })
