// API server for the browser tests: real Elysia app and PostgreSQL (the test database), a synthetic
// bot token and no rate limiting. Never used outside `bun run test:e2e`.
import { createApp } from '../../src/server'
import { openTestDb } from '../helpers/db'
import { TEST_BOT_TOKEN } from '../helpers/telegram'

const db = await openTestDb()
if (!db) {
  console.error('PostgreSQL is required for the browser tests. Run: docker compose up -d')
  process.exit(1)
}

const deps = { db, botToken: TEST_BOT_TOKEN, maxAgeSeconds: 300, sessionTtlSeconds: 3600, secureCookies: false }
const port = Number(process.env.PORT ?? 3201)

// The real app with its production policy: every vault has a write key and every write is signed.
createApp(deps, { rateLimits: false }).listen({ port, hostname: '127.0.0.1' })

console.log(`e2e api on ${port}`)
