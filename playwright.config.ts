import { defineConfig, devices } from '@playwright/test'

// Browser checks. Files are named *.e2e.ts so `bun test` does not pick them up.
//   crypto.e2e.ts  - src/crypto in real browsers (harness page)
//   app*.e2e.ts    - the Svelte app against the real API and PostgreSQL (test database)
const API_PORT = '3201'

export default defineConfig({
  testDir: './tests/e2e',
  testMatch: '**/*.e2e.ts',
  timeout: 120_000,
  expect: { timeout: 10_000 },
  reporter: 'list',
  use: { baseURL: 'http://localhost:5199', trace: 'retain-on-failure' },
  webServer: [
    {
      command: 'bun tests/e2e/server.ts',
      url: `http://localhost:${API_PORT}/api/health`,
      reuseExistingServer: true,
      env: { PORT: API_PORT },
    },
    {
      command: 'bunx vite --port 5199 --strictPort',
      // Ready only when BOTH entry pages are served (the first request waits for dependency optimisation).
      url: 'http://localhost:5199/',
      stdout: 'pipe', // Vite's "optimized dependencies changed. reloading" lines show up in the run log
      reuseExistingServer: true,
      env: { PORT: API_PORT },
    },
  ],
  projects: [
    { name: 'chromium', use: { browserName: 'chromium' } },
    { name: 'firefox', use: { browserName: 'firefox' } },
    { name: 'webkit', use: { browserName: 'webkit' } },
    // Viewport/touch emulation only; it does not prove compatibility with Telegram mobile webviews.
    { name: 'mobile-chromium', testMatch: '**/app*.e2e.ts', use: { ...devices['Pixel 7'] } },
    { name: 'mobile-webkit', testMatch: '**/app*.e2e.ts', use: { ...devices['iPhone 14'] } },
  ],
})
