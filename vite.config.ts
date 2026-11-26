import { svelte } from '@sveltejs/vite-plugin-svelte'
import { readFileSync } from 'node:fs'
import { defineConfig } from 'vite'

const { version } = JSON.parse(readFileSync(new URL('./package.json', import.meta.url), 'utf-8')) as { version: string }

const apiTarget = `http://localhost:${process.env.PORT ?? 3000}`

// https://vite.dev/config/
export default defineConfig({
  plugins: [svelte()],
  define: { __APP_VERSION__: JSON.stringify(version) },
  // Pre-bundle every dependency of both entry pages (the app and the crypto test harness) at server
  // start, and hold the first request until that is done. Without this Vite discovers dependencies
  // lazily while the first browser test loads, re-optimises mid-run and reloads the page, which made
  // cold Playwright runs flaky.
  optimizeDeps: { entries: ['index.html', 'tests/e2e/harness/index.html'] },
  server: {
    warmup: { clientFiles: ['./src/client/main.ts', './tests/e2e/harness/harness.ts'] },
    // Test artefacts (traces, downloads, screenshots) are written under the project while browser tests
    // run; they must never trigger Vite's file watcher.
    watch: { ignored: ['**/test-results/**', '**/playwright-report/**', '**/docs/screenshots/**', '**/dist/**'] },
    proxy: {
      '/api': {
        target: apiTarget,
        changeOrigin: true, // Host = API host, so it matches the rewritten Origin below
        // The API refuses state-changing requests whose Origin differs from its own host (CSRF
        // guard). The dev proxy makes the browser's request look same-origin; production serves
        // the client and the API from one origin and needs no such rewrite.
        configure: (proxy) => {
          proxy.on('proxyReq', (proxyReq) => {
            if (proxyReq.getHeader('origin')) proxyReq.setHeader('origin', apiTarget)
          })
        },
      },
    },
  },
})
