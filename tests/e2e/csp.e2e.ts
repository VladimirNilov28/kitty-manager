import { expect, test, type Page } from '@playwright/test'
import { PASSWORD, addRecord, createVaultViaUi, launchHash, newTelegramId, unlockViaUi } from './helpers'

// The PRODUCTION build (`bun run build`, served by the app server with its real security headers),
// not the Vite dev server. Needs a fresh `dist/`; tests/e2e/server.ts serves it on the API port.
const PROD = 'http://localhost:3201'

async function watchViolations(page: Page): Promise<{ consoleErrors: string[] }> {
  const state = { consoleErrors: [] as string[] }
  await page.addInitScript(`(() => {
    window.__csp = []
    document.addEventListener('securitypolicyviolation', (e) => window.__csp.push(e.violatedDirective + ' ' + e.blockedURI))
  })()`)
  page.on('console', (msg) => {
    const text = msg.text()
    if (/content security policy|refused to (load|execute|apply|connect|create)/i.test(text)) state.consoleErrors.push(text)
  })
  return state
}

const collected = (page: Page) => page.evaluate<string[]>(`window.__csp`)

test.describe('production build under the enforced CSP', () => {
  test('security headers', async ({ request }) => {
    const index = await request.get(`${PROD}/`)
    expect(index.ok()).toBeTruthy()
    const h = index.headers()
    const csp = h['content-security-policy'] ?? ''
    expect(csp, 'run `bun run build` first: dist/ must be current').toContain("default-src 'none'")
    expect(csp).toContain("script-src 'self' https://telegram.org 'wasm-unsafe-eval'")
    expect(csp).toContain("object-src 'none'")
    expect(csp).toContain("base-uri 'none'")
    expect(csp).toContain('frame-ancestors https://web.telegram.org')
    expect(csp).not.toContain('unsafe-inline')
    expect(csp.replace("'wasm-unsafe-eval'", '')).not.toContain('unsafe-eval')
    expect(csp).not.toContain('*')
    expect(h['x-content-type-options']).toBe('nosniff')
    expect(h['referrer-policy']).toBe('no-referrer')
    expect(h['permissions-policy']).toContain('camera=()')
    expect(h['x-frame-options']).toBeUndefined() // would break the Telegram Web iframe
    expect(h['strict-transport-security']).toBeUndefined() // plain HTTP here
    expect(h['cache-control']).toBe('no-cache')

    const api = await request.get(`${PROD}/api/health`)
    expect(api.headers()['cache-control']).toBe('no-store')
    expect(api.headers()['content-security-policy']).toContain("default-src 'none'")

    const asset = /\/assets\/index-[\w-]+\.js/.exec(await index.text())?.[0]
    expect(asset).toBeTruthy()
    expect((await request.get(`${PROD}${asset}`)).headers()['cache-control']).toBe('public, max-age=31536000, immutable')
  })

  test('the app works under the policy: worker, WebAssembly, Telegram SDK, components, themes', async ({ page }) => {
    const watch = await watchViolations(page)
    await page.goto(`${PROD}/${launchHash(newTelegramId(), 'dark')}`)
    await createVaultViaUi(page) // Argon2id: crypto worker + libsodium WebAssembly
    await addRecord(page, { title: 'CSP check', password: 'synthetic-pw-1' }) // sheet, toast, icons
    await page.getByRole('button', { name: 'Generator' }).click()
    await page.getByRole('button', { name: 'Settings' }).click()
    await page.getByRole('button', { name: 'Lock vault', exact: true }).click()
    await unlockViaUi(page, PASSWORD)
    await expect(page.getByTestId('vault-list')).toContainText('CSP check', { timeout: 30_000 })
    expect(await page.evaluate<boolean>(`typeof Telegram !== 'undefined' && !!Telegram.WebApp`)).toBe(true)
    expect(await collected(page)).toEqual([])
    expect(watch.consoleErrors).toEqual([])
  })

  test('the policy is actually enforced: inline script and foreign origins are blocked', async ({ page }) => {
    await watchViolations(page)
    await page.goto(`${PROD}/${launchHash(newTelegramId())}`)
    await expect(page.getByRole('heading', { level: 1 })).toBeVisible()
    // (eval() is not probed: Playwright's CDP evaluation bypasses the eval check; the header test above
    // asserts that 'unsafe-eval' is absent.)
    const result = await page.evaluate<{ inline: unknown; fetchBlocked: boolean; img: boolean }>(`(async () => {
      const s = document.createElement('script'); s.textContent = 'window.__inline = 1'; document.head.append(s)
      let fetchBlocked = false
      try { await fetch('https://example.com/') } catch { fetchBlocked = true }
      const img = await new Promise((resolve) => { const i = new Image(); i.onload = () => resolve(true); i.onerror = () => resolve(false); i.src = 'https://example.com/x.png' })
      return { inline: window.__inline, fetchBlocked, img }
    })()`)
    expect(result).toEqual({ inline: undefined, fetchBlocked: true, img: false })
    const directives = (await collected(page)).map((v) => v.split(' ')[0] ?? '')
    expect(directives.some((d) => d.startsWith('script-src'))).toBe(true) // the inline script
    expect(directives).toEqual(expect.arrayContaining(['connect-src', 'img-src']))
  })
})
