import { expect, test } from '@playwright/test'

interface SuiteResult {
  userAgent: string
  checks: { name: string; ok: boolean; detail?: string }[]
}

interface BenchResult {
  userAgent: string
  default64MiBt3Ms: number
  owaspMin19MiBt2Ms: number
  maxLimit128MiBt6Ms: number
}

const HARNESS = '/tests/e2e/harness/index.html'

test('cryptographic core passes in this browser', async ({ page, browserName }) => {
  await page.goto(HARNESS)
  await page.waitForFunction('typeof window.runSuite === "function"')
  const result = (await page.evaluate('window.runSuite()')) as SuiteResult
  const failed = result.checks.filter((c) => !c.ok)
  console.log(`[${browserName}] ${result.checks.length} checks, ${failed.length} failed - ${result.userAgent}`)
  expect(failed).toEqual([])
  expect(result.checks.length).toBeGreaterThanOrEqual(15)
})

test('Argon2id timing in this browser', async ({ page, browserName }) => {
  await page.goto(HARNESS)
  await page.waitForFunction('typeof window.runBenchmark === "function"')
  const bench = (await page.evaluate('window.runBenchmark()')) as BenchResult
  console.log(`[${browserName}] Argon2id desktop timings:`, JSON.stringify(bench))
  expect(bench.default64MiBt3Ms).toBeGreaterThan(0)
})

test('Argon2id timing with 4x and 6x CPU throttling (rough low-end-device proxy)', async ({ page, browserName }) => {
  test.skip(browserName !== 'chromium', 'CPU throttling is a Chromium DevTools feature')
  const client = await page.context().newCDPSession(page)
  await page.goto(HARNESS)
  await page.waitForFunction('typeof window.runBenchmark === "function"')
  for (const rate of [4, 6]) {
    await client.send('Emulation.setCPUThrottlingRate', { rate })
    const bench = (await page.evaluate('window.runBenchmark(2)')) as BenchResult
    console.log(`[chromium x${rate} CPU throttle] timings:`, JSON.stringify({ ...bench, userAgent: undefined }))
  }
  await client.send('Emulation.setCPUThrottlingRate', { rate: 1 })
})
