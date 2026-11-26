import { expect, test, type Browser, type Page } from '@playwright/test'
import {
  PASSWORD,
  apiLogin,
  createVaultViaUi,
  dumpStorage,
  expectNoLeak,
  field,
  newTelegramId,
  openApp,
  seedVault,
  setVisibility,
  spyOnLeaks,
  unlockViaUi,
} from './helpers'
import { BiometricHost, installBiometricHost } from './telegram-host'

// All biometric tests run against a SYNTHETIC Telegram host (tests/e2e/telegram-host.ts) that sits
// below the real, unmodified Telegram SDK. They prove protocol handling and cryptographic binding;
// they do NOT prove that a real Face ID / fingerprint prompt works (see docs/biometrics.md).

const IOS = { platform: 'ios' }

async function device(browser: Browser, configure: (host: BiometricHost) => void = () => {}) {
  const context = await browser.newContext()
  const host = await installBiometricHost(context)
  configure(host)
  return { context, host }
}

const settings = (page: Page) => page.getByRole('button', { name: 'Settings' }).click()
const lockNow = (page: Page) => page.getByRole('button', { name: 'Lock vault', exact: true }).click()

/** Settings -> Enable -> master password -> Enable. Returns once the sheet closed or an error showed. */
async function enable(page: Page, password = PASSWORD, replace = false) {
  await settings(page)
  await page.getByTestId('biometric-enable').click()
  const dialog = page.getByRole('dialog')
  await field(page, 'Master password').fill(password)
  if (replace) await page.getByRole('checkbox').click()
  await dialog.getByRole('button', { name: 'Enable', exact: true }).click()
  return dialog
}

async function newUserWithVault(browser: Browser, configure?: (host: BiometricHost) => void, options: { platform?: string } = IOS) {
  const { context, host } = await device(browser, configure)
  const page = await context.newPage()
  const id = newTelegramId()
  await openApp(page, id, 'light', options)
  await createVaultViaUi(page)
  return { context, host, page, id }
}

test.describe('capability and permission states', () => {
  test('a client without BiometricManager (Bot API < 7.2) says so and keeps the password flow', async ({ browser }) => {
    const { context } = await device(browser)
    const page = await context.newPage()
    await openApp(page, newTelegramId(), 'light', { version: '7.0' })
    await createVaultViaUi(page)
    await settings(page)
    await expect(page.getByTestId('biometric-settings')).toHaveAttribute('data-status', 'unsupported')
    await expect(page.getByTestId('biometric-unsupported')).toContainText('Telegram 7.2')
    await expect(page.getByTestId('biometric-enable')).toHaveCount(0)
    await lockNow(page)
    await expect(field(page, 'Master password')).toBeVisible()
    await expect(page.getByTestId('biometric-unlock')).toHaveCount(0)
    await context.close()
  })

  test('a device without biometrics shows the unavailable state', async ({ browser }) => {
    const { context, page } = await newUserWithVault(browser, (h) => (h.available = false))
    await settings(page)
    await expect(page.getByTestId('biometric-settings')).toHaveAttribute('data-status', 'unavailable')
    await expect(page.getByTestId('biometric-enable')).toHaveCount(0)
    await context.close()
  })

  test('platform-appropriate labels, never overstating the mechanism', async ({ browser }) => {
    for (const [type, platform, label] of [
      ['face', 'ios', 'Face ID'],
      ['finger', 'ios', 'Touch ID'],
      ['face', 'android', 'Face unlock'],
      ['finger', 'android', 'Fingerprint'],
      ['unknown', 'android', 'Biometric unlock'],
    ] as const) {
      const { context, page } = await newUserWithVault(browser, (h) => (h.type = type), { platform })
      await settings(page)
      await expect(page.getByTestId('biometric-settings').getByText(label, { exact: true }).first()).toBeVisible()
      await context.close()
    }
  })

  test('permission denied: nothing is stored, Telegram settings can be opened', async ({ browser }) => {
    const { context, host, page } = await newUserWithVault(browser, (h) => (h.grantAccess = false))
    const dialog = await enable(page)
    await expect(dialog.getByText('Biometric access was not granted')).toBeVisible()
    expect(host.token).toBe('')
    expect(host.tokenUpdates).toBe(0)
    await dialog.getByRole('button', { name: 'Cancel' }).click()
    await expect(page.getByTestId('biometric-settings')).toHaveAttribute('data-status', 'denied')
    await page.getByRole('button', { name: 'Open Telegram biometric settings' }).click()
    await expect.poll(() => host.settingsOpened).toBe(1)
    await context.close()
  })

  test('revoking permission turns biometric unlock off and the password still works', async ({ browser }) => {
    const { context, host, page } = await newUserWithVault(browser)
    await enable(page)
    await expect(page.getByTestId('biometric-settings')).toHaveAttribute('data-status', 'enrolled')
    await host.revoke()
    await lockNow(page)
    await expect(page.getByTestId('unlock')).toBeVisible()
    await expect(page.getByTestId('biometric-unlock')).toHaveCount(0)
    await unlockViaUi(page)
    await expect(page.getByTestId('vault-list')).toBeVisible({ timeout: 30_000 })
    await context.close()
  })
})

test.describe('enrollment', () => {
  test('requires the master password, native confirmation, then stores only the envelope locally', async ({ browser }) => {
    const { context, host, page, id } = await newUserWithVault(browser)
    const seen = spyOnLeaks(context)
    const dialog = await enable(page)
    await expect(dialog).toHaveCount(0, { timeout: 30_000 })
    await expect(page.getByTestId('biometric-settings')).toHaveAttribute('data-status', 'enrolled')

    // Telegram holds a 256-bit token (43 base64url chars); the page stores only the envelope.
    expect(host.token).toMatch(/^[A-Za-z0-9_-]{43}$/)
    expect(host.authCalls).toBe(1) // one native confirmation
    const stored = await page.evaluate<string>(`JSON.stringify({ ...localStorage })`)
    expect(stored).toContain('kitty.bio.v1.')
    expect(stored).not.toContain(host.token)
    expect(stored).not.toContain(PASSWORD)
    const record = JSON.parse(await page.evaluate<string>(`localStorage.getItem('kitty.bio.v1.' + ${JSON.stringify(String(id))})`))
    expect(record).toMatchObject({ v: 1, state: 'active', telegramId: String(id), deviceId: 'synthetic-device-1' })
    expect(record.envelope).toHaveLength(83) // 62 bytes, unpadded base64url
    // Nothing biometric reached the server, URLs or the console.
    // ...including Telegram's own SDK console lines, whose token field the app redacts.
    await page.waitForTimeout(200)
    expect(seen.join(' ')).toContain('[redacted]') // the SDK's lines were captured, with the token removed
    expectNoLeak(seen, [host.token, record.envelope, PASSWORD])
    await context.close()
  })

  test('a wrong master password enrolls nothing', async ({ browser }) => {
    const { context, host, page } = await newUserWithVault(browser)
    const dialog = await enable(page, 'definitely not the password')
    await expect(dialog.getByText('Incorrect master password.')).toBeVisible({ timeout: 30_000 })
    expect(host.token).toBe('')
    expect(host.authCalls).toBe(0) // no biometric prompt before the password check passed
    expect(await page.evaluate<string>(`JSON.stringify({ ...localStorage })`)).not.toContain('kitty.bio')
    await context.close()
  })

  test('cancelling the native prompt leaves no trace', async ({ browser }) => {
    const { context, host, page } = await newUserWithVault(browser, (h) => (h.authSucceeds = false))
    const dialog = await enable(page)
    await expect(dialog.getByText('Biometric confirmation was cancelled')).toBeVisible({ timeout: 30_000 })
    expect(host.token).toBe('')
    expect(await page.evaluate<string>(`JSON.stringify({ ...localStorage })`)).not.toContain('kitty.bio')
    await context.close()
  })

  test('a token-storage failure is rolled back (fail closed)', async ({ browser }) => {
    const { context, host, page } = await newUserWithVault(browser, (h) => (h.failTokenUpdate = true))
    const dialog = await enable(page)
    await expect(dialog.getByText('could not store the biometric key')).toBeVisible({ timeout: 30_000 })
    expect(host.token).toBe('')
    expect(await page.evaluate<string>(`JSON.stringify({ ...localStorage })`)).not.toContain('kitty.bio')
    await dialog.getByRole('button', { name: 'Cancel' }).click()
    await expect(page.getByTestId('biometric-settings')).toHaveAttribute('data-status', 'not_enrolled')
    await context.close()
  })

  test('locking during enrollment cancels it and stores nothing', async ({ browser }) => {
    const { context, host, page } = await newUserWithVault(browser, (h) => (h.holdAuth = true))
    await enable(page) // the native confirmation stays pending
    await expect.poll(() => host.authCalls).toBe(1)
    await setVisibility(page, 'hidden') // backgrounding locks the vault by default
    await expect(page.getByTestId('unlock')).toBeVisible()
    host.resolveAuth(true) // the prompt completes late
    await page.waitForTimeout(500)
    expect(host.token).toBe('')
    expect(await page.evaluate<string>(`JSON.stringify({ ...localStorage })`)).not.toContain('kitty.bio')
    await context.close()
  })
})

test.describe('biometric unlock', () => {
  async function enrolled(browser: Browser, configure?: (host: BiometricHost) => void) {
    const ctx = await newUserWithVault(browser, configure)
    await enable(ctx.page)
    await expect(ctx.page.getByTestId('biometric-settings')).toHaveAttribute('data-status', 'enrolled', { timeout: 30_000 })
    return ctx
  }

  test('unlocks with biometrics, fresh launches and reloads start locked, and no prompt is automatic', async ({ browser }) => {
    const { context, host, page } = await enrolled(browser)
    await lockNow(page)
    await expect(page.getByTestId('biometric-unlock')).toBeVisible()
    await expect(page.getByRole('button', { name: 'Unlock with Face ID' })).toBeVisible()
    await page.waitForTimeout(400)
    const before = host.authCalls
    await page.getByTestId('biometric-unlock-button').click()
    await expect(page.getByTestId('vault-list')).toBeVisible({ timeout: 30_000 })
    expect(host.authCalls).toBe(before + 1)

    await page.reload() // a reload: locked again, the session alone unlocks nothing, no automatic prompt
    await expect(page.getByTestId('unlock')).toBeVisible()
    await expect(page.getByTestId('vault-list')).toHaveCount(0)
    await page.waitForTimeout(600)
    expect(host.authCalls).toBe(before + 1)
    await context.close()
  })

  test('the master password fallback is always available', async ({ browser }) => {
    const { context, page } = await enrolled(browser)
    await lockNow(page)
    await page.getByRole('button', { name: 'Use master password' }).click()
    await unlockViaUi(page)
    await expect(page.getByTestId('vault-list')).toBeVisible({ timeout: 30_000 })
    await context.close()
  })

  test('a cancelled prompt keeps the vault locked and offers a retry', async ({ browser }) => {
    const { context, host, page } = await enrolled(browser)
    await lockNow(page)
    host.authSucceeds = false
    await page.getByTestId('biometric-unlock-button').click()
    await expect(page.getByTestId('biometric-message')).toContainText('cancelled')
    await expect(page.getByTestId('vault-list')).toHaveCount(0)
    host.authSucceeds = true
    await page.getByTestId('biometric-unlock-button').click()
    await expect(page.getByTestId('vault-list')).toBeVisible({ timeout: 30_000 })
    await context.close()
  })

  test('a successful prompt with the WRONG token unlocks nothing', async ({ browser }) => {
    const { context, host, page } = await enrolled(browser)
    await lockNow(page)
    host.token = 'A'.repeat(43) // some other 256-bit-looking token in Telegram's slot
    await page.getByTestId('biometric-unlock-button').click()
    await expect(page.getByTestId('unlock')).toBeVisible()
    await expect(page.getByTestId('vault-list')).toHaveCount(0)
    await expect(page.getByTestId('biometric-invalid-notice')).toBeVisible()
    // Master password still works; settings now report the enrollment as invalid.
    await unlockViaUi(page)
    await expect(page.getByTestId('vault-list')).toBeVisible({ timeout: 30_000 })
    await settings(page)
    await expect(page.getByTestId('biometric-invalid')).toBeVisible()
    await context.close()
  })

  test('an empty token (removed in Telegram) cannot unlock', async ({ browser }) => {
    const { context, host, page } = await enrolled(browser)
    await lockNow(page)
    host.token = ''
    await page.reload()
    await expect(page.getByTestId('unlock')).toBeVisible()
    await expect(page.getByTestId('biometric-unlock')).toHaveCount(0) // token missing => not offered
    await context.close()
  })

  test('a late biometric callback after backgrounding cannot unlock', async ({ browser }) => {
    const { context, host, page } = await enrolled(browser)
    await lockNow(page)
    host.holdAuth = true
    await page.getByTestId('biometric-unlock-button').click()
    await expect.poll(() => host.authCalls).toBeGreaterThan(0)
    await setVisibility(page, 'hidden') // the app is backgrounded while the prompt is open
    host.resolveAuth(true) // ...and the prompt then succeeds
    await page.waitForTimeout(800)
    await expect(page.getByTestId('vault-list')).toHaveCount(0)
    await expect(page.getByTestId('unlock')).toBeVisible()
    await context.close()
  })

  test('a late biometric callback after an account switch cannot unlock the other account', async ({ browser }) => {
    const { context, host, page } = await enrolled(browser)
    await lockNow(page)
    host.holdAuth = true
    await page.getByTestId('biometric-unlock-button').click()
    await expect.poll(() => host.authCalls).toBeGreaterThan(0)
    const other = await context.newPage() // another Telegram account on the same device
    await openApp(other, newTelegramId(), 'light', IOS)
    await expect(other.getByTestId('onboarding')).toBeVisible()
    await setVisibility(page, 'visible') // the first window notices the session now belongs to someone else
    await expect(page.getByTestId('onboarding')).toBeVisible()
    host.resolveAuth(true)
    await page.waitForTimeout(800)
    await expect(page.getByTestId('vault-list')).toHaveCount(0)
    await context.close()
  })
})

test.describe('isolation', () => {
  test('another Telegram account on the same device gets no biometric unlock and must confirm replacing the token', async ({ browser }) => {
    const { context, host, page } = await newUserWithVault(browser)
    await enable(page)
    await expect(page.getByTestId('biometric-settings')).toHaveAttribute('data-status', 'enrolled', { timeout: 30_000 })
    const tokenA = host.token

    const second = await context.newPage()
    await openApp(second, newTelegramId(), 'light', IOS)
    await createVaultViaUi(second)
    await settings(second)
    await expect(second.getByTestId('biometric-settings')).toHaveAttribute('data-status', 'not_enrolled')
    // A's token sits in Telegram's single slot: B must explicitly agree to replace it.
    await second.getByTestId('biometric-enable').click()
    await field(second, 'Master password').fill(PASSWORD)
    await second.getByRole('dialog').getByRole('button', { name: 'Enable', exact: true }).click()
    await expect(second.getByText('did not create')).toBeVisible()
    expect(host.token).toBe(tokenA) // untouched so far
    await second.getByRole('checkbox').click()
    await second.getByRole('dialog').getByRole('button', { name: 'Enable', exact: true }).click()
    await expect(second.getByTestId('biometric-settings')).toHaveAttribute('data-status', 'enrolled', { timeout: 30_000 })
    expect(host.token).not.toBe(tokenA)
    await context.close()
  })

  test('replacing the token invalidates the other account\'s enrollment, which falls back to the password', async ({ browser }) => {
    const { context, host, page, id } = await newUserWithVault(browser)
    await enable(page)
    await expect(page.getByTestId('biometric-settings')).toHaveAttribute('data-status', 'enrolled', { timeout: 30_000 })
    host.token = 'B'.repeat(43) // account B enrolled in between and replaced the slot
    const again = await context.newPage()
    await openApp(again, id, 'light', IOS)
    await expect(again.getByTestId('biometric-unlock-button')).toBeVisible()
    await again.getByTestId('biometric-unlock-button').click()
    await expect(again.getByTestId('biometric-invalid-notice')).toBeVisible()
    await unlockViaUi(again)
    await expect(again.getByTestId('vault-list')).toBeVisible({ timeout: 30_000 })
    await context.close()
  })

  test('another device (separate browser context) has no enrollment and needs the master password', async ({ browser }) => {
    const first = await newUserWithVault(browser)
    await enable(first.page)
    await expect(first.page.getByTestId('biometric-settings')).toHaveAttribute('data-status', 'enrolled', { timeout: 30_000 })

    const second = await device(browser, (h) => (h.deviceId = 'synthetic-device-2'))
    const page = await second.context.newPage()
    await openApp(page, first.id, 'light', IOS)
    await expect(page.getByTestId('unlock')).toBeVisible()
    await expect(page.getByTestId('biometric-unlock')).toHaveCount(0)
    // ...and enrolling there requires the master password: a wrong one fails.
    await unlockViaUi(page)
    await expect(page.getByTestId('vault-list')).toBeVisible({ timeout: 30_000 })
    await settings(page)
    const dialog = await (async () => {
      await page.getByTestId('biometric-enable').click()
      await field(page, 'Master password').fill('not the master password!')
      await page.getByRole('dialog').getByRole('button', { name: 'Enable', exact: true }).click()
      return page.getByRole('dialog')
    })()
    await expect(dialog.getByText('Incorrect master password.')).toBeVisible({ timeout: 30_000 })
    expect(second.host.token).toBe('')
    await first.context.close()
    await second.context.close()
  })

  test('an enrollment whose device id changed is not usable', async ({ browser }) => {
    const { context, host, page, id } = await newUserWithVault(browser)
    await enable(page)
    await expect(page.getByTestId('biometric-settings')).toHaveAttribute('data-status', 'enrolled', { timeout: 30_000 })
    host.deviceId = 'a-different-device'
    const again = await context.newPage()
    await openApp(again, id, 'light', IOS)
    await expect(again.getByTestId('unlock')).toBeVisible()
    await expect(again.getByTestId('biometric-unlock')).toHaveCount(0)
    await expect(again.getByTestId('biometric-invalid-notice')).toBeVisible()
    await context.close()
  })
})

test.describe('removal and invalidation', () => {
  test('turning biometrics off removes the local record and the Telegram token at once', async ({ browser }) => {
    const { context, host, page } = await newUserWithVault(browser)
    await enable(page)
    await expect(page.getByTestId('biometric-settings')).toHaveAttribute('data-status', 'enrolled', { timeout: 30_000 })
    await page.getByRole('button', { name: 'Turn off' }).click()
    await page.getByRole('alertdialog').getByRole('button', { name: 'Turn off' }).click()
    await expect(page.getByTestId('biometric-settings')).toHaveAttribute('data-status', 'not_enrolled')
    expect(host.token).toBe('')
    expect(await page.evaluate<string>(`JSON.stringify({ ...localStorage })`)).not.toContain('kitty.bio')
    await lockNow(page)
    await expect(page.getByTestId('biometric-unlock')).toHaveCount(0)
    await context.close()
  })

  test('changing the master password invalidates this device\'s enrollment', async ({ browser }) => {
    const { context, host, page } = await newUserWithVault(browser)
    await enable(page)
    await expect(page.getByTestId('biometric-settings')).toHaveAttribute('data-status', 'enrolled', { timeout: 30_000 })
    const NEW = 'another synthetic passphrase!'
    await page.getByRole('button', { name: 'Change master password' }).click()
    await field(page, 'Current master password').fill(PASSWORD)
    await field(page, 'New master password').fill(NEW)
    await field(page, 'Confirm new master password').fill(NEW)
    await page.getByRole('dialog').getByRole('button', { name: 'Change password' }).click()
    await expect(page.getByText('Biometric unlock was turned off on this device')).toBeVisible({ timeout: 30_000 })
    expect(host.token).toBe('')
    await expect(page.getByTestId('biometric-settings')).toHaveAttribute('data-status', 'not_enrolled')
    await lockNow(page)
    await expect(page.getByTestId('biometric-unlock')).toHaveCount(0)
    await unlockViaUi(page, NEW)
    await expect(page.getByTestId('vault-list')).toBeVisible({ timeout: 30_000 })
    await context.close()
  })

  test('re-enrolling replaces the old enrollment with independent key material', async ({ browser }) => {
    const { context, host, page, id } = await newUserWithVault(browser)
    await enable(page)
    await expect(page.getByTestId('biometric-settings')).toHaveAttribute('data-status', 'enrolled', { timeout: 30_000 })
    const first = { token: host.token, record: await page.evaluate<string>(`localStorage.getItem('kitty.bio.v1.' + ${JSON.stringify(String(id))})`) }
    await page.getByRole('button', { name: 'Replace…' }).click()
    await field(page, 'Master password').fill(PASSWORD)
    await page.getByRole('dialog').getByRole('button', { name: 'Enable', exact: true }).click()
    await expect(page.getByRole('dialog')).toHaveCount(0, { timeout: 30_000 })
    expect(host.token).not.toBe(first.token)
    expect(await page.evaluate<string>(`localStorage.getItem('kitty.bio.v1.' + ${JSON.stringify(String(id))})`)).not.toBe(first.record)
    await lockNow(page)
    await page.getByTestId('biometric-unlock-button').click()
    await expect(page.getByTestId('vault-list')).toBeVisible({ timeout: 30_000 })
    await context.close()
  })
})

test.describe('Telegram account takeover (end to end)', () => {
  test('a stolen Telegram session cannot unlock, enrol, or write; another device\'s biometrics do not transfer', async ({ browser }) => {
    // The victim has a vault with a record, biometrics enabled on their phone.
    const id = newTelegramId()
    const api = await apiLogin(id)
    await seedVault(api, [{ title: 'Victim Secret Title', password: 'victim-secret-pw' }])
    const victim = await device(browser)
    const victimPage = await victim.context.newPage()
    await openApp(victimPage, id, 'light', IOS)
    await unlockViaUi(victimPage)
    await expect(victimPage.getByTestId('vault-list')).toBeVisible({ timeout: 30_000 })
    await enable(victimPage)
    await expect(victimPage.getByTestId('biometric-settings')).toHaveAttribute('data-status', 'enrolled', { timeout: 30_000 })

    // The attacker holds valid Telegram initData for the account, on their own device with their own biometrics.
    const attacker = await device(browser, (h) => (h.deviceId = 'attacker-device'))
    const seen = spyOnLeaks(attacker.context)
    const page = await attacker.context.newPage()
    await openApp(page, id, 'light', IOS)
    await expect(page.getByTestId('unlock')).toBeVisible() // authenticated, still locked
    await expect(page.getByTestId('biometric-unlock')).toHaveCount(0) // their biometrics are not enrolled for this vault
    await expect(page.locator('body')).not.toContainText('Victim Secret Title')
    // They can try passwords; none of them works, and nothing is revealed.
    for (const guess of ['password123456', 'victim-secret-pw', 'let me in please']) {
      await unlockViaUi(page, guess)
      await expect(page.getByText('Incorrect master password.')).toBeVisible({ timeout: 30_000 })
    }
    await expect(page.locator('body')).not.toContainText('Victim Secret Title')
    expect(attacker.host.token).toBe('')
    expectNoLeak(seen, ['Victim Secret Title'])

    // Via the API with the stolen session: ciphertext is readable, every mutation is refused.
    const entries = (await (await api.get('/api/vault/entries')).json()) as { entries: { id: string; revision: number; envelope: string }[] }
    expect(entries.entries).toHaveLength(1)
    expect(JSON.stringify(entries)).not.toContain('Victim Secret Title')
    const target = entries.entries[0]!
    const del = await api.delete(`/api/vault/entries/${target.id}?expectedRevision=${target.revision}`)
    expect(del.status()).toBe(403)
    const put = await api.put(`/api/vault/entries/${target.id}`, { data: { envelope: target.envelope, expectedRevision: target.revision } })
    expect(put.status()).toBe(403)
    const stillThere = (await (await api.get('/api/vault/entries')).json()) as { entries: unknown[] }
    expect(stillThere.entries).toHaveLength(1)

    await victim.context.close()
    await attacker.context.close()
  })
})
