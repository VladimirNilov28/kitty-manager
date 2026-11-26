import { mkdirSync } from 'node:fs'
import { expect, test } from '@playwright/test'
import { PASSWORD, apiLogin, field, launchHash, newTelegramId, seedVault } from './helpers'
import { BiometricHost, installBiometricHost } from './telegram-host'

// Design review screenshots (synthetic data). Opt in: SCREENSHOTS=1 bun run test:e2e -g screenshots
const OUT = 'docs/screenshots'
test.skip(!process.env.SCREENSHOTS, 'set SCREENSHOTS=1 to regenerate docs/screenshots')
test.skip(({ browserName }) => browserName !== 'chromium', 'screenshots are taken in Chromium only')

const RECORDS = [
  { title: 'Mailbox', username: 'kitty@example.test', password: 'synthetic-1', url: 'https://mail.example.test' },
  { title: 'Bank', username: 'k.cat', password: 'synthetic-2', url: 'https://bank.example.test' },
  { title: 'Streaming', username: 'kitty.watch', password: 'synthetic-3', url: 'https://tv.example.test', notes: 'Family plan' },
  { title: 'Forum', username: '', password: 'synthetic-4' },
]

const SIZES = {
  mobile: { width: 390, height: 844 },
  desktop: { width: 1100, height: 760 },
} as const

for (const scheme of ['light', 'dark'] as const) {
  for (const [name, viewport] of Object.entries(SIZES)) {
    test(`screenshots ${name} ${scheme}`, async ({ browser }) => {
      mkdirSync(OUT, { recursive: true })
      const context = await browser.newContext({ viewport, colorScheme: scheme, deviceScaleFactor: 2 })
      let page = await context.newPage()
      const shot = (id: string) => page.screenshot({ path: `${OUT}/${name}-${scheme}-${id}.png` })

      // Onboarding for a user without a vault.
      await page.goto('/' + launchHash(newTelegramId(), scheme))
      await expect(page.getByTestId('onboarding')).toBeVisible()
      await field(page, 'Master password').fill('kitty-cat-tuna-party')
      await shot('onboarding')

      // Seeded vault: unlock, list, detail, editor, generator, settings.
      const id = newTelegramId()
      await seedVault(await apiLogin(id), RECORDS)
      await page.close()
      page = await context.newPage() // a hash-only navigation would not restart the app
      await page.goto('/' + launchHash(id, scheme))
      await expect(page.getByTestId('unlock')).toBeVisible()
      await shot('unlock')
      await field(page, 'Master password').fill(PASSWORD)
      await page.getByRole('button', { name: 'Unlock', exact: true }).click()
      await expect(page.getByTestId('record-item')).toHaveCount(RECORDS.length)
      await shot('vault')
      await page.getByTestId('record-item').first().click()
      await expect(page.getByTestId('record-detail')).toBeVisible()
      await shot('detail')
      await page.getByRole('button', { name: 'Edit record' }).first().click()
      await expect(page.getByTestId('record-editor')).toBeVisible()
      await shot('editor')
      await page.getByRole('button', { name: 'Cancel and go back' }).click()
      await page.getByRole('button', { name: 'Back to vault' }).click()
      await page.getByRole('button', { name: 'Generator' }).click()
      await expect(page.getByTestId('generator-page')).toBeVisible()
      await shot('generator')
      await page.getByRole('button', { name: 'Settings' }).click()
      await expect(page.getByTestId('settings')).toBeVisible()
      await shot('settings')
      await context.close()
    })
  }
}


// Phase 6 screens, rendered against the SYNTHETIC Telegram host (not a real biometric device).
for (const scheme of ['light', 'dark'] as const) {
  test(`screenshots biometrics ${scheme}`, async ({ browser }) => {
    mkdirSync(OUT, { recursive: true })
    const viewport = SIZES.mobile
    const open = async (configure: (h: BiometricHost) => void = () => {}, options: { version?: string; platform?: string } = { platform: 'ios' }) => {
      const context = await browser.newContext({ viewport, colorScheme: scheme, deviceScaleFactor: 2 })
      const host = await installBiometricHost(context)
      configure(host)
      const page = await context.newPage()
      return { context, host, page, shot: (id: string) => page.screenshot({ path: `${OUT}/biometrics-${scheme}-${id}.png` }), options }
    }
    const settings = (page: import('@playwright/test').Page) => page.getByRole('button', { name: 'Settings' }).click()

    // Supported device: enroll sheet, enrolled settings, biometric unlock, password fallback.
    {
      const { context, page, shot, options } = await open()
      const id = newTelegramId()
      await seedVault(await apiLogin(id), RECORDS)
      await page.goto('/' + launchHash(id, scheme, options))
      await field(page, 'Master password').fill(PASSWORD)
      await page.getByRole('button', { name: 'Unlock', exact: true }).click()
      await expect(page.getByTestId('record-item')).toHaveCount(RECORDS.length, { timeout: 30_000 })
      await settings(page)
      await expect(page.getByTestId('biometric-enable')).toBeVisible()
      await shot('settings-off')
      await page.getByTestId('biometric-enable').click()
      await field(page, 'Master password').fill(PASSWORD)
      await page.waitForTimeout(600) // let the sheet's open animation finish
      await shot('enroll')
      await page.getByRole('dialog').getByRole('button', { name: 'Enable', exact: true }).click()
      await expect(page.getByTestId('biometric-settings')).toHaveAttribute('data-status', 'enrolled', { timeout: 30_000 })
      await page.waitForTimeout(600) // let the success toast settle
      await shot('settings-enrolled')
      await page.getByRole('button', { name: 'Lock vault', exact: true }).click()
      await expect(page.getByTestId('biometric-unlock')).toBeVisible()
      await shot('unlock')
      await page.getByRole('button', { name: 'Use master password' }).click()
      await shot('unlock-password')
      await context.close()
    }

    // Unsupported client (Bot API < 7.2).
    {
      const { context, page, shot } = await open(() => {}, { version: '7.0', platform: 'android' })
      const id = newTelegramId()
      await seedVault(await apiLogin(id), RECORDS)
      await page.goto('/' + launchHash(id, scheme, { version: '7.0', platform: 'android' }))
      await field(page, 'Master password').fill(PASSWORD)
      await page.getByRole('button', { name: 'Unlock', exact: true }).click()
      await expect(page.getByTestId('record-item')).toHaveCount(RECORDS.length, { timeout: 30_000 })
      await settings(page)
      await expect(page.getByTestId('biometric-unsupported')).toBeVisible()
      await shot('unsupported')
      await context.close()
    }

    // Permission denied.
    {
      const { context, page, shot, options } = await open((h) => (h.grantAccess = false))
      const id = newTelegramId()
      await seedVault(await apiLogin(id), RECORDS)
      await page.goto('/' + launchHash(id, scheme, options))
      await field(page, 'Master password').fill(PASSWORD)
      await page.getByRole('button', { name: 'Unlock', exact: true }).click()
      await expect(page.getByTestId('record-item')).toHaveCount(RECORDS.length, { timeout: 30_000 })
      await settings(page)
      await page.getByTestId('biometric-enable').click()
      await field(page, 'Master password').fill(PASSWORD)
      await page.getByRole('dialog').getByRole('button', { name: 'Enable', exact: true }).click()
      await expect(page.getByText('Biometric access was not granted')).toBeVisible({ timeout: 30_000 })
      await page.waitForTimeout(600)
      await shot('enroll-denied')
      await page.getByRole('dialog').getByRole('button', { name: 'Cancel' }).click()
      await expect(page.getByTestId('biometric-denied')).toBeVisible()
      await shot('settings-denied')
      await context.close()
    }
  })
}

// Recovery key and Backup & Restore (Phase 7), same synthetic data.
for (const scheme of ['light', 'dark'] as const) {
  for (const [name, viewport] of Object.entries(SIZES)) {
    test(`screenshots recovery and backup ${name} ${scheme}`, async ({ browser }, testInfo) => {
      mkdirSync(OUT, { recursive: true })
      const context = await browser.newContext({ viewport, colorScheme: scheme, deviceScaleFactor: 2, acceptDownloads: true })
      const page = await context.newPage()
      const shot = (id: string) => page.screenshot({ path: `${OUT}/recovery-${name}-${scheme}-${id}.png` })
      const unlock = async (p: typeof page, id: number) => {
        await p.goto('/' + launchHash(id, scheme))
        await field(p, 'Master password').fill(PASSWORD)
        await p.getByRole('button', { name: 'Unlock', exact: true }).click()
        await expect(p.getByTestId('record-item')).toHaveCount(RECORDS.length, { timeout: 30_000 })
        await p.getByRole('button', { name: 'Settings' }).click()
      }

      const id = newTelegramId()
      await seedVault(await apiLogin(id), RECORDS)
      await unlock(page, id)
      await shot('settings')

      // Recovery key setup.
      await page.getByTestId('recovery-setup').click()
      await field(page, 'Master password').fill(PASSWORD)
      await page.getByRole('dialog').getByRole('switch', { name: 'I understand' }).click()
      await shot('setup-password')
      await page.getByRole('dialog').getByRole('button', { name: 'Create recovery key' }).click()
      await expect(page.getByTestId('recovery-key')).toBeVisible({ timeout: 30_000 })
      const key = ((await page.getByTestId('recovery-key').textContent()) ?? '').replace(/\s+/g, '')
      await shot('setup-key')
      await page.getByTestId('recovery-saved').click()
      await shot('setup-confirm')
      await field(page, 'Recovery key').fill(key)
      await page.getByRole('dialog').getByRole('button', { name: 'Activate recovery key' }).click()
      await expect(page.getByTestId('recovery-done')).toBeVisible({ timeout: 30_000 })
      await shot('setup-done')
      await page.getByRole('dialog').getByRole('button', { name: 'Done' }).click()

      // Backup creation.
      await page.getByTestId('backup-create').click()
      await field(page, 'Backup password').fill('synthetic backup passphrase')
      await field(page, 'Confirm backup password').fill('synthetic backup passphrase')
      await shot('backup-create')
      await page.getByRole('dialog').getByRole('button', { name: 'Create backup' }).click()
      await expect(page.getByTestId('backup-created')).toBeVisible({ timeout: 60_000 })
      await shot('backup-created')
      const [download] = await Promise.all([page.waitForEvent('download'), page.getByTestId('backup-download').click()])
      const file = testInfo.outputPath('shots.kittybackup')
      await download.saveAs(file)
      await page.getByRole('dialog').getByRole('button', { name: 'Done' }).click()

      // Restore into another account's vault that already holds one of the records.
      const other = await context.newPage()
      const otherId = newTelegramId()
      await seedVault(await apiLogin(otherId), [RECORDS[0]!, { title: 'Local only', password: 'synthetic-5' }])
      await other.goto('/' + launchHash(otherId, scheme))
      await field(other, 'Master password').fill(PASSWORD)
      await other.getByRole('button', { name: 'Unlock', exact: true }).click()
      await expect(other.getByTestId('record-item')).toHaveCount(2, { timeout: 30_000 })
      await other.getByRole('button', { name: 'Settings' }).click()
      await other.getByTestId('backup-restore').click()
      await other.getByTestId('backup-file').setInputFiles(file)
      await field(other, 'Backup password').fill('wrong backup password')
      await other.getByRole('dialog').getByRole('button', { name: 'Open backup' }).click()
      await expect(other.getByTestId('backup-error')).toBeVisible({ timeout: 60_000 })
      await other.screenshot({ path: `${OUT}/recovery-${name}-${scheme}-restore-error.png` })
      await field(other, 'Backup password').fill('synthetic backup passphrase')
      await other.getByRole('dialog').getByRole('button', { name: 'Open backup' }).click()
      await expect(other.getByTestId('import-preview')).toBeVisible({ timeout: 60_000 })
      await other.screenshot({ path: `${OUT}/recovery-${name}-${scheme}-import-preview.png` })
      await other.getByTestId('import-confirm').click()
      await expect(other.getByTestId('import-done')).toBeVisible({ timeout: 60_000 })
      await other.screenshot({ path: `${OUT}/recovery-${name}-${scheme}-import-done.png` })

      // Recovery access screen and a failure state.
      const fresh = await context.newPage()
      await fresh.goto('/' + launchHash(id, scheme))
      await expect(fresh.getByTestId('unlock')).toBeVisible()
      await fresh.getByTestId('use-recovery-key').click()
      await field(fresh, 'Recovery key').fill(key)
      await field(fresh, 'New master password').fill('kitty-cat-tuna-party-2')
      await fresh.screenshot({ path: `${OUT}/recovery-${name}-${scheme}-recover.png` })
      await field(fresh, 'Recovery key').fill(key.slice(0, -1) + (key.endsWith('A') ? 'B' : 'A'))
      await field(fresh, 'Confirm new master password').fill('kitty-cat-tuna-party-2')
      await fresh.getByRole('button', { name: 'Recover vault' }).click()
      await expect(fresh.getByTestId('recovery-error')).toBeVisible({ timeout: 30_000 })
      await fresh.screenshot({ path: `${OUT}/recovery-${name}-${scheme}-recover-error.png` })
      await context.close()
    })
  }
}
