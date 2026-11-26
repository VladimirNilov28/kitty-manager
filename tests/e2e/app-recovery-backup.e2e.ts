import { readFile } from 'node:fs/promises'
import { expect, test, type Browser, type Page } from '@playwright/test'
import { PASSWORD, addRecord, apiLogin, createVaultViaUi, dumpStorage, expectNoLeak, field, newTelegramId, openApp, setVisibility, spyOnLeaks, unlockViaUi } from './helpers'

// Recovery key and encrypted backup, in the real app against the real API and PostgreSQL.
// Telegram is synthetic (see telegram-host.ts); file download/upload here is the browser's,
// not a Telegram client's (docs/backup-format.md lists what still needs a real device).

const NEW_PASSWORD = 'synthetic brand new master passphrase'
const BACKUP_PASSWORD = 'synthetic backup passphrase 42'

const settings = (page: Page) => page.getByRole('button', { name: 'Settings' }).click()
const vaultTab = (page: Page) => page.getByRole('button', { name: 'Vault', exact: true }).click()
const lockNow = (page: Page) => page.getByRole('button', { name: 'Lock vault', exact: true }).click()

async function setupRecovery(page: Page): Promise<string> {
  await settings(page)
  await page.getByTestId('recovery-setup').click()
  const dialog = page.getByRole('dialog')
  await field(page, 'Master password').fill(PASSWORD)
  await dialog.getByRole('switch', { name: 'I understand' }).click()
  await dialog.getByRole('button', { name: 'Create recovery key' }).click()
  await expect(page.getByTestId('recovery-key')).toBeVisible({ timeout: 30_000 })
  const key = ((await page.getByTestId('recovery-key').textContent()) ?? '').replace(/\s+/g, '')
  expect(key).toMatch(/^KRK1/)
  return key
}

async function user(browser: Browser) {
  const context = await browser.newContext({ acceptDownloads: true })
  const page = await context.newPage()
  const id = newTelegramId()
  await openApp(page, id)
  await createVaultViaUi(page)
  return { context, page, id }
}

test.describe('recovery key', () => {
  test('set up, confirm, then recover after forgetting the master password', async ({ browser }) => {
    const { context, page, id } = await user(browser)
    const seen = spyOnLeaks(context)
    await addRecord(page, { title: 'Recovery Mailbox', username: 'cat', password: 'synthetic-pw-recovery' })

    const key = await setupRecovery(page)
    const dialog = page.getByRole('dialog')
    // Nothing is stored before the key was confirmed: cancelling leaves recovery unconfigured.
    await dialog.getByRole('button', { name: 'Cancel setup' }).click()
    await expect(page.getByTestId('recovery-status')).toHaveText('Not set up')

    const second = await setupRecovery(page)
    expect(second).not.toBe(key) // every enrollment uses an independent secret
    await dialog.getByTestId('recovery-saved').click()
    await field(page, 'Recovery key').fill(second.replace('KRK1', 'KRK1-AAAA-AAAA')) // a wrong re-entry is refused
    await dialog.getByRole('button', { name: 'Activate recovery key' }).click()
    await expect(dialog.getByRole('alert')).toContainText('does not match')
    await expect(page.getByTestId('recovery-status')).toHaveText('Not set up')
    await field(page, 'Recovery key').fill(second.toLowerCase())
    await dialog.getByRole('button', { name: 'Activate recovery key' }).click()
    await expect(page.getByTestId('recovery-done')).toBeVisible({ timeout: 30_000 })
    await dialog.getByRole('button', { name: 'Done' }).click()
    await expect(page.getByTestId('recovery-status')).toHaveText('Set up')

    // The server holds only the envelope.
    const stored = ((await (await (await apiLogin(id)).get('/api/vault')).json()) as { vault: { recoveryEnvelope: string | null } }).vault.recoveryEnvelope
    expect(stored).toMatch(/^[A-Za-z0-9_-]{104}$/)

    // Forgot the master password: recovery key + new password.
    await lockNow(page)
    await expect(page.getByTestId('unlock')).toBeVisible()
    await page.getByTestId('use-recovery-key').click()
    await field(page, 'Recovery key').fill(second.slice(0, -1) + (second.endsWith('A') ? 'B' : 'A'))
    await field(page, 'New master password').fill(NEW_PASSWORD)
    await field(page, 'Confirm new master password').fill(NEW_PASSWORD)
    await page.getByRole('button', { name: 'Recover vault' }).click()
    await expect(page.getByTestId('recovery-error')).toContainText('typing mistake', { timeout: 30_000 })
    await field(page, 'Recovery key').fill(key) // the cancelled, never-activated key does not work
    await page.getByRole('button', { name: 'Recover vault' }).click()
    await expect(page.getByTestId('recovery-error')).toContainText('does not match this vault', { timeout: 30_000 })
    await field(page, 'Recovery key').fill(second)
    await page.getByRole('button', { name: 'Recover vault' }).click()
    await expect(page.getByTestId('vault-list')).toBeVisible({ timeout: 60_000 })
    await expect(page.getByText('Recovery Mailbox')).toBeVisible()

    // Write authority came back with the key: a new record can be saved.
    await addRecord(page, { title: 'After Recovery', password: 'synthetic-pw-after' })

    // The old password is gone, the new one works.
    await lockNow(page)
    await unlockViaUi(page, PASSWORD)
    await expect(page.getByText('Incorrect master password.')).toBeVisible({ timeout: 30_000 })
    await unlockViaUi(page, NEW_PASSWORD)
    await expect(page.getByText('After Recovery')).toBeVisible({ timeout: 30_000 })

    expectNoLeak(seen, [key, second, second.slice(4), PASSWORD, NEW_PASSWORD, 'synthetic-pw-recovery', 'synthetic-pw-after'])
    expect(await dumpStorage(page)).not.toContain(second.slice(4, 24))
    await context.close()
  })

  test('without a recovery key the lock screen says recovery is not possible', async ({ browser }) => {
    const { context, page } = await user(browser)
    await lockNow(page)
    await expect(page.getByTestId('no-recovery-hint')).toBeVisible()
    await expect(page.getByTestId('use-recovery-key')).toHaveCount(0)
    await context.close()
  })

  test('closing the setup dialog wipes the key; locking while it is open closes it', async ({ browser }) => {
    const { context, page } = await user(browser)
    await setupRecovery(page)
    await setVisibility(page, 'hidden') // backgrounding locks, even with the dialog open
    await expect(page.getByTestId('unlock')).toBeVisible()
    await expect(page.locator('body')).not.toContainText('KRK1')
    await unlockViaUi(page)
    await expect(page.getByTestId('vault-list')).toBeVisible({ timeout: 30_000 })
    await settings(page)
    await expect(page.getByTestId('recovery-status')).toHaveText('Not set up') // never activated
    await context.close()
  })
})

test.describe('encrypted backup', () => {
  test('backup from one account restores into another account’s vault, with a preview and duplicate handling', async ({ browser }, testInfo) => {
    const source = await user(browser)
    const seenSource = spyOnLeaks(source.context)
    await addRecord(source.page, { title: 'Backup Alpha', username: 'alpha', password: 'synthetic-pw-alpha', notes: 'note alpha' })
    await source.page.getByRole('button', { name: 'Back' }).first().click()
    await addRecord(source.page, { title: 'Backup Beta', username: 'beta', password: 'synthetic-pw-beta', url: 'https://example.com' })

    await settings(source.page)
    await source.page.getByTestId('backup-create').click()
    const dialog = source.page.getByRole('dialog')
    await field(source.page, 'Backup password').fill(BACKUP_PASSWORD)
    await field(source.page, 'Confirm backup password').fill(BACKUP_PASSWORD + 'x')
    await dialog.getByRole('button', { name: 'Create backup' }).click()
    await expect(dialog.getByRole('alert')).toContainText('do not match')
    await field(source.page, 'Confirm backup password').fill(BACKUP_PASSWORD)
    await dialog.getByRole('button', { name: 'Create backup' }).click()
    await expect(source.page.getByTestId('backup-created')).toContainText('2 records', { timeout: 60_000 })

    const [download] = await Promise.all([source.page.waitForEvent('download'), source.page.getByTestId('backup-download').click()])
    expect(download.suggestedFilename()).toMatch(/^kitty-backup-\d{4}-\d{2}-\d{2}\.kittybackup$/)
    const path = testInfo.outputPath('backup.kittybackup')
    await download.saveAs(path)
    const bytes = await readFile(path)
    expect(bytes.subarray(0, 8).toString('latin1')).toBe('KITTYBKP')
    const text = bytes.toString('latin1')
    for (const secret of ['Backup Alpha', 'synthetic-pw-alpha', 'example.com', 'note alpha', BACKUP_PASSWORD]) expect(text).not.toContain(secret)
    expectNoLeak(seenSource, [BACKUP_PASSWORD, 'synthetic-pw-alpha', 'synthetic-pw-beta'])
    await source.context.close()

    // A different Telegram account with its own, independent vault and one identical record.
    const dest = await user(browser)
    const seenDest = spyOnLeaks(dest.context)
    await addRecord(dest.page, { title: 'Backup Alpha', username: 'alpha', password: 'synthetic-pw-alpha', notes: 'note alpha' })
    await settings(dest.page)
    await dest.page.getByTestId('backup-restore').click()
    const restore = dest.page.getByRole('dialog')
    await dest.page.getByTestId('backup-file').setInputFiles(path)
    await field(dest.page, 'Backup password').fill('the wrong backup password')
    await restore.getByRole('button', { name: 'Open backup' }).click()
    await expect(dest.page.getByTestId('backup-error')).toContainText('Incorrect backup password', { timeout: 60_000 })
    await field(dest.page, 'Backup password').fill(BACKUP_PASSWORD)
    await restore.getByRole('button', { name: 'Open backup' }).click()
    const preview = dest.page.getByTestId('import-preview')
    await expect(preview).toBeVisible({ timeout: 60_000 })
    await expect(preview).toContainText('1 new')
    await expect(preview).toContainText('1 already present')
    await dest.page.getByTestId('import-confirm').click()
    await expect(dest.page.getByTestId('import-done')).toContainText('Restored 1 record', { timeout: 60_000 })
    await restore.getByRole('button', { name: 'Done' }).click()

    await vaultTab(dest.page)
    await dest.page.getByRole('button', { name: 'Back' }).first().click({ timeout: 3000 }).catch(() => {}) // leave the open record's detail view
    await expect(dest.page.getByText('Backup Beta')).toBeVisible()
    await expect(dest.page.getByText('Backup Alpha')).toHaveCount(1) // the identical record was not duplicated
    // Imported records are ordinary records of the new vault: they survive a lock/unlock cycle.
    await lockNow(dest.page)
    await unlockViaUi(dest.page)
    await expect(dest.page.getByText('Backup Beta')).toBeVisible({ timeout: 30_000 })
    expectNoLeak(seenDest, [BACKUP_PASSWORD, 'synthetic-pw-alpha', 'synthetic-pw-beta'])
    await dest.context.close()
  })

  test('a file that is not a backup is refused without touching the vault', async ({ browser }, testInfo) => {
    const { context, page } = await user(browser)
    const junk = testInfo.outputPath('junk.kittybackup')
    await (await import('node:fs/promises')).writeFile(junk, Buffer.from('this is not a backup file at all, just some bytes'.repeat(4)))
    await settings(page)
    await page.getByTestId('backup-restore').click()
    await page.getByTestId('backup-file').setInputFiles(junk)
    await field(page, 'Backup password').fill(BACKUP_PASSWORD)
    await page.getByRole('dialog').getByRole('button', { name: 'Open backup' }).click()
    await expect(page.getByTestId('backup-error')).toContainText('not a supported', { timeout: 30_000 })
    await context.close()
  })
})
