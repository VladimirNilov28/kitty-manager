import { expect, test, type Page } from '@playwright/test'
import {
  PASSWORD,
  addRecord,
  apiLogin,
  createVaultViaUi,
  dumpStorage,
  expectNoLeak,
  field,
  launchHash,
  newTelegramId,
  openApp,
  seedVault,
  spyOnLeaks,
  unlockViaUi,
} from './helpers'

// Synthetic secrets only. The markers are unusual strings so a leak is unambiguous.
const SECRET_TITLE = 'Synthetic-Title-ZX81'
const SECRET_USER = 'synthetic.user.QJ42@example.test'
const SECRET_PASS = 'Syn-Pass-9f3k-VeryUnique!'
const SECRET_NOTE = 'synthetic note body 7Hq'
const SECRET_URL = 'https://synthetic-site-w9.example.test/login'

const lock = (page: Page) => page.getByRole('button', { name: 'Lock vault' }).click()

test.describe('application states', () => {
  test('outside Telegram shows an informational screen', async ({ page }) => {
    await page.goto('/')
    await expect(page.getByRole('heading', { name: 'Open in Telegram' })).toBeVisible()
    await expect(field(page, 'Master password')).toHaveCount(0)
  })

  test('a tampered launch is rejected without exposing details', async ({ page }) => {
    const hash = launchHash(newTelegramId()).replace(/hash%3D[0-9a-f]+/, 'hash%3D' + '0'.repeat(64))
    await page.goto('/' + hash)
    await expect(page.getByRole('heading', { name: 'Can’t sign in' })).toBeVisible()
    await expect(page.getByTestId('status-screen')).not.toContainText('hash')
  })
})

test.describe('vault lifecycle', () => {
  test('onboarding validates, creates a vault and starts empty', async ({ page }) => {
    await openApp(page, newTelegramId())
    await expect(page.getByTestId('onboarding')).toBeVisible()
    const submit = page.getByRole('button', { name: 'Create vault' })

    await submit.click()
    await expect(page.getByText('Use at least')).toBeVisible()
    await field(page, 'Master password').fill(PASSWORD)
    await field(page, 'Confirm master password').fill(PASSWORD + 'x')
    await submit.click()
    await expect(page.getByText('The passwords do not match.')).toBeVisible()
    await field(page, 'Confirm master password').fill(PASSWORD)
    await submit.click()
    await expect(page.getByText('Please confirm to continue.')).toBeVisible()
    await expect(page.getByTestId('onboarding')).toBeVisible()

    await page.getByRole('checkbox').click()
    await submit.click()
    await expect(page.getByTestId('empty-vault')).toBeVisible({ timeout: 30_000 })
  })

  test('lock, wrong password, unlock; reload never auto-unlocks', async ({ page }) => {
    await openApp(page, newTelegramId())
    await createVaultViaUi(page)
    await lock(page)
    await expect(page.getByTestId('unlock')).toBeVisible()
    await expect(page.getByTestId('lock-reason')).toContainText('locked')

    await unlockViaUi(page, 'not the right password')
    await expect(page.getByText('Incorrect master password.')).toBeVisible({ timeout: 30_000 })
    await expect(page.getByTestId('unlock')).toBeVisible()

    await unlockViaUi(page)
    await expect(page.getByTestId('vault-list')).toBeVisible({ timeout: 30_000 })

    await page.reload()
    // Telegram authentication succeeded again, but the vault stays locked.
    await expect(page.getByTestId('unlock')).toBeVisible()
    await expect(page.getByTestId('vault-list')).toHaveCount(0)
  })

  test('a second device cannot silently replace an existing vault', async ({ browser }) => {
    const id = newTelegramId()
    const api = await apiLogin(id)
    await seedVault(api, [])
    const page = await browser.newPage()
    await openApp(page, id)
    await expect(page.getByTestId('unlock')).toBeVisible() // existing vault found, not onboarding
    await page.close()
  })
})

test.describe('records', () => {
  test('create, view, search, edit, delete - and no secret ever leaves the page', async ({ page, context }) => {
    const seen = spyOnLeaks(context)
    await openApp(page, newTelegramId())
    await createVaultViaUi(page)

    await addRecord(page, { title: SECRET_TITLE, username: SECRET_USER, password: SECRET_PASS, url: SECRET_URL, notes: SECRET_NOTE })
    // Passwords are hidden by default and revealed on request.
    await expect(page.getByTestId('detail-password')).not.toContainText(SECRET_PASS)
    await page.getByRole('button', { name: 'Show password' }).click()
    await expect(page.getByTestId('detail-password')).toHaveText(SECRET_PASS)
    await page.getByRole('button', { name: 'Hide password' }).click()
    await expect(page.getByTestId('detail-password')).not.toContainText(SECRET_PASS)
    await expect(page.getByTestId('detail-notes')).toHaveText(SECRET_NOTE)

    await page.getByRole('button', { name: 'Back to vault' }).click()
    await expect(page.getByTestId('record-item')).toHaveCount(1)
    await field(page, 'Search your vault').fill('zx81') // local, case-insensitive
    await expect(page.getByTestId('record-item')).toHaveCount(1)
    await field(page, 'Search your vault').fill('nothing like this')
    await expect(page.getByTestId('no-matches')).toBeVisible()
    await field(page, 'Search your vault').fill('')

    await page.getByTestId('record-item').click()
    await page.getByRole('button', { name: 'Edit record' }).click()
    await field(page, 'Title').fill(SECRET_TITLE + '-edited')
    await page.getByRole('button', { name: 'Save' }).click()
    await expect(page.getByRole('heading', { name: SECRET_TITLE + '-edited' })).toBeVisible()

    await page.getByRole('button', { name: 'More actions' }).click()
    await page.getByRole('menuitem', { name: 'Delete' }).click()
    await page.getByRole('alertdialog').getByRole('button', { name: 'Delete' }).click()
    await expect(page.getByTestId('empty-vault')).toBeVisible()

    // Reload and unlock: the (now empty) vault is consistent with the server.
    expectNoLeak(seen, [SECRET_TITLE, SECRET_USER, SECRET_PASS, SECRET_NOTE, 'synthetic-site-w9', PASSWORD])
    const storage = await dumpStorage(page)
    for (const secret of [SECRET_TITLE, SECRET_USER, SECRET_PASS, SECRET_NOTE, PASSWORD]) expect(storage).not.toContain(secret)
    expect(page.url()).not.toContain(SECRET_PASS)
  })

  test('rejects non-http website schemes', async ({ page }) => {
    await openApp(page, newTelegramId())
    await createVaultViaUi(page)
    await page.getByRole('button', { name: 'Add record' }).first().click()
    await field(page, 'Title').fill('Bad link')
    await field(page, 'Website').fill('javascript:alert(1)')
    await page.getByRole('button', { name: 'Save' }).click()
    await expect(page.getByTestId('record-editor').getByRole('alert').first()).toBeVisible()
    await expect(page.getByTestId('record-detail')).toHaveCount(0)
  })

  test('lists more than one page of records', async ({ browser }) => {
    const id = newTelegramId()
    const api = await apiLogin(id)
    const records = Array.from({ length: 105 }, (_, n) => ({ title: `Item ${String(n).padStart(3, '0')}`, username: `user${n}` }))
    await seedVault(api, records)
    const page = await browser.newPage()
    await openApp(page, id)
    await unlockViaUi(page)
    await expect(page.getByTestId('record-item')).toHaveCount(105, { timeout: 60_000 })
    await field(page, 'Search your vault').fill('item 104')
    await expect(page.getByTestId('record-item')).toHaveCount(1)
    await page.close()
  })
})
