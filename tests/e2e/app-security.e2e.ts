import { expect, test, type Page } from '@playwright/test'
import {
  PASSWORD,
  addRecord,
  apiLogin,
  createVaultViaUi,
  field,
  newTelegramId,
  openApp,
  seedUndecryptable,
  seedVault,
  setVisibility,
  unlockViaUi,
} from './helpers'

const unlockSeeded = async (page: Page, id: number) => {
  await openApp(page, id)
  await unlockViaUi(page)
  await expect(page.getByTestId('vault-list')).toBeVisible({ timeout: 30_000 })
}

test.describe('locking', () => {
  test('locks after the inactivity timeout; activity postpones it', async ({ page }) => {
    await page.clock.install()
    await openApp(page, newTelegramId())
    await createVaultViaUi(page)

    await page.clock.fastForward('00:50')
    await page.keyboard.press('Shift') // activity re-arms the one-minute timer
    await page.clock.fastForward('00:50')
    await expect(page.getByTestId('vault-list')).toBeVisible()
    await page.clock.fastForward('00:20')
    await expect(page.getByTestId('unlock')).toBeVisible()
    await expect(page.getByTestId('lock-reason')).toContainText('inactivity')
  })

  test('locks when the app goes to the background, unless disabled', async ({ page }) => {
    await openApp(page, newTelegramId())
    await createVaultViaUi(page)

    await setVisibility(page, 'hidden')
    await expect(page.getByTestId('unlock')).toBeVisible()
    await expect(page.getByTestId('lock-reason')).toContainText('background')
    await setVisibility(page, 'visible')
    await unlockViaUi(page)
    await expect(page.getByTestId('vault-list')).toBeVisible({ timeout: 30_000 })

    await page.getByRole('button', { name: 'Settings' }).click()
    await page.getByRole('switch', { name: 'Lock in the background' }).click()
    await setVisibility(page, 'hidden')
    await setVisibility(page, 'visible')
    await expect(page.getByTestId('settings')).toBeVisible()
    await expect(page.getByTestId('unlock')).toHaveCount(0)
  })

  test('locking while the unlock is still deriving the key keeps the vault locked', async ({ page }) => {
    await openApp(page, newTelegramId())
    await createVaultViaUi(page) // default Argon2id parameters (64 MiB)
    await page.getByRole('button', { name: 'Lock vault' }).click()
    await field(page, 'Master password').fill(PASSWORD)
    await page.getByRole('button', { name: 'Unlock', exact: true }).click()
    await setVisibility(page, 'hidden') // lock request arrives mid-derivation
    await page.waitForTimeout(3000)
    await expect(page.getByTestId('unlock')).toBeVisible()
    await expect(page.getByTestId('vault-list')).toHaveCount(0)
  })

  test('a late records response cannot repopulate a locked vault', async ({ browser }) => {
    const id = newTelegramId()
    await seedVault(await apiLogin(id), [{ title: 'Late-Arriving-Title' }])
    const page = await browser.newPage()
    await page.route('**/api/vault/entries?*', async (route) => {
      await new Promise((resolve) => setTimeout(resolve, 1500))
      await route.continue().catch(() => {})
    })
    await openApp(page, id)
    await unlockViaUi(page)
    await expect(page.getByTestId('records-loading')).toBeVisible({ timeout: 30_000 })
    await page.getByRole('button', { name: 'Lock vault' }).click()
    await page.waitForTimeout(2500)
    await expect(page.getByTestId('unlock')).toBeVisible()
    await expect(page.locator('body')).not.toContainText('Late-Arriving-Title')
    await page.close()
  })
})

test.describe('sessions and accounts', () => {
  test('an expired session locks the vault and clears the screen', async ({ page, context }) => {
    const id = newTelegramId()
    await seedVault(await apiLogin(id), [{ title: 'Expiring-Session-Title' }])
    await unlockSeeded(page, id)
    await expect(page.getByText('Expiring-Session-Title')).toBeVisible()

    await context.clearCookies() // what an expired or revoked session looks like to the browser
    await setVisibility(page, 'visible')
    await expect(page.getByRole('heading', { name: 'Session ended' })).toBeVisible()
    await expect(page.locator('body')).not.toContainText('Expiring-Session-Title')
  })

  test('a 401 from any request ends the session', async ({ page, context }) => {
    const id = newTelegramId()
    await seedVault(await apiLogin(id), [{ title: 'Another-Title' }])
    await unlockSeeded(page, id)
    await context.clearCookies()
    await page.getByRole('button', { name: 'Add record' }).first().click()
    await field(page, 'Title').fill('x')
    await page.getByRole('button', { name: 'Save' }).click()
    await expect(page.getByRole('heading', { name: 'Session ended' })).toBeVisible()
  })

  test('switching Telegram accounts resets everything secret', async ({ page, context }) => {
    const a = newTelegramId()
    const b = newTelegramId()
    await seedVault(await apiLogin(a), [{ title: 'Account-A-Private' }])
    await unlockSeeded(page, a)
    await expect(page.getByText('Account-A-Private')).toBeVisible()

    const other = await context.newPage() // same browser profile, different Telegram user
    await openApp(other, b)
    await expect(other.getByTestId('onboarding')).toBeVisible()

    await setVisibility(page, 'visible') // the first window is re-activated
    await expect(page.getByTestId('onboarding')).toBeVisible()
    await expect(page.locator('body')).not.toContainText('Account-A-Private')
  })

  test('two users have independent vaults', async ({ browser }) => {
    const alice = newTelegramId()
    const bob = newTelegramId()
    await seedVault(await apiLogin(alice), [{ title: 'Alice-Only-Record' }])

    const bobContext = await browser.newContext()
    const page = await bobContext.newPage()
    await openApp(page, bob)
    await createVaultViaUi(page, 'bob has a different master password')
    await expect(page.getByTestId('empty-vault')).toBeVisible()
    // Bob's API view contains nothing of Alice's.
    const entries = await page.evaluate<string>(`fetch('/api/vault/entries').then((r) => r.text())`)
    expect(entries).toContain('"entries":[]')
    await bobContext.close()

    // Alice's password does not open Bob's vault and vice versa.
    const aliceContext = await browser.newContext()
    const alicePage = await aliceContext.newPage()
    await openApp(alicePage, alice)
    await unlockViaUi(alicePage, 'bob has a different master password')
    await expect(alicePage.getByText('Incorrect master password.')).toBeVisible({ timeout: 30_000 })
    await aliceContext.close()
  })
})

test.describe('concurrency and failures', () => {
  test('a conflicting edit shows both versions and never overwrites silently', async ({ browser }) => {
    const id = newTelegramId()
    await seedVault(await apiLogin(id), [{ title: 'Shared', username: 'original', password: 'p-original' }])
    const context = await browser.newContext()
    const a = await context.newPage()
    const b = await context.newPage()
    for (const page of [a, b]) {
      await unlockSeeded(page, id)
      await page.getByTestId('record-item').click()
      await page.getByRole('button', { name: 'Edit record' }).first().click()
    }
    await field(a, 'Title').fill('Edited on A')
    await a.getByRole('button', { name: 'Save' }).click()
    await expect(a.getByRole('heading', { name: 'Edited on A' })).toBeVisible()

    await field(b, 'Title').fill('Edited on B')
    await field(b, 'Username').fill('changed on B')
    await b.getByRole('button', { name: 'Save' }).click()
    await expect(b.getByRole('dialog', { name: 'This record changed elsewhere' })).toBeVisible()
    const diff = b.getByTestId('conflict-diff')
    await expect(diff).toContainText('Edited on A')
    await expect(diff).toContainText('Edited on B')

    await b.getByRole('button', { name: 'Keep latest' }).click()
    await expect(b.getByRole('heading', { name: 'Edited on A' })).toBeVisible()

    // Now the other way round: B deliberately overwrites.
    await b.getByRole('button', { name: 'Edit record' }).first().click()
    await a.getByRole('button', { name: 'Edit record' }).first().click()
    await field(a, 'Title').fill('A again')
    await a.getByRole('button', { name: 'Save' }).click()
    await expect(a.getByRole('heading', { name: 'A again' })).toBeVisible()
    await field(b, 'Title').fill('B wins')
    await b.getByRole('button', { name: 'Save' }).click()
    await b.getByRole('button', { name: 'Overwrite with mine' }).click()
    await expect(b.getByRole('heading', { name: 'B wins' })).toBeVisible()
    await context.close()
  })

  test('deleting a record that changed elsewhere asks first', async ({ browser }) => {
    const id = newTelegramId()
    await seedVault(await apiLogin(id), [{ title: 'Doomed' }])
    const context = await browser.newContext()
    const a = await context.newPage()
    const b = await context.newPage()
    for (const page of [a, b]) {
      await unlockSeeded(page, id)
      await page.getByTestId('record-item').click()
    }
    await a.getByRole('button', { name: 'Edit record' }).first().click()
    await field(a, 'Title').fill('Changed meanwhile')
    await a.getByRole('button', { name: 'Save' }).click()
    await expect(a.getByRole('heading', { name: 'Changed meanwhile' })).toBeVisible()

    await b.getByRole('button', { name: 'More actions' }).click()
    await b.getByRole('menuitem', { name: 'Delete' }).click()
    await b.getByRole('alertdialog').getByRole('button', { name: 'Delete' }).click()
    await expect(b.getByRole('dialog', { name: 'This record changed elsewhere' })).toBeVisible()
    await b.getByRole('button', { name: 'Keep record' }).click()
    await expect(b.getByRole('heading', { name: 'Changed meanwhile' })).toBeVisible()
    await context.close()
  })

  test('network and server failures are reported and recoverable', async ({ browser }) => {
    const id = newTelegramId()
    await seedVault(await apiLogin(id), [{ title: 'Existing' }])
    const page = await browser.newPage()
    let mode: 'ok' | 'offline' | 'error' = 'offline'
    await page.route('**/api/vault/entries**', async (route) => {
      if (mode === 'offline') return route.abort('connectionrefused')
      if (mode === 'error' && route.request().method() !== 'GET') return route.fulfill({ status: 500, body: '{"error":"internal_error"}' })
      return route.continue()
    })
    await openApp(page, id)
    await unlockViaUi(page)
    await expect(page.getByText('Your records could not be loaded.')).toBeVisible({ timeout: 30_000 })
    mode = 'ok'
    await page.getByRole('button', { name: 'Try again' }).click()
    await expect(page.getByTestId('record-item')).toHaveCount(1)

    await page.getByRole('button', { name: 'Add record' }).first().click()
    await field(page, 'Title').fill('New one')
    mode = 'offline'
    await page.getByRole('button', { name: 'Save' }).click()
    await expect(page.getByText('No connection. Your changes are still here')).toBeVisible()
    await expect(field(page, 'Title')).toHaveValue('New one') // nothing lost
    mode = 'error'
    await page.getByRole('button', { name: 'Save' }).click()
    await expect(page.getByText('Could not save. Please try again.')).toBeVisible()
    mode = 'ok'
    await page.getByRole('button', { name: 'Save' }).click()
    await expect(page.getByRole('heading', { name: 'New one' })).toBeVisible()
    await page.close()
  })

  test('records that cannot be decrypted are flagged, never shown', async ({ browser }) => {
    const id = newTelegramId()
    const api = await apiLogin(id)
    const seeded = await seedVault(api, [{ title: 'Readable' }])
    await seedUndecryptable(api, seeded)
    const page = await browser.newPage()
    await unlockSeeded(page, id)
    await expect(page.getByTestId('decrypt-warning')).toBeVisible()
    await expect(page.getByTestId('record-item')).toHaveCount(2)
    await page.getByText('Can’t decrypt this record').click()
    await expect(page.getByRole('alert')).toContainText('could not be decrypted')
    await page.getByRole('button', { name: 'Delete record' }).click()
    await page.getByRole('alertdialog').getByRole('button', { name: 'Delete' }).click()
    await expect(page.getByTestId('record-item')).toHaveCount(1)
    await page.close()
  })
})

test.describe('master password rotation', () => {
  test('the new password unlocks, the old one no longer does', async ({ page }) => {
    const NEW = 'a brand new synthetic passphrase'
    await openApp(page, newTelegramId())
    await createVaultViaUi(page)
    await page.getByRole('button', { name: 'Settings' }).click()
    await page.getByRole('button', { name: 'Change master password' }).click()
    const dialog = page.getByRole('dialog', { name: 'Change master password' })
    await field(page, 'Current master password').fill('wrong current password!')
    await field(page, 'New master password').fill(NEW)
    await field(page, 'Confirm new master password').fill(NEW)
    await dialog.getByRole('button', { name: 'Change password' }).click()
    await expect(dialog.getByText('The current master password is incorrect.')).toBeVisible({ timeout: 30_000 })

    await field(page, 'Current master password').fill(PASSWORD)
    await dialog.getByRole('button', { name: 'Change password' }).click()
    await expect(page.getByText('Master password changed')).toBeVisible({ timeout: 30_000 })

    await page.getByRole('button', { name: 'Lock vault', exact: true }).click()
    await unlockViaUi(page, PASSWORD)
    await expect(page.getByText('Incorrect master password.')).toBeVisible({ timeout: 30_000 })
    await unlockViaUi(page, NEW)
    await expect(page.getByTestId('vault-list')).toBeVisible({ timeout: 30_000 })
  })
})

test.describe('write protection (Telegram account takeover)', () => {
  test('a stolen session cannot write; the app, which holds the write key, still can', async ({ page }) => {
    const id = newTelegramId()
    const api = await apiLogin(id)
    await seedVault(api, [{ title: 'Old record' }], PASSWORD)
    await unlockSeeded(page, id)

    // An unsigned write (what a stolen session can do) is refused, the app still works.
    const entries = (await (await api.get('/api/vault/entries')).json()) as { entries: { id: string; revision: number }[] }
    const target = entries.entries[0]!
    expect((await api.delete(`/api/vault/entries/${target.id}?expectedRevision=${target.revision}`)).status()).toBe(403)
    await addRecord(page, { title: 'New record', password: 'synthetic-pw-2' })
    await page.getByRole('button', { name: 'Back' }).first().click().catch(() => {})
  })
})
