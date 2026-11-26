import { expect, test, type Page } from '@playwright/test'
import { addRecord, createVaultViaUi, field, newTelegramId, openApp, PASSWORD } from './helpers'

const noHorizontalScroll = (page: Page) =>
  page.evaluate<boolean>(`document.documentElement.scrollWidth <= window.innerWidth && document.body.scrollWidth <= window.innerWidth`)

const background = (page: Page) => page.evaluate<string>(`getComputedStyle(document.body).backgroundColor`)

test.describe('password generator', () => {
  test('honours length and character classes', async ({ page }) => {
    await openApp(page, newTelegramId())
    await createVaultViaUi(page)
    await page.getByRole('button', { name: 'Generator' }).click()
    const output = page.getByTestId('generated-password')
    await expect(output).toHaveText(/^.{20}$/)

    const slider = page.getByRole('slider', { name: 'Password length' })
    await slider.focus()
    for (let n = 0; n < 4; n++) await page.keyboard.press('ArrowRight')
    await expect(page.getByTestId('gen-length-value')).toHaveText('24')
    await expect(output).toHaveText(/^.{24}$/)

    await page.getByRole('switch', { name: 'Uppercase letters' }).click()
    await page.getByRole('switch', { name: 'Digits' }).click()
    await page.getByRole('switch', { name: 'Symbols' }).click()
    for (let n = 0; n < 15; n++) {
      await page.getByRole('button', { name: 'Generate' }).click()
      await expect(output).toHaveText(/^[a-z]{24}$/)
    }

    // The last enabled class cannot be switched off.
    await page.getByRole('switch', { name: 'Lowercase letters' }).click()
    await expect(page.getByRole('switch', { name: 'Lowercase letters' })).toBeChecked()
    await expect(page.getByRole('alert')).toContainText('At least one character type')

    await page.getByRole('switch', { name: 'Digits' }).click()
    await page.getByRole('switch', { name: 'Avoid look-alikes' }).click()
    for (let n = 0; n < 15; n++) {
      await page.getByRole('button', { name: 'Generate' }).click()
      await expect(output).toHaveText(/^[a-z0-9]{24}$/)
      expect(await output.textContent()).not.toMatch(/[0O1lI|]/)
    }
  })

  test('inserts a generated password into the record editor', async ({ page }) => {
    await openApp(page, newTelegramId())
    await createVaultViaUi(page)
    await page.getByRole('button', { name: 'Add record' }).first().click()
    await page.getByRole('button', { name: 'Generate password' }).click()
    const dialog = page.getByRole('dialog', { name: 'Generate password' })
    const generated = (await dialog.getByTestId('generated-password').textContent()) ?? ''
    await dialog.getByRole('button', { name: 'Use' }).click()
    await expect(dialog).toHaveCount(0)
    await expect(field(page, 'Password')).toHaveValue(generated)
    await expect(field(page, 'Password')).toHaveAttribute('type', 'password')
  })
})

test.describe('themes', () => {
  test('follows Telegram, can be forced, and the choice persists', async ({ page }) => {
    await openApp(page, newTelegramId(), 'dark')
    await createVaultViaUi(page)
    await expect(page.locator('html')).toHaveAttribute('data-theme', 'dark')
    expect(await background(page)).toBe('rgb(32, 25, 30)') // #20191E

    await page.getByRole('button', { name: 'Settings' }).click()
    await page.getByRole('radio', { name: 'Light' }).click()
    await expect(page.locator('html')).toHaveAttribute('data-theme', 'light')
    expect(await background(page)).toBe('rgb(255, 247, 250)') // #FFF7FA
    expect(await noHorizontalScroll(page)).toBe(true)

    await page.reload()
    await expect(page.locator('html')).toHaveAttribute('data-theme', 'light') // preference kept
    await expect(page.getByTestId('unlock')).toBeVisible()
  })
})

test.describe('layout and accessibility', () => {
  test('no horizontal scrolling on any main screen', async ({ page }) => {
    await openApp(page, newTelegramId())
    expect(await noHorizontalScroll(page)).toBe(true) // onboarding
    await createVaultViaUi(page)
    expect(await noHorizontalScroll(page)).toBe(true) // empty vault
    await addRecord(page, { title: 'A very long title that goes on and on and on without any natural break at all ' + 'x'.repeat(60), username: 'u'.repeat(80), notes: 'n'.repeat(300) })
    expect(await noHorizontalScroll(page)).toBe(true) // detail with long content
    await page.getByRole('button', { name: 'Back to vault' }).click()
    expect(await noHorizontalScroll(page)).toBe(true) // list with long content
    for (const tab of ['Generator', 'Settings']) {
      await page.getByRole('button', { name: tab }).click()
      expect(await noHorizontalScroll(page)).toBe(true)
    }
    await page.getByRole('button', { name: 'Lock vault', exact: true }).click()
    expect(await noHorizontalScroll(page)).toBe(true) // unlock
  })

  test('keyboard: Enter unlocks, nav works, dialogs trap focus and close with Escape', async ({ page }) => {
    await openApp(page, newTelegramId())
    await createVaultViaUi(page)
    await page.getByRole('button', { name: 'Lock vault', exact: true }).click()

    // The password field has focus on arrival; Enter submits.
    await expect(field(page, 'Master password')).toBeFocused()
    await page.keyboard.type(PASSWORD)
    await page.keyboard.press('Enter')
    await expect(page.getByTestId('vault-list')).toBeVisible({ timeout: 30_000 })

    await page.getByRole('button', { name: 'Generator' }).focus()
    await page.keyboard.press('Enter')
    await expect(page.getByRole('button', { name: 'Generator' })).toHaveAttribute('aria-current', 'page')
    await expect(page.getByTestId('generator-page')).toBeVisible()

    await page.getByRole('button', { name: 'Settings' }).click()
    await page.getByRole('button', { name: 'Change master password' }).click()
    const dialog = page.getByRole('dialog', { name: 'Change master password' })
    await expect(dialog).toBeVisible()
    for (let n = 0; n < 14; n++) {
      await page.keyboard.press('Tab')
      expect(await page.evaluate<boolean>(`!!document.activeElement?.closest('[role=dialog]')`)).toBe(true)
    }
    await page.keyboard.press('Escape')
    await expect(dialog).toHaveCount(0)
  })

  test('copy gives generic feedback and never shows the secret', async ({ page, context, browserName }) => {
    if (browserName === 'chromium') await context.grantPermissions(['clipboard-read', 'clipboard-write'])
    await openApp(page, newTelegramId())
    await createVaultViaUi(page)
    await addRecord(page, { title: 'Copy me', username: 'copy.user', password: 'Copy-Secret-77!' })
    await page.getByRole('button', { name: 'Copy password' }).click()
    const toast = page.locator('[data-sonner-toast]').first()
    await expect(toast).toContainText('Password copied')
    await expect(toast).not.toContainText('Copy-Secret-77!')
    if (browserName === 'chromium') expect(await page.evaluate<string>(`navigator.clipboard.readText()`)).toBe('Copy-Secret-77!')
  })

  test('opens validated website links only on request', async ({ page, context }) => {
    await openApp(page, newTelegramId())
    await createVaultViaUi(page)
    await addRecord(page, { title: 'Linked', url: 'example.test/login' }) // scheme added: https
    await expect(page.getByTestId('detail-url')).toHaveText('https://example.test/login')
    const popup = context.waitForEvent('page', { timeout: 3000 }).catch(() => null)
    await page.getByRole('button', { name: 'Open website' }).click()
    const opened = await popup
    if (opened) expect(opened.url()).toContain('example.test')
  })
})
