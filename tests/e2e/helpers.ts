import { randomInt, randomUUID } from 'node:crypto'
import { expect, request, type APIRequestContext, type BrowserContext, type Page } from '@playwright/test'
import { createVault, encryptRecord, generateWriteKey, openWriteKey, sealWriteKey, signWrite, type WriteFields } from '../../src/crypto'
import { toBase64Url } from '../../src/crypto/encoding'
import { emptyRecord, encodeRecord, type RecordData } from '../../src/client/features/entries/record'
import { signInitData } from '../helpers/telegram'

export const PASSWORD = 'synthetic correct horse battery'
export const BASE = 'http://localhost:5199'

/** A fresh synthetic Telegram user id per test, so tests never share a vault. */
export const newTelegramId = (): number => 1_000_000 + randomInt(0, 2_000_000_000)

export interface LaunchOptions {
  scheme?: 'light' | 'dark'
  /** Telegram Bot API version the client claims (BiometricManager needs 7.2). */
  version?: string
  platform?: string
}

export function launchHash(telegramId: number, scheme: 'light' | 'dark' = 'light', options: Omit<LaunchOptions, 'scheme'> = {}): string {
  const initData = signInitData({ user: { id: telegramId, first_name: 'Synthetic' }, extra: { query_id: randomUUID() } })
  const theme =
    scheme === 'dark'
      ? { bg_color: '#20191e', text_color: '#fce7ef', button_color: '#f5b8cc' }
      : { bg_color: '#ffffff', text_color: '#000000', button_color: '#f5b8cc' }
  return (
    '#' +
    new URLSearchParams({
      tgWebAppData: initData,
      tgWebAppVersion: options.version ?? '8.0',
      tgWebAppPlatform: options.platform ?? 'tdesktop',
      tgWebAppThemeParams: JSON.stringify(theme),
    }).toString()
  )
}

export async function openApp(page: Page, telegramId: number, scheme: 'light' | 'dark' = 'light', options: Omit<LaunchOptions, 'scheme'> = {}): Promise<void> {
  await page.goto('/' + launchHash(telegramId, scheme, options))
}

/** A form control by its label (the show/hide buttons carry similar labels, so match inputs only). */
export const field = (page: Page, label: string) => page.getByLabel(label, { exact: true }).and(page.locator('input, textarea'))

export async function createVaultViaUi(page: Page, password = PASSWORD): Promise<void> {
  await expect(page.getByTestId('onboarding')).toBeVisible()
  await field(page, 'Master password').fill(password)
  await field(page, 'Confirm master password').fill(password)
  await page.getByRole('checkbox').click()
  await page.getByRole('button', { name: 'Create vault' }).click()
  await expect(page.getByTestId('vault-list')).toBeVisible({ timeout: 30_000 })
}

export async function unlockViaUi(page: Page, password = PASSWORD): Promise<void> {
  await expect(page.getByTestId('unlock')).toBeVisible()
  await field(page, 'Master password').fill(password)
  await page.getByRole('button', { name: 'Unlock', exact: true }).click()
}

export async function addRecord(page: Page, record: Partial<RecordData>): Promise<void> {
  await page.getByRole('button', { name: 'Add record' }).first().click()
  const data = { ...emptyRecord(), ...record }
  await field(page, 'Title').fill(data.title)
  if (data.username) await field(page, 'Username').fill(data.username)
  if (data.password) await field(page, 'Password').fill(data.password)
  if (data.url) await field(page, 'Website').fill(data.url)
  if (data.notes) await field(page, 'Notes').fill(data.notes)
  await page.getByRole('button', { name: 'Save' }).click()
  await expect(page.getByTestId('record-detail')).toBeVisible()
}

/** Logs a synthetic user in over the API (own cookie jar) and returns the context for seeding. */
export async function apiLogin(telegramId: number): Promise<APIRequestContext> {
  const api = await request.newContext({ baseURL: BASE })
  const initData = new URLSearchParams(launchHash(telegramId).slice(1)).get('tgWebAppData')!
  const res = await api.post('/api/auth/telegram', { data: { initData } })
  expect(res.ok()).toBeTruthy()
  return api
}

export interface SeededVault {
  vaultId: string
  key: CryptoKey
  signingKey: CryptoKey
}

/**
 * Creates a vault and encrypted entries through the API, using the real crypto module, exactly like
 * the app does: the vault carries a write key from creation and every entry is signed.
 */
export async function seedVault(
  api: APIRequestContext,
  records: Partial<RecordData>[],
  password = PASSWORD,
): Promise<SeededVault> {
  const vaultId = randomUUID()
  const { wrappedKey, key } = await createVault(password, vaultId, {
    kdfParams: { memoryKiB: 19456, iterations: 2, parallelism: 1 },
  })
  const generated = await generateWriteKey()
  const sealedWriteKey = await sealWriteKey(key, vaultId, generated)
  const { signingKey } = await openWriteKey(key, vaultId, sealedWriteKey)
  const body = { id: vaultId, wrappedKey, writeKey: toBase64Url(generated.spki), sealedWriteKey }
  expect((await api.post('/api/vault', { data: body })).ok()).toBeTruthy()
  for (const partial of records) {
    const recordId = randomUUID()
    const envelope = await encryptRecord(key, { vaultId, recordId }, encodeRecord({ ...emptyRecord(), ...partial }))
    const res = await api.post('/api/vault/entries', {
      data: { id: recordId, envelope },
      headers: await writeProof(api, signingKey, { op: 'create-entry', vaultId, recordId, expectedRevision: 0, payload: envelope }),
    })
    expect(res.ok()).toBeTruthy()
  }
  return { vaultId, key, signingKey }
}

/** A single-use challenge plus signature, the way the app's worker builds them. */
export async function writeProof(
  api: APIRequestContext,
  signingKey: CryptoKey,
  fields: Omit<WriteFields, 'challenge'>,
): Promise<Record<string, string>> {
  const res = await api.post('/api/vault/challenges')
  expect(res.ok()).toBeTruthy()
  const { challenge } = (await res.json()) as { challenge: string }
  return { 'x-kitty-challenge': challenge, 'x-kitty-signature': await signWrite(signingKey, { ...fields, challenge }) }
}

/**
 * Records everything that could leak a secret: request URLs and bodies, console output and page
 * errors. Assert with `expectNoLeak(seen, secrets)` once the flow is done.
 */
export function spyOnLeaks(context: BrowserContext): string[] {
  const seen: string[] = []
  const hook = (page: Page) => {
    page.on('request', (req) => {
      seen.push(req.url(), req.postData() ?? '')
    })
    page.on('console', (msg) => {
      seen.push(msg.text())
      // console.log(obj) prints as "JSHandle@object" in text(); capture the structured arguments too.
      void Promise.all(msg.args().map((arg) => arg.jsonValue().catch(() => null))).then((values) => seen.push(JSON.stringify(values)))
    })
    page.on('pageerror', (err) => seen.push(err.message))
  }
  context.pages().forEach(hook)
  context.on('page', hook)
  return seen
}

export function expectNoLeak(seen: string[], secrets: string[]): void {
  const haystack = seen.join('\n')
  for (const secret of secrets) expect(haystack, 'secret must not appear in requests, URLs or logs').not.toContain(secret)
}

/** Everything in web storage (localStorage, sessionStorage, IndexedDB names, cookies) as a string. */
export async function dumpStorage(page: Page): Promise<string> {
  // A string expression: the server tsconfig has no DOM types.
  const inPage = await page.evaluate<string>(`(async () => {
    const dbs = (indexedDB.databases ? await indexedDB.databases() : []).map((d) => d.name)
    return JSON.stringify({ local: { ...localStorage }, session: { ...sessionStorage }, idb: dbs })
  })()`)
  return inPage + JSON.stringify(await page.context().cookies())
}

/** Adds an entry that is well-formed but encrypted under a different key (it cannot be decrypted). */
export async function seedUndecryptable(api: APIRequestContext, seeded: SeededVault): Promise<void> {
  const { vaultId, signingKey } = seeded
  const { key } = await createVault('another password entirely', randomUUID(), {
    kdfParams: { memoryKiB: 19456, iterations: 2, parallelism: 1 },
  })
  const recordId = randomUUID()
  const envelope = await encryptRecord(key, { vaultId, recordId }, encodeRecord({ ...emptyRecord(), title: 'unreadable' }))
  const headers = await writeProof(api, signingKey, { op: 'create-entry', vaultId, recordId, expectedRevision: 0, payload: envelope })
  expect((await api.post('/api/vault/entries', { data: { id: recordId, envelope }, headers })).ok()).toBeTruthy()
}

/** Simulates Telegram/browser backgrounding or returning (a CDP-free, cross-browser approach). */
export async function setVisibility(page: Page, state: 'hidden' | 'visible'): Promise<void> {
  await page.evaluate(`(() => {
    Object.defineProperty(document, 'visibilityState', { configurable: true, get: () => '${state}' })
    document.dispatchEvent(new Event('visibilitychange'))
  })()`)
}
