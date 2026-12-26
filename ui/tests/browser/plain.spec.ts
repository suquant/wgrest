// The same page over plain HTTP, as a router serves it: no `crypto.subtle`, no clipboard.

import { expect, test } from '@playwright/test'
import type { Page } from '@playwright/test'
import { LINK, ORIGIN, PASSWORD, browserAt, code, open, problems, reaches, sound, up } from './machine.ts'

test.describe.configure({ mode: 'serial' })

let page: Page
test.beforeAll(async ({ browser }) => ({ page } = await browserAt(browser)))
test.afterEach(() => expect(problems, 'errors, violations, requests elsewhere').toEqual([]))

const press = (name: string) => page.getByRole('button', { name, exact: true }).click()

test('first run, logout and login over plain HTTP', async () => {
  await page.goto(`${ORIGIN}/welcome${LINK.hash}`)
  await expect(page.getByRole('heading', { name: 'Choose your password' })).toBeVisible()
  expect(await page.evaluate(() => window.isSecureContext)).toBe(false)
  await sound(page, 'welcome')
  await page.getByLabel('Password', { exact: true }).fill(PASSWORD)
  await press('Save and log in')
  await expect(page.getByRole('heading', { level: 1, name: 'Devices' })).toBeVisible()
  await open(page, '/settings')
  await press('Log out')
  await page.getByLabel('Name', { exact: true }).fill('rosa')
  await page.getByLabel('Password', { exact: true }).fill(PASSWORD)
  await press('Log in')
  await expect(page.getByRole('heading', { level: 1, name: 'Devices' })).toBeVisible()
})

test('a device with a key made without WebCrypto connects', async () => {
  await open(page, '/devices/add')
  await page.getByLabel('Device name').fill('Rosa phone')
  await page.getByRole('radio', { name: 'Next to me' }).check()
  await press('Add device')
  up('wg1', await code(page, 'QR code with the setup of Rosa phone'))
  await reaches('198.51.100.1')
  await expect(page.getByText(/Online, handshake/)).toBeVisible()
  await sound(page, 'the code')
})

test('a backup is refused from the wire, where the passphrase would be read', async () => {
  await open(page, '/settings/backup')
  await page.getByLabel('Passphrase', { exact: true }).fill('the passphrase of the backup')
  await press('Save a backup')
  await expect(page.getByText('This connection is not encrypted.')).toBeVisible()
  await sound(page, 'backup, refused')
})
