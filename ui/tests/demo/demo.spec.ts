// What a visitor of the demo does. Every request of the page is recorded: only its own files.
import { readFileSync } from 'node:fs'
import { AxeBuilder } from '@axe-core/playwright'
import { expect, test } from '@playwright/test'
import type { Page } from '@playwright/test'

let problems: string[] = []
let requests: string[] = []
test.beforeEach(async ({ context, page }) => {
  problems = []
  requests = []
  context.on('request', (r) => requests.push(r.url()))
  page.on('pageerror', (e) => problems.push(e.message))
  page.on('console', (m) => {
    if (m.type() === 'error' || m.type() === 'warning') problems.push(m.text())
  })
})
test.afterEach(async ({ context, baseURL }) => {
  expect(problems, 'errors and policy violations').toEqual([])
  expect(requests.length, 'the files were recorded').toBeGreaterThan(5)
  // data: and blob: stay inside the browser.
  expect(requests.filter((url) => !url.startsWith(baseURL!) && !/^(data|blob):/.test(url)), 'foreign requests').toEqual([])
  expect((await context.storageState()).origins, 'nothing stored').toEqual([])
})

const heading = (page: Page, name: string | RegExp) => page.getByRole('heading', { level: 1, name })
const go = (page: Page, hash: string) => page.evaluate((to) => (location.hash = to), hash)
const banner = (page: Page, text: string | RegExp) => expect(page.locator('main').getByText(text).first()).toBeVisible()

async function sound(page: Page, what: string) {
  await expect(page.locator('[aria-busy="true"]')).toHaveCount(0)
  await expect(page.getByRole('complementary', { name: 'Demo' }), what).toContainText('Demo')
  const sideways = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)
  expect(sideways, `${what}: sideways scroll`).toBeLessThanOrEqual(0)
  // A toast fades; its half-seen text is not the page.
  await expect(page.locator('.toast')).toHaveCount(0, { timeout: 10_000 })
  // A button that has just come back from busy still changes its colour.
  await page.evaluate(() => Promise.all(document.getAnimations().filter((a) => a instanceof CSSTransition).map((a) => a.finished.catch(() => {}))))
  const found = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa']).analyze()
  expect(found.violations.filter((v) => v.impact === 'serious' || v.impact === 'critical').map((v) => `${v.id}: ${v.nodes[0]?.target}`), what).toEqual([])
}

async function land(page: Page) {
  await page.goto('./')
  await expect(heading(page, 'Devices')).toBeVisible()
  await expect(page.getByText('Home server')).toBeVisible()
}

test('the demo names the version that it was built from', async ({ page }) => {
  await land(page)
  const version = /^version = "(.+)"/m.exec(readFileSync('../Cargo.toml', 'utf8'))![1]
  await expect(page.getByText(`wgrest ${version}, installed`)).toBeVisible()
})

/** A picture for a person, when DEMO_SHOTS names a folder. */
const shot = async (page: Page, name: string) => {
  if (process.env.DEMO_SHOTS) await page.screenshot({ path: `${process.env.DEMO_SHOTS}/${name}.png` })
}

for (const width of [375, 1280])
  for (const scheme of ['light', 'dark'] as const)
    test(`a visit at ${width} px, ${scheme}`, async ({ page }) => {
      await page.setViewportSize({ width, height: 812 })
      await page.emulateMedia({ colorScheme: scheme })
      await land(page)
      await expect(page.locator('meta[name="robots"]')).toHaveAttribute('content', 'noindex')
      await expect(page.getByRole('link', { name: 'Install wgrest' })).toHaveAttribute('href', 'https://github.com/suquant/wgrest#install')
      // The figures move.
      const list = await page.locator('main').innerText()
      await expect.poll(() => page.locator('main').innerText()).not.toBe(list)
      await shot(page, `devices-${width}-${scheme}`)
      await sound(page, 'devices')

      // Add a device: a code, and after some seconds it is online.
      await page.getByRole('link', { name: 'Add device' }).click()
      await page.getByLabel('Device name').fill('Nina phone')
      await page.getByRole('button', { name: 'Add device' }).click()
      await expect(page.getByRole('img', { name: /QR code/ })).toBeVisible()
      // The line stays on the screen, also on a phone, where the page has scrolled to the button.
      const line = page.getByRole('complementary', { name: 'Demo' })
      await expect(line).toContainText('this code connects to nothing')
      await expect(line).toBeInViewport({ ratio: 1 })
      expect((await line.boundingBox())!.height, 'two lines at most').toBeLessThanOrEqual(80)
      await page.getByText('Show the WireGuard file').click()
      await expect(page.locator('pre.code')).toContainText('# wgrest demo.')
      await expect(page.locator('pre.code')).toContainText('Endpoint = 203.0.113.1:51820')
      await shot(page, `code-${width}-${scheme}`)
      await sound(page, 'code')
      await expect(page.locator('main .live .word').getByText('Online')).toBeVisible({ timeout: 15_000 })

      // Pause, rename, remove, from the list.
      await go(page, '/devices')
      const menu = async (device: string, what: string) => {
        await page.getByRole('row', { name: new RegExp(device) }).getByRole('button').click()
        await page.locator('#menu').getByRole('button', { name: what }).click()
      }
      await menu('Rosa phone', 'Pause')
      await expect(page.getByRole('row', { name: /Rosa phone/ })).toContainText('Paused')
      await menu('Rosa phone', 'Rename')
      await page.getByRole('dialog').getByLabel('Device name').fill('Old phone')
      await page.getByRole('dialog').getByRole('button', { name: 'Save' }).click()
      await expect(page.getByRole('row', { name: /Old phone/ })).toBeVisible()
      await menu('Old phone', 'Remove')
      await page.getByRole('dialog').getByRole('button', { name: 'Remove' }).click()
      await expect(page.getByRole('row', { name: /Old phone/ })).toHaveCount(0)

      // Give an exit.
      await go(page, '/devices/view?id=d4demo00')
      await page.getByRole('button', { name: 'Change exit' }).click()
      await page.getByRole('dialog').getByRole('radio', { name: /Amsterdam/ }).check()
      await page.getByRole('dialog').getByRole('button', { name: 'Save' }).click()
      await expect(page.locator('dl').getByText('Amsterdam')).toBeVisible()
      await sound(page, 'device')
      await go(page, '/devices')

      // An exit stops: its device has no internet, and the page says why.
      await page.getByRole('button', { name: 'Stop exit Amsterdam' }).click()
      await banner(page, /Exit Amsterdam does not answer/)
      await shot(page, `exit-stopped-${width}-${scheme}`)
      await sound(page, 'exit stopped')
      await go(page, '/check')
      await page.getByRole('button', { name: 'Run check' }).click()
      await expect(page.getByRole('heading', { name: 'Exit Amsterdam does not answer' })).toBeVisible()
      await page.getByRole('button', { name: 'Start exit Amsterdam' }).click()
      await page.getByRole('button', { name: 'Run check' }).click()
      await expect(page.getByText('Everything on this server works')).toBeVisible()

      // A fault, found by the check and repaired, with the undo clock.
      await page.getByRole('button', { name: 'Let another program take the port' }).click()
      await page.getByRole('button', { name: 'Run check' }).click()
      await expect(page.getByRole('heading', { name: 'Another program uses UDP 51820' })).toBeVisible()
      await shot(page, `check-${width}-${scheme}`)
      await sound(page, 'check')
      await page.getByRole('link', { name: 'Change port' }).click()
      await page.getByRole('dialog').getByLabel('Port').fill('51821')
      await page.getByRole('dialog').getByRole('button', { name: 'Change port' }).click()
      await banner(page, /This change undoes itself in/)
      await sound(page, 'undo clock')
      await page.getByRole('button', { name: 'Keep the change' }).click()
      await expect(page.getByText(/This change undoes itself/)).toHaveCount(0)
      await go(page, '/check')
      await page.getByRole('button', { name: 'Run check' }).click()
      await expect(page.getByText('Everything on this server works')).toBeVisible()

      // What cannot work says so.
      await go(page, '/settings/backup')
      await page.getByLabel('Passphrase', { exact: true }).fill('a few words are fine')
      await page.getByRole('button', { name: 'Save a backup' }).click()
      await expect(page.getByRole('dialog', { name: 'Demo' })).toContainText('This is the demo: it has no backup file')
      await sound(page, 'cannot')
      await page.getByRole('button', { name: 'OK' }).click()
      await expect(page.locator('.err:visible')).toHaveCount(0)
    })

for (const width of [375, 1280])
  test(`what Nina sees at ${width} px`, async ({ page }) => {
    await page.setViewportSize({ width, height: 812 })
    await land(page)
    await page.getByRole('link', { name: 'What Nina sees' }).click()
    await expect(heading(page, /Set up .Nina phone./)).toBeVisible()
    await expect(page.getByRole('button', { name: /Stop exit|take the port/ })).toHaveCount(0)
    await shot(page, `nina-${width}`)
    await sound(page, 'setup')
    await page.getByRole('button', { name: width < 720 ? 'Save my settings' : 'Show the code' }).click()
    await expect(page.getByRole('complementary', { name: 'Demo' })).toContainText('this code connects to nothing')
    await expect(page.getByText('Nina phone is connected.')).toBeVisible({ timeout: 15_000 })
    await sound(page, 'connected')
  })

test('a server without a network shows its file, and the takeover brings its devices', async ({ page }) => {
  await page.goto('./?found')
  const main = page.locator('main')
  await expect(main).toContainText('This server already has a WireGuard file: wg0.conf')
  await main.getByRole('link', { name: 'Look at it' }).click()
  await main.getByRole('button', { name: 'Look after this network' }).click()
  await expect(main.getByRole('rowheader').first()).toBeVisible()
})

test('nothing is made up about ForestVPN, figures agree, and what the server refuses is refused', async ({ page }) => {
  await land(page)
  const dialog = page.getByRole('dialog')
  const save = async (label: string, value: string, button: string) => {
    await dialog.getByLabel(label).fill(value)
    await dialog.getByRole('button', { name: button }).click()
  }

  await go(page, '/exits')
  await page.getByRole('button', { name: /Turn on/ }).first().click()
  await expect(dialog.getByRole('link', { name: 'Read it at ForestVPN' })).toBeVisible()
  await expect(dialog).not.toContainText(/Version|SHA-256|Contacts|Size/)
  await dialog.getByRole('button', { name: 'Download and verify' }).click()
  await expect(page.getByRole('dialog', { name: 'Demo' })).toContainText('cannot link ForestVPN')
  await page.getByRole('button', { name: 'OK' }).click()
  await expect(page.locator('.err:visible')).toHaveCount(0)
  await dialog.getByRole('button', { name: 'Not now' }).click()

  // The same name for the same person, a date that has passed, a file that is none.
  await go(page, '/devices/add')
  await page.getByLabel('Device name').fill('Home server')
  await page.getByRole('button', { name: 'Add device' }).click()
  await expect(page.locator('main .err')).toContainText('This name is taken')
  await go(page, '/devices/view?id=d4demo00')
  await page.getByRole('button', { name: 'Change end date' }).or(page.locator('dl div', { hasText: 'End date' }).getByRole('button')).first().click()
  await save('End date', '2020-01-01', 'Save')
  await expect(dialog.locator('.err')).toBeVisible()
  await dialog.getByRole('button', { name: 'Cancel' }).click()
  await go(page, '/exits')
  await page.getByRole('button', { name: /WireGuard file/ }).first().click()
  await save('Paste it', 'hello', 'Add exit')
  await expect(dialog.locator('.err')).toContainText('1')
  await dialog.getByRole('button', { name: 'Cancel' }).click()

  // A paused device has no traffic; a new one has its own addresses in its file.
  await go(page, '/devices/view?id=d6demo00')
  await expect(page.getByText('No traffic in the last 24 hours.')).toBeVisible()
  await go(page, '/devices/view?id=d7demo00')
  await expect(page.getByText(/^4\.\d\d GB in 24 hours/)).toBeVisible()
  for (const name of ['One', 'Two']) {
    await go(page, '/devices')
    await page.getByRole('link', { name: 'Add device' }).click()
    await page.getByLabel('Device name').fill(name)
    await page.getByRole('button', { name: 'Add device' }).click()
    await page.getByText('Show the WireGuard file').click()
    const [, host] = /Address = 10\.86\.12\.(\d+)\/32/.exec(await page.locator('pre.code').innerText())!
    await expect(page.locator('main .live .word').getByText('Online')).toBeVisible({ timeout: 15_000 })
    await page.evaluate(() => (location.hash = '/devices'))
    await page.getByRole('row', { name: new RegExp(name) }).getByRole('link').first().click()
    await expect(page.locator('main')).toContainText(`10.86.12.${host}`)
  }
  await go(page, '/settings/log')
  await expect(page.getByRole('row').nth(1)).toContainText('Added Two')
})

test('a change that nobody keeps is undone, and a reload starts anew', async ({ page }) => {
  await page.clock.install()
  await land(page)
  await go(page, '/settings')
  await page.getByRole('button', { name: /Change.*Address/i }).first().click()
  await page.getByRole('dialog').getByLabel('Address').fill('other.example.net')
  await page.getByRole('dialog').getByRole('button', { name: 'Change address' }).click()
  await banner(page, /This change undoes itself/)
  await page.clock.runFor(62_000)
  await banner(page, /The change was undone/)
  await expect(page.locator('main').getByText('demo.example.net')).toBeVisible()
  await page.locator('label.pick', { hasText: 'Dark' }).click()
  await expect(page.locator('html')).toHaveAttribute('data-theme', 'dark')
  await page.getByRole('button', { name: 'Log out' }).click()
  await expect(page.getByRole('dialog', { name: 'Demo' })).toContainText('nothing to log out of')
  await page.getByRole('button', { name: 'OK' }).click()
  await page.getByRole('button', { name: 'Stop exit Amsterdam' }).click()
  await page.reload()
  await expect(page.getByRole('button', { name: 'Stop exit Amsterdam' })).toBeVisible()
})
