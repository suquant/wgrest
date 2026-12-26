// The rows of the design's "Browser" line, over HTTPS with the program's own certificate.

import { expect, test } from '@playwright/test'
import type { Browser, Page } from '@playwright/test'
import { execFileSync } from 'node:child_process'
import { readFileSync } from 'node:fs'
import { LINK, ORIGIN, PASSWORD, T, browserAt, code, cut, device, down, fileOf, keeperPid, open, problems, reaches, run, seenAs, sound, totp, up } from './machine.ts'

test.describe.configure({ mode: 'serial' })

const DIRECT = '198.51.100.1'
const PROVIDER = '198.18.0.7'
let page: Page
let other: Browser

test.beforeAll(async ({ browser }) => {
  other = browser
  ;({ page } = await browserAt(browser))
})
test.afterEach(() => expect(problems, 'errors, violations, requests elsewhere').toEqual([]))

const dialog = () => page.getByRole('dialog')
const press = (name: string | RegExp) => page.getByRole('button', { name, exact: true }).click()

async function logIn(password = PASSWORD) {
  await page.getByLabel('Name', { exact: true }).fill('rosa')
  await page.getByLabel('Password', { exact: true }).fill(password)
  await press('Log in')
}
const loggedIn = () => expect(page.getByRole('heading', { level: 1, name: 'Devices' })).toBeVisible()

async function logOut() {
  await open(page, '/settings')
  await press('Log out')
  await expect(page.getByRole('heading', { level: 1, name: 'Log in' })).toBeVisible()
}

test('first run: the setup link, the first admin, logout, a wrong password, login', async () => {
  // The link is what the command line printed; nobody has typed an address yet.
  await page.goto(LINK.href)
  await expect(page.getByRole('heading', { name: 'Choose your password' })).toBeVisible()
  await sound(page, 'welcome')
  await expect(page.getByLabel('Your name')).toHaveValue('rosa')
  await page.getByLabel('Password', { exact: true }).fill(PASSWORD)
  await press('Save and log in')
  await loggedIn()
  await expect(page.getByRole('heading', { name: 'No devices yet.' })).toBeVisible()
  await sound(page, 'devices, empty')
  await logOut()
  await sound(page, 'login')
  await logIn('not the password at all')
  await expect(page.getByText('Name or password is wrong.')).toBeVisible()
  await logIn()
  await loggedIn()
})

test('a device with the key of the page, from the code, is online and reaches the internet', async () => {
  await open(page, '/devices/add')
  await page.getByLabel('Device name').fill('Rosa phone')
  await page.getByRole('radio', { name: 'Next to me' }).check()
  await press('Add device')
  const file = await code(page, 'QR code with the setup of Rosa phone')
  await page.getByText('Show the WireGuard file').click()
  expect((await page.locator('pre').innerText()).trimEnd(), 'the file and the code').toBe(file.trimEnd())
  await sound(page, 'the code')
  expect(seenAs(), 'no way out before the VPN is up').toBe('')
  up('wg1', file)
  await reaches(DIRECT)
  await expect(page.getByText(/Online, handshake/)).toBeVisible()
  await page.getByRole('link', { name: 'Done' }).click()
  expect(seenAs('big')).toHaveLength(3_000_000)
  await open(page, '/devices')
  const row = page.getByRole('row').filter({ hasText: 'Rosa phone' })
  await expect(row).toContainText('Online')
  await expect(row.locator('[data-u=" GB in 24 h"]')).toBeVisible()
  await sound(page, 'devices')
  await device(page, 'Rosa phone')
  await expect(page.getByText(/GB in 24 hours/)).toBeVisible()
  await sound(page, 'one device')
})

test('paused it is cut and the page says so; switched on again it is back', async () => {
  await device(page, 'Rosa phone')
  await press('Pause')
  await cut()
  await expect(page.locator('main .state').first()).toContainText('Paused')
  await press('Resume')
  await reaches(DIRECT)
  await expect(page.locator('main .state').first()).toContainText('Online')
})

test('rename, end date, new address', async () => {
  await open(page, '/devices')
  await press('Actions for Rosa phone')
  await press('Rename')
  await dialog().getByLabel('Device name').fill('Rosa tablet')
  await dialog().getByRole('button', { name: 'Save' }).click()
  await expect(dialog()).toHaveCount(0)
  await device(page, 'Rosa tablet')

  await press('Change end date')
  const day = new Date(Date.now() + 2 * 86400_000).toLocaleDateString('sv')
  await dialog().getByLabel('End date').fill(day)
  await dialog().getByRole('button', { name: 'Save' }).click()
  await expect(page.locator('main .state').first()).toContainText(/ends in \d days?/)

  await press('Change address')
  await dialog().getByLabel('Address').fill('10.86.12.77')
  await dialog().getByRole('button', { name: 'Save' }).click()
  await expect(dialog()).toHaveCount(0)
  await expect(page.locator('dl')).toContainText('10.86.12.77')
  await cut()
  down('wg1')
  up('wg1', fileOf('wg1').replace(/10\.86\.12\.\d+\/32/, '10.86.12.77/32'))
  await reaches(DIRECT)
})

test('a setup link for another person, opened without a login, works once', async () => {
  await open(page, '/devices/add')
  await page.getByLabel('Device name').fill('Ann phone')
  await page.getByRole('radio', { name: 'Somewhere else' }).check()
  await press('Add device')
  const link = (await page.locator('.copy .mono').innerText()).trim()
  expect(link).toContain(`${ORIGIN}/setup#`)
  const second = await browserAt(other)
  await second.page.goto(link)
  await expect(second.page.getByRole('heading', { name: 'Set up “Ann phone”' })).toBeVisible()
  await sound(second.page, 'setup link')
  const saved = second.page.waitForEvent('download')
  // On a phone the file is the first way, on a wide screen the code.
  if (!(await second.page.getByRole('button', { name: 'Save my settings' }).isVisible())) await second.page.getByText('Save a file instead').click()
  await second.page.getByRole('button', { name: 'Save my settings' }).click()
  const file = readFileSync(await (await saved).path(), 'utf8')
  down('wg1')
  up('wg2', file)
  await reaches(DIRECT)
  await expect(second.page.getByText('Ann phone is connected. You can close this page.')).toBeVisible()
  down('wg2')
  up('wg1', fileOf('wg1'))
  // Its connections go first: a server takes only so many from one address.
  await second.context.close()
  const third = await browserAt(other)
  await third.page.goto(link)
  await expect(third.page.getByRole('heading', { name: 'This link does not work any more' })).toBeVisible()
  await third.context.close()
})

const exitRow = () => page.getByRole('row').filter({ has: page.getByRole('link', { name: 'provider', exact: true }) })

async function chooseExit(name: RegExp) {
  await device(page, 'Rosa tablet')
  await press('Change exit')
  await dialog().getByRole('radio', { name }).check()
  await dialog().getByRole('button', { name: 'Save' }).click()
  await expect(dialog()).toHaveCount(0)
}

test('an exit from a provider file: chosen, dead without a leak, and left again', async () => {
  test.setTimeout(400_000)
  await open(page, '/exits')
  await press('Add WireGuard file')
  await dialog().getByLabel('Paste it').fill(readFileSync(`${T}/provider.conf`, 'utf8'))
  await dialog().getByLabel('Name', { exact: true }).fill('provider')
  await sound(page, 'add an exit')
  await dialog().getByRole('button', { name: 'Add exit' }).click()
  await expect(dialog()).toHaveCount(0)
  await chooseExit(/^provider/)
  await reaches(PROVIDER)
  await open(page, '/exits')
  await expect(exitRow()).toContainText('Open', { timeout: 60_000 })

  run('ip', '-n', 'prov', 'link', 'set', 'wgp', 'down')
  await cut()
  await expect(exitRow()).toContainText('No answer', { timeout: 150_000 })
  await sound(page, 'exits, one dead')
  await open(page, '/devices')
  await expect(page.getByRole('heading', { name: 'Exit provider does not answer' })).toBeVisible()
  await expect(page.getByText('1 device has no internet since')).toBeVisible()
  expect(seenAs(), 'blocked, not sent directly').toBe('')

  await chooseExit(/^Direct/)
  await reaches(DIRECT)
  run('ip', '-n', 'prov', 'link', 'set', 'wgp', 'up')
  run('ip', '-n', 'prov', 'route', 'add', '10.64.0.2/32', 'dev', 'wgp')
})

test('a change of the page address undoes itself unless it is kept', async () => {
  test.setTimeout(240_000)
  const change = async (to: string, risky = true) => {
    await open(page, '/settings')
    await press('Change address')
    await dialog().getByLabel('Address').fill(to)
    await dialog().getByRole('button', { name: 'Change address' }).click()
    if (risky) await expect(page.getByText(/This change undoes itself in/)).toBeVisible()
    else await expect(dialog()).toHaveCount(0)
  }
  const address = page.locator('dl').first().locator('dd').first()
  const asked = page.getByText(/This change undoes itself in/)
  const keep = async () => {
    await press('Keep the change')
    await expect(asked).toHaveCount(0)
  }
  // From one address to another nothing is at risk: any address is answered. A name is.
  await change('vpn.example.test', false)
  await expect(address).toHaveText('vpn.example.test')

  await change('other.example.test')
  await sound(page, 'the undo clock')
  await keep()
  await expect(address).toHaveText('other.example.test')

  await change('third.example.test')
  await expect(page.getByText('The change was undone. Nobody confirmed it within 60 seconds.')).toBeVisible({ timeout: 90_000 })
  await expect(address).toHaveText('other.example.test')

  await change('10.200.0.1')
  await keep()
  await expect(address).toHaveText('10.200.0.1')
})

test('the check finds a fault that another firewall planted, and repairs it', async () => {
  run('ip', 'netns', 'exec', 'server', 'iptables', '-P', 'FORWARD', 'DROP')
  run('ip', 'netns', 'exec', 'server', 'iptables', '-N', 'DOCKER-USER')
  run('ip', 'netns', 'exec', 'server', 'iptables', '-I', 'FORWARD', '-j', 'DOCKER-USER')
  await cut()
  await open(page, '/check')
  await press('Run check')
  await expect(page.getByRole('heading', { name: 'Docker drops this traffic' })).toBeVisible({ timeout: 60_000 })
  await expect(page.locator('main .copy .mono')).toContainText('iptables -I DOCKER-USER')
  await sound(page, 'check, broken')
  await press('Add the rules')
  await expect(page.getByRole('heading', { name: 'Docker lets this traffic through' })).toBeVisible({ timeout: 60_000 })
  await reaches(DIRECT)
  await sound(page, 'check, mended')
})

/** A step that wants a fresh login asks for the password and then goes on. */
async function freshly() {
  const again = page.getByRole('dialog', { name: 'Type your password again' })
  if (await again.isVisible()) {
    await again.getByLabel('Password', { exact: true }).fill(PASSWORD)
    await again.getByRole('button', { name: 'Go on' }).click()
  }
}

test('settings: a new password, two-step codes, a token used with curl', async () => {
  test.setTimeout(240_000)
  const next = 'other words are fine too'
  await open(page, '/settings')
  await press('Change your password')
  await dialog().getByLabel('Current password', { exact: true }).fill(PASSWORD)
  await dialog().getByLabel('New password', { exact: true }).fill(next)
  await dialog().getByRole('button', { name: 'Save' }).click()
  await expect(dialog()).toHaveCount(0)
  await logOut()
  await logIn(next)
  await loggedIn()

  await open(page, '/settings')
  await press('Change two-step codes')
  const secret = (await dialog().locator('.copy .mono').innerText()).trim()
  await sound(page, 'two-step codes')
  await dialog().getByLabel('Code from your app').fill(await totp(secret))
  await dialog().getByRole('button', { name: 'Turn on' }).click()
  await expect(dialog()).toHaveCount(0)
  await logOut()
  await logIn(next)
  await expect(page.getByRole('heading', { name: 'Enter your code' })).toBeVisible()
  await page.getByLabel('Code from your app').fill(await totp(secret))
  await press('Log in')
  await loggedIn()
  await open(page, '/settings')
  await press('Change two-step codes')
  await dialog().getByLabel('Code from your app').fill(await totp(secret))
  await dialog().getByRole('button', { name: 'Turn off' }).click()
  await expect(dialog()).toHaveCount(0)

  // And back to the password of the rows below.
  await press('Change your password')
  await dialog().getByLabel('Current password', { exact: true }).fill(next)
  await dialog().getByLabel('New password', { exact: true }).fill(PASSWORD)
  await dialog().getByRole('button', { name: 'Save' }).click()
  await expect(dialog()).toHaveCount(0)

  await open(page, '/settings/tokens')
  await press('Make a token')
  await dialog().getByLabel('Name', { exact: true }).fill('script')
  await dialog().getByRole('button', { name: 'Make a token' }).click()
  await freshly()
  const token = (await page.locator('main .copy .mono').innerText()).trim()
  await sound(page, 'tokens')
  const state = execFileSync('curl', ['-sk', '--fail', '-H', `Authorization: Bearer ${token}`, `${ORIGIN}/api/v1/state`], { encoding: 'utf8' })
  expect(state).toContain('Rosa tablet')
})

test('a backup, a removed device, restore: the device is back and connects', async () => {
  test.setTimeout(240_000)
  const passphrase = 'the passphrase of the backup'
  await open(page, '/settings/backup')
  await page.getByLabel('Passphrase', { exact: true }).fill(passphrase)
  const saved = page.waitForEvent('download')
  await press('Save a backup')
  await freshly()
  const backup = await (await saved).path()
  await sound(page, 'backup')

  await device(page, 'Rosa tablet')
  await press('Remove')
  await dialog().getByRole('button', { name: 'Remove' }).click()
  await cut()
  await expect(page.getByRole('link', { name: 'Rosa tablet', exact: true })).toHaveCount(0)

  await open(page, '/settings/backup')
  await page.getByLabel('Backup file').setInputFiles(backup)
  await page.getByLabel('Passphrase of that file', { exact: true }).fill(passphrase)
  await press('Restore')
  await dialog().getByRole('button', { name: 'Restore' }).click()
  await freshly()
  const kept = page.getByRole('button', { name: 'Keep the change' })
  // Everything comes back at once, so it is kept only by somebody who can still reach the page.
  await kept.click()
  await expect(page.getByText(/^Restored\./)).toBeVisible()
  await expect(kept).toHaveCount(0)
  await open(page, '/devices')
  await expect(page.getByRole('link', { name: 'Rosa tablet', exact: true })).toBeVisible()
  await reaches(DIRECT)
})

test('an edit of the WireGuard file by hand is shown, and applied', async () => {
  run('sed', '-i', 's/^# Name = Ann phone$/# Name = Ann old phone/', '/etc/wireguard/wg0.conf')
  await open(page, '/devices')
  await expect(page.getByText(/wg0\.conf was changed outside wgrest/)).toBeVisible({ timeout: 30_000 })
  await open(page, '/settings/networks/view?id=wg0')
  await expect(page.getByRole('link', { name: 'Changed outside wgrest' })).toBeVisible()
  await open(page, '/devices')
  await page.getByRole('link', { name: 'Look at it' }).click()
  await expect(page.getByRole('heading', { level: 1, name: 'wg0.conf' })).toBeVisible()
  await expect(page.getByText(/1 device changed/)).toBeVisible()
  await sound(page, 'a changed file')
  await press('Apply')
  await expect(page.getByText('Nothing in this file has been changed.')).toBeVisible()
  await open(page, '/devices')
  await expect(page.getByRole('link', { name: 'Ann old phone', exact: true })).toBeVisible()
})

test('the server is killed: the page says so and comes back by itself', async () => {
  await open(page, '/devices')
  process.kill(keeperPid(), 'SIGKILL')
  await expect(page.getByText(/This page has lost the server|does not answer\. Devices stay connected/)).toBeVisible()
  await sound(page, 'away')
  await expect(page.getByText('Connected again')).toBeVisible({ timeout: 60_000 })
  await expect(page.getByText(/This page has lost the server|does not answer\. Devices stay connected/)).toHaveCount(0)
  await reaches(DIRECT)
})

test('every screen, as the real server fills it', async () => {
  test.setTimeout(240_000)
  for (const screen of ['/devices', '/devices/add', '/devices/add?with=app', '/exits', '/exits/view?id=direct', '/check', '/settings', '/settings/networks', '/settings/networks/view?id=wg0', '/settings/networks/view?file=wg0', '/settings/admins', '/settings/backup', '/settings/log', '/settings/engines', '/settings/tokens', '/settings/data']) {
    await open(page, screen)
    await sound(page, screen)
  }
})

test('names that are HTML, right-to-left or very long stay text in their place', async () => {
  test.setTimeout(300_000)
  const api = (method: string, path: string, body: object) =>
    page.evaluate(
      async ([method, path, body]) => {
        const headers = { Authorization: `Bearer ${localStorage.getItem('session')}`, 'Content-Type': 'application/json', 'If-Match': '*' }
        const answer = await fetch(`/api/v1${path}`, { method, headers, body })
        return { status: answer.status, body: await answer.json() }
      },
      [method, path, JSON.stringify(body)] as const,
    )
  const html = `<img src=x onerror="document.title='run'"><a href="javascript:document.title='run'">x</a>`
  const long = 'W'.repeat(200)
  const hebrew = 'שלום '.repeat(20).trim()
  // Marks that turn the text after them round are no part of a name.
  expect((await api('POST', '/devices', { name: 'a\u202egnp.exe', link: true })).status).toBe(422)
  const added = []
  for (const name of [html, long, hebrew]) {
    const answer = await api('POST', '/devices', { name, person: name, note: name, link: true })
    expect(answer.status, JSON.stringify(answer.body)).toBe(200)
    added.push(answer.body.device)
    expect((await api('POST', '/admins', { name })).status).toBe(200)
    expect((await api('POST', '/tokens', { name, kind: 'metrics' })).status).toBe(200)
    expect((await api('POST', '/exits', { name, file: readFileSync(`${T}/provider.conf`, 'utf8'), when_down: 'block', devices: [] })).status).toBe(200)
  }
  expect((await api('PATCH', '/networks/wg0', { title: long })).status).toBe(200)
  const views = added.flatMap(({ device }) => [`/devices/view?id=${device.id}`, `/devices?person=${encodeURIComponent(device.person)}`])
  for (const screen of [...views, '/devices', '/devices/add', '/exits', '/check', '/settings', '/settings/networks', '/settings/networks/view?id=wg0', '/settings/admins', '/settings/log', '/settings/tokens']) {
    await open(page, screen)
    await sound(page, `${screen}, odd names`)
    await expect(page.locator('main img, main a[href^="javascript"]')).toHaveCount(0)
    expect(await page.title()).not.toBe('run')
  }
  const second = await browserAt(other)
  for (const { link } of added) {
    await second.page.goto(`${ORIGIN}/setup#${link}`)
    await expect(second.page.getByRole('heading', { name: 'Set up' })).toBeVisible()
    await sound(second.page, 'setup link, odd name')
    expect(await second.page.title()).toBe('Set up a device')
  }
  await second.context.close()
  await logOut()
  // The name is there to be offered again; nothing that opens the server is.
  const kept = await page.evaluate(() => Object.entries({ ...localStorage, ...sessionStorage }).filter(([, value]) => value.length > 20))
  expect(kept, 'left in the browser').toEqual([])
})
