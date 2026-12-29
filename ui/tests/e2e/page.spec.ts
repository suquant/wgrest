import { APP_SCREENS, CHECK, expect, logIn, open, problems, sound, test, world } from './helpers.ts'
import type { APIRequestContext } from '@playwright/test'

for (const width of [375, 1280])
  for (const scheme of ['light', 'dark'] as const)
    test(`every screen at ${width} px, ${scheme}`, async ({ page, request }) => {
      test.setTimeout(240_000)
      await page.setViewportSize({ width, height: 812 })
      await page.emulateMedia({ colorScheme: scheme })
      for (const door of ['/login/', '/welcome/#welcome', '/setup/#code']) {
        await page.goto(door)
        await expect(page.locator('h1')).toBeVisible()
        await sound(page, door)
      }
      await logIn(page)
      await world(request, { live: { check: CHECK } })
      for (const screen of APP_SCREENS) {
        await open(page, screen)
        await sound(page, screen)
      }
    })

for (const width of [375, 1280])
  test(`a server without a network at ${width} px: its file first, then Add network`, async ({ page, request }) => {
    await page.setViewportSize({ width, height: 812 })
    await world(request, { unadopted: true })
    await logIn(page)
    const main = page.locator('main')
    await expect(main).toContainText(/This server already has a WireGuard file: wg0\.conf, \d+ devices\./)
    await expect(main.getByRole('link', { name: 'Look at it' })).toHaveClass(/main/)
    await expect(main.getByRole('button', { name: 'Add network' })).toBeVisible()
    await expect(main.getByRole('link', { name: 'Add device' })).toHaveCount(0)
    await sound(page, 'Devices')
    await open(page, '/devices/add')
    await expect(main).toContainText('There is no network yet.')
    await expect(page.getByLabel('Device name')).toHaveCount(0)
    await sound(page, 'Add device')
    for (const screen of ['/settings?change=port', '/settings/networks', '/exits', '/check']) {
      await open(page, screen)
      await sound(page, screen)
    }
    await open(page, '/devices')
    await main.getByRole('link', { name: 'Look at it' }).click()
    await main.getByRole('button', { name: 'Look after this network' }).click()
    await expect(page.getByRole('heading', { level: 1, name: 'Devices' })).toBeVisible()
    await expect(main.getByRole('rowheader').first()).toBeVisible()
  })

test('a file with a fault says its fault, and is not offered', async ({ page, request }) => {
  const broken = { file: 'wg0.conf', line: 4, code: 'save_config' }
  const file = { file: 'wg0', ours: false, devices: [], unnamed: 0, commands: [], edits: [], broken, seen: 'aa' }
  await world(request, { state: { networks: [], devices: [] }, files: [file] })
  await logIn(page)
  const main = page.locator('main')
  await expect(main).toContainText('Line 4 of wg0.conf says SaveConfig = true')
  await expect(main).not.toContainText('0 devices')
  await expect(main.getByRole('button', { name: 'Add network' })).toBeVisible()
  await main.getByRole('link', { name: 'Look at it' }).click()
  await expect(main).toContainText('Line 4 of wg0.conf')
  await expect(main).not.toContainText('No devices in this file.')
  await expect(main.getByRole('button', { name: 'Look after this network' })).toHaveCount(0)
})

test('a file is not taken over before each of its commands is ticked', async ({ page, request }) => {
  const file = { file: 'wg0', ours: false, devices: ['phone1'], unnamed: 0, commands: ['PostUp = one', 'PostDown = two'], edits: [], seen: 'aa' }
  await world(request, { unadopted: true, files: [file] })
  await logIn(page)
  const main = page.locator('main')
  await main.getByRole('link', { name: 'Look at it' }).click()
  await main.getByLabel('PostUp = one').check()
  await main.getByRole('button', { name: 'Look after this network' }).click()
  await expect(main).toContainText('Tick each command')
  await main.getByLabel('PostDown = two').check()
  await main.getByRole('button', { name: 'Look after this network' }).click()
  await expect(page.getByRole('heading', { level: 1, name: 'Devices' })).toBeVisible()
})

test('without a network and without a file it is Add network', async ({ page, request }) => {
  await world(request, { state: { networks: [], devices: [] } })
  await logIn(page)
  await expect(page.locator('main').getByRole('link', { name: 'Add device' })).toHaveCount(0)
  await page.locator('main').getByRole('button', { name: 'Add network' }).click()
  await expect(page.getByRole('dialog', { name: 'Add network' })).toBeVisible()
})

for (const [how, origin] of [
  ['plain HTTP', 'http://plain.test:8781'],
  ['HTTPS', 'https://127.0.0.1:8782'],
])
  test(`a device over ${how}: the key stays in the page, and leaving asks first`, async ({ page, request }) => {
    await logIn(page, origin)
    expect(await page.evaluate(() => !!crypto.subtle)).toBe(how === 'HTTPS')
    await open(page, '/devices/add')
    await page.getByLabel('Device name').fill('Kitchen tablet')
    await page.getByRole('button', { name: 'Add device' }).click()
    await expect(page.getByRole('img', { name: 'QR code with the setup of Kitchen tablet' })).toBeVisible()
    await expect(page.locator('.route > .stop').first()).toContainText('Kitchen tablet')
    await sound(page, 'code')
    const file = await page.locator('pre.code').textContent()
    const privateKey = /PrivateKey = (\S{43}=)/.exec(file ?? '')?.[1]
    expect(privateKey).toBeTruthy()
    const sent = (await (await request.get('/__seen')).json()) as { path: string; body: string }[]
    expect(sent.find((r) => r.path === '/devices')?.body).toContain('public_key')
    expect(sent.filter((r) => r.body.includes(privateKey!))).toEqual([])
    expect(await page.evaluate(() => JSON.stringify([{ ...localStorage }, { ...sessionStorage }, history.state]))).not.toContain(privateKey)

    await page.getByRole('link', { name: 'Exits' }).click()
    await expect(page.getByRole('dialog', { name: 'Leave this page?' })).toBeVisible()
    await expect(page.getByRole('button', { name: 'Stay' })).toBeFocused()
    await page.getByRole('button', { name: 'Stay' }).click()
    await expect(page.getByRole('heading', { name: 'Add Kitchen tablet' })).toBeVisible()
    await page.getByRole('link', { name: 'Exits' }).click()
    await page.getByRole('button', { name: 'Leave' }).click()
    await expect(page.getByRole('heading', { level: 1, name: 'Exits' })).toBeVisible()
  })

test('nothing arrives, then the handshake does', async ({ page, request }) => {
  await page.clock.install()
  await logIn(page)
  await open(page, '/devices/add')
  await page.getByLabel('Device name').fill('Rosa tablet')
  await page.getByRole('button', { name: 'Add device' }).click()
  await expect(page.getByText('Waiting for the first handshake')).toBeVisible()
  await page.clock.fastForward(31_000)
  await expect(page.getByText('1 other device is online, so the server is fine.', { exact: false })).toBeVisible()
  await expect(page.getByText('Try another network', { exact: false })).toHaveCount(0)
  await page.clock.fastForward(100_000)
  await expect(page.getByText('Try another network', { exact: false })).toBeVisible()
  await expect(page.getByRole('link', { name: 'Use the ForestVPN app' })).toBeVisible()
  await world(request, { live: { devices: { n4w1d000: { state: 'online', handshake: 1798102800, down: 0, up: 0, day: 0 } } } })
  await expect(page.getByText('Its traffic now leaves from', { exact: false })).toBeVisible()
})

test('a setup link asks for no login and takes no key from the server', async ({ page, request }) => {
  const download = page.waitForEvent('download')
  await page.setViewportSize({ width: 375, height: 812 })
  await page.goto('/setup/#code')
  await expect(page.getByRole('heading', { name: 'Set up “Rosa phone”' })).toBeVisible()
  await page.getByRole('button', { name: 'Save my settings' }).click()
  expect((await download).suggestedFilename()).toBe('rosa-phone.conf')
  await expect(page.getByText('Saved as rosa-phone.conf.')).toBeVisible()
  const sent = (await (await request.get('/__seen')).json()) as { path: string; body: string }[]
  expect(sent.find((r) => r.path === '/links/use')?.body).toMatch(/"public_key":"[^"]{44}"/)
})

test('a dead link says the same for every reason', async ({ page, request }) => {
  await world(request, { answers: { 'POST /links/open': { status: 410, body: { code: 'link_gone' } } } })
  await page.goto('/setup/#used')
  await expect(page.getByRole('heading', { name: 'This link does not work any more' })).toBeVisible()
})

test('a lost stream stops every action and keeps what it knew', async ({ page, request }) => {
  await logIn(page)
  await world(request, { down: true })
  await expect(page.getByText('This page has lost the server.', { exact: false })).toBeVisible()
  await expect(page.getByRole('button', { name: 'Actions for Rosa phone, Rosa' })).toBeDisabled()
  await expect(page.getByRole('link', { name: 'Rosa phone' })).toBeVisible()
  await world(request, { down: false })
  await expect(page.getByText('Connected again')).toBeVisible()
  await expect(page.getByRole('button', { name: 'Actions for Rosa phone, Rosa' })).toBeEnabled()
})

test('search finds “rosa phone” and “phone rosa”', async ({ page }) => {
  await logIn(page)
  for (const query of ['rosa phone', 'phone rosa']) {
    await page.getByRole('searchbox').fill(query)
    await expect(page.locator('tbody tr')).toHaveCount(1)
  }
  await page.getByRole('searchbox').fill('greta tv')
  await expect(page.getByRole('heading', { name: 'No device matches “greta tv”' })).toBeVisible()
})

test('by keyboard: log in, pause a device from the list, add one', async ({ page, request }) => {
  await page.goto('/login/')
  await page.getByLabel('Name', { exact: true }).focus()
  await page.keyboard.type('rosa')
  await page.keyboard.press('Tab')
  await page.keyboard.type('a few words are fine')
  await page.keyboard.press('Enter')
  await expect(page.getByRole('heading', { level: 1, name: 'Devices' })).toBeVisible()
  await page.getByRole('button', { name: 'Actions for Rosa phone, Rosa' }).focus()
  await page.keyboard.press('Enter')
  await page.keyboard.press('Tab')
  await expect(page.getByRole('button', { name: 'Pause' })).toBeFocused()
  await page.keyboard.press('Enter')
  await expect(page.getByText('Rosa phone paused')).toBeVisible()
  await page.getByRole('link', { name: 'Add device' }).focus()
  await page.keyboard.press('Enter')
  await expect(page.getByLabel('Device name')).toBeFocused()
  await page.keyboard.type('Attic phone')
  await page.keyboard.press('Enter')
  await expect(page.getByRole('heading', { name: 'Add Attic phone' })).toBeVisible()
  const sent = (await (await request.get('/__seen')).json()) as { path: string }[]
  expect(sent.map((r) => r.path)).toContain('/devices/k7m2q9x4/pause')
})

test('a refusal stands beside its field', async ({ page, request }) => {
  await logIn(page)
  await world(request, { answers: { 'POST /devices': { status: 409, body: { code: 'name_taken', field: 'name', values: { person: 'Rosa' } } } } })
  await open(page, '/devices/add')
  await page.getByLabel('Device name').fill('Rosa phone')
  await page.getByRole('button', { name: 'Add device' }).click()
  await expect(page.getByLabel('Device name')).toHaveAttribute('aria-invalid', 'true')
  await expect(page.locator('p.err')).toHaveText('Rosa already has a device with this name.')
  await expect(page.getByLabel('Device name')).toBeFocused()
})

test('Escape on typed text asks before it throws it away', async ({ page }) => {
  await logIn(page)
  await open(page, '/settings')
  await page.getByRole('button', { name: 'Change address' }).click()
  await page.getByRole('textbox', { name: 'Address' }).fill('vpn.example.org')
  await page.keyboard.press('Escape')
  await expect(page.getByText('Discard what you typed?')).toBeVisible()
  await page.getByRole('button', { name: 'Keep editing' }).click()
  await expect(page.getByRole('textbox', { name: 'Address' })).toHaveValue('vpn.example.org')
  await page.keyboard.press('Escape')
  await page.getByRole('button', { name: 'Discard' }).click()
  await expect(page.getByRole('dialog')).toHaveCount(0)
})

test('Replace opened by its address shows the new code', async ({ page }) => {
  await logIn(page)
  await open(page, '/devices/add?replace=k7m2q9x4')
  // A stray Enter must not end the old key.
  await expect(page.getByRole('button', { name: 'Keep the old key' })).toBeFocused()
  await page.getByRole('button', { name: 'Replace', exact: true }).click()
  await expect(page.getByRole('img', { name: 'QR code with the setup of Rosa phone' })).toBeVisible()
  await expect(page.getByRole('heading', { level: 1 })).toHaveText('Replace Rosa phone')
})

test('a file of the program that needs the password again asks for it', async ({ page, request }) => {
  await logIn(page)
  await world(request, { answers: { 'PUT /engine/file': { status: 403, body: { code: 'password_again' } } } })
  await open(page, '/settings/engines')
  await page.getByText('Use a file from this computer').click()
  for (const label of ['Manifest', 'Signature', 'Archive']) await page.getByLabel(label).setInputFiles({ name: label, mimeType: 'application/octet-stream', buffer: Buffer.from('x') })
  await page.getByRole('button', { name: 'Install these files' }).click()
  const again = page.getByRole('dialog', { name: 'Type your password again' })
  await expect(again).toBeVisible()
  // The old session ends with that: the page goes on with the new one and is not logged out.
  await world(request, { answers: { 'PUT /engine/file': { status: 204, body: null } } })
  await again.getByLabel('Password', { exact: true }).fill('a few words are fine')
  await again.getByRole('button', { name: 'Go on' }).click()
  await expect(again).toHaveCount(0)
  await expect(page.getByRole('heading', { level: 1, name: 'Engines' })).toBeVisible()
  // The last file is sent after the dialog has gone.
  const puts = async () => ((await (await request.get('/__seen')).json()) as { method: string }[]).filter((s) => s.method === 'PUT').length
  await expect.poll(puts).toBe(4)
})

test('a button the server refuses says why in a banner, never in a toast', async ({ page, request }) => {
  await logIn(page)
  await world(request, { answers: { 'POST /devices/k7m2q9x4/pause': { status: 409, body: { code: 'changed_on_disk' } } } })
  await open(page, '/devices/view?id=k7m2q9x4')
  await page.getByRole('button', { name: 'Pause' }).click()
  await expect(page.locator('.banner')).toContainText('This network was changed outside wgrest.')
  await expect(page.locator('.toast')).toHaveCount(0)
})

test('a silent server part is told apart from a lost server', async ({ page, request }) => {
  await logIn(page)
  await world(request, { answers: { 'GET /events': { status: 503, body: { code: 'keeper_away' } } } })
  await world(request, { down: true })
  await world(request, { down: false })
  await expect(page.getByText('the part that manages devices does not answer', { exact: false })).toBeVisible({ timeout: 10_000 })
  await expect(page.getByText('This page has lost the server.', { exact: false })).toHaveCount(0)
  await expect(page.getByRole('button', { name: 'Actions for Rosa phone, Rosa' })).toBeDisabled()
})

test('a stream that goes silent counts as lost', async ({ page }) => {
  await page.clock.install()
  await logIn(page)
  await expect(page.getByRole('button', { name: 'Actions for Rosa phone, Rosa' })).toBeEnabled()
  // The server says something every 20 seconds; this one has stopped.
  await page.clock.runFor(46_000)
  await expect(page.getByText('This page has lost the server.', { exact: false })).toBeVisible()
})

test('a new device is not made for home by accident', async ({ page, request }) => {
  await logIn(page)
  await page.goto('/#/devices/add')
  const note = page.getByText('works only in its own network')
  await expect(page.getByLabel('Device name')).toBeVisible()
  await expect(note).toHaveCount(0)
  await world(request, { server: { address: '192.168.1.2' } })
  await expect(note).toContainText('192.168.1.2')
  await page.getByRole('link', { name: 'Set the address' }).click()
  await expect(page.getByRole('dialog', { name: 'Address' })).toBeVisible()
})

test('a change that was kept is never called undone', async ({ page, request }) => {
  await logIn(page)
  await world(request, { live: { confirm: { id: 'c', until: 1798102860 } } })
  await expect(page.getByRole('button', { name: 'Keep the change' })).toBeVisible()
  await page.getByRole('button', { name: 'Keep the change' }).click()
  // The server's next document may come seconds after its answer.
  await expect(page.locator('.toast')).toHaveText('Kept')
  await world(request, { live: { confirm: null } })
  await expect(page.getByRole('button', { name: 'Keep the change' })).toHaveCount(0)
  // Past the time it would have been undone.
  await world(request, { live: { at: 1798102870 } })
  await page.waitForTimeout(500)
  await expect(page.getByText('The change was undone.', { exact: false })).toHaveCount(0)
})

test('a change is not offered for keeping under a name that it takes away', async ({ page, request }) => {
  await logIn(page, 'http://plain.test:8781')
  const banner = page.locator('.banner', { hasText: 'This change undoes itself' })
  await world(request, { server: { address: 'new.example.net' }, live: { confirm: { id: 'c', until: 1798102860 } } })
  await expect(banner).toContainText('no longer answers at plain.test. Open it at new.example.net')
  await expect(banner.getByRole('button')).toHaveCount(0)
  await world(request, { server: { address: 'plain.test' } })
  await expect(banner.getByRole('button', { name: 'Keep the change' })).toBeVisible()
})

test('a change nobody kept is called undone', async ({ page, request }) => {
  await logIn(page)
  await world(request, { live: { confirm: { id: 'c', until: 1798102860 } } })
  await expect(page.getByRole('button', { name: 'Keep the change' })).toBeVisible()
  await world(request, { live: { confirm: null, at: 1798102861 } })
  await expect(page.getByText('The change was undone.', { exact: false })).toBeVisible()
})

test('Back while a code is shown asks, and asks again after Stay', async ({ page }) => {
  await logIn(page)
  await open(page, '/devices/add')
  await page.getByLabel('Device name').fill('Kitchen tablet')
  await page.getByRole('button', { name: 'Add device' }).click()
  await expect(page.getByRole('img', { name: /QR code/ })).toBeVisible()
  for (let i = 0; i < 2; i++) {
    await page.goBack()
    await expect(page.getByRole('dialog', { name: 'Leave this page?' })).toBeVisible()
    await page.getByRole('button', { name: 'Stay' }).click()
    await expect(page.getByRole('img', { name: /QR code/ })).toBeVisible()
  }
})

test('Escape gives the focus back to the menu button, and twice Escape loses no dialog', async ({ page }) => {
  await logIn(page)
  const more = page.getByRole('button', { name: 'Actions for Rosa phone, Rosa' })
  await more.click()
  await page.getByRole('button', { name: 'Rename' }).click()
  await page.keyboard.press('Escape')
  await expect(more).toBeFocused()
  await open(page, '/settings')
  await page.getByRole('button', { name: 'Change address' }).click()
  await page.getByRole('textbox', { name: 'Address' }).fill('vpn.example.org')
  await page.keyboard.press('Escape')
  await page.keyboard.press('Escape')
  await page.keyboard.press('Escape')
  if (!(await page.getByRole('dialog').count())) await page.getByRole('button', { name: 'Change address' }).click()
  await expect(page.getByRole('dialog')).toBeVisible()
})

for (const [path, kind] of [['/setup/#code', 'setup'], ['/welcome/#welcome', 'first login']])
  test(`a server that cannot answer does not call the ${kind} link dead`, async ({ page, request }) => {
    await world(request, { answers: { 'POST /links/open': { status: 503, body: { code: 'keeper_away' } } } })
    await page.goto(path!)
    await expect(page.getByRole('button', { name: 'Try again' })).toBeVisible()
    await expect(page.getByText('This link does not work', { exact: false })).toHaveCount(0)
  })

test('when the wait after too many tries is over, the page stops asking to wait', async ({ page, request }) => {
  await page.clock.install()
  await world(request, { answers: { 'POST /login': { status: 429, body: { code: 'slow_down', values: { retry_in: 3 } } } } })
  await page.goto('/login/')
  await page.getByLabel('Name', { exact: true }).fill('rosa')
  await page.getByLabel('Password', { exact: true }).fill('wrong words here')
  await page.getByRole('button', { name: 'Log in' }).click()
  await expect(page.getByText('Too many tries. Wait 3 seconds.')).toBeVisible()
  for (let i = 0; i < 4; i++) await page.clock.runFor(1100)
  await expect(page.getByRole('button', { name: 'Log in' })).toBeEnabled()
  await expect(page.getByText('Too many tries.', { exact: false })).toHaveCount(0)
})

const ROTTERDAM = { id: '7101', etag: '1', name: 'Rotterdam', kind: 'file', when_down: 'block', ipv6: true, location: null }
const silent = async (request: APIRequestContext) => {
  const state = await (await request.get('/api/v1/state', { headers: { Authorization: 'Bearer session-1' } })).json()
  state.devices[0].exit = '7101'
  await world(request, {
    state: { exits: [ROTTERDAM], devices: state.devices },
    live: {
      exits: { '7101': { state: 'no_answer', since: 1798102000 } },
      faults: [{ step: 'exit', code: 'exit_no_answer', values: { exit: 'Rotterdam' }, since: 1798102000 }],
      devices: { k7m2q9x4: { state: 'no_internet', reason: 'exit_no_answer', values: { exit: 'Rotterdam' }, handshake: 1798102798, down: 0, up: 0, day: 0 } },
    },
  })
}

test('a silent exit is said on Devices and on its device, with what to do', async ({ page, request }) => {
  await logIn(page)
  await silent(request)
  const banner = page.locator('.banner')
  await expect(banner).toContainText('Exit Rotterdam does not answer')
  await expect(banner).toContainText('1 device has no internet since')
  await expect(banner.getByRole('link', { name: 'Choose another exit' })).toBeVisible()
  await open(page, '/devices?show=no-internet')
  await expect(page.getByText('1 of 2 shown, the ones without internet.', { exact: false })).toBeVisible()
  await open(page, '/devices/view?id=k7m2q9x4')
  await expect(banner).toContainText('Block is on, so nothing of it leaves')
  // The phone reaches the server: the line breaks at the exit, not at the phone.
  await expect(page.locator('.route > .stop').first()).not.toHaveAttribute('data-cut')
  await expect(page.locator('.route > .stop').first()).toContainText('Connected')
})

test('Choose another exit offers the other exits and moves the devices', async ({ page, request }) => {
  await logIn(page)
  await silent(request)
  await page.locator('.banner').getByRole('link', { name: 'Choose another exit' }).click()
  const dialog = page.getByRole('dialog', { name: 'Choose another exit' })
  await expect(dialog.getByRole('radio', { name: /Direct/ })).toBeChecked()
  await dialog.getByRole('button', { name: 'Move 1 device' }).click()
  await expect(dialog).toHaveCount(0)
  const sent = (await (await request.get('/__seen')).json()) as { method: string; path: string; body: string }[]
  expect(sent.find((r) => r.method === 'PATCH' && r.path === '/devices/k7m2q9x4')?.body).toBe('{"exit":"direct"}')
})

const checkOf = (...steps: object[]) => ({ live: { check: { ...CHECK, steps } } })

test('each broken step of the check has its words and its way out', async ({ page, request }) => {
  await logIn(page)
  await open(page, '/check')
  await world(request, checkOf({ step: 'exit', exit: 'forestvpn', result: 'broken', code: 'free_used_up', values: { until: 1798102800 } }))
  for (const name of ['Use Direct', 'Wait']) await expect(page.getByRole('button', { name })).toBeVisible()
  await expect(page.getByRole('link', { name: 'Choose another exit' })).toBeVisible()
  await world(request, checkOf({ step: 'engine', result: 'broken', code: 'module_missing', values: { command: 'apt install wireguard' } }))
  await expect(page.getByText('Cannot install it?', { exact: false })).toBeVisible()
  await world(request, { server: { container: true }, ...checkOf({ step: 'other_firewalls', result: 'broken', code: 'dropped_by', values: { name: 'Docker' } }) })
  await expect(page.getByText('Run this on the host:')).toBeVisible()
  await expect(page.locator('.path .copy')).toContainText('--comment wgrest')
  // Nothing to press beside the step: the filled button is Run check.
  await world(request, checkOf({ step: 'engine', result: 'fine' }, { step: 'port', result: 'broken', code: 'no_packets' }, { step: 'exit', exit: 'direct', result: 'not_reached' }, { step: 'exit', exit: '7101', result: 'not_reached' }))
  await expect(page.getByRole('button', { name: 'Run check' })).toHaveClass(/main/)
  await expect(page.getByText('1 more step, not reached')).toBeVisible()
})

test('the page of a person has the way back on top, and resumes all who are paused', async ({ page, request }) => {
  await logIn(page)
  await open(page, '/devices?person=Rosa')
  await expect(page.getByRole('searchbox')).toHaveCount(0)
  expect(await page.locator('main .wrap > *').first().innerText()).toBe('All devices')
  await world(request, { live: { devices: { k7m2q9x4: { state: 'paused', down: 0, up: 0, day: 0 } } } })
  await page.getByRole('button', { name: 'Resume all' }).click()
  await expect.poll(async () => ((await (await request.get('/__seen')).json()) as { path: string }[]).map((r) => r.path)).toContain('/people/Rosa/resume')
})

test('an empty filter does not speak of a search', async ({ page }) => {
  await logIn(page)
  await open(page, '/devices?show=no-internet')
  await expect(page.getByRole('heading', { name: 'Every device has internet.' })).toBeVisible()
  await open(page, '/devices?person=Nobody')
  await expect(page.getByRole('heading', { name: 'No devices here.' })).toBeVisible()
  await expect(page.getByText('No device matches', { exact: false })).toHaveCount(0)
})

test('the setup page says the file step before the press, and names the code step', async ({ page }) => {
  await page.setViewportSize({ width: 375, height: 812 })
  await page.goto('/setup/#code')
  await expect(page.getByText('Choose rosa-phone.conf.', { exact: false })).toBeVisible()
  await expect(page.getByText('Your settings are made here, in this browser.')).toBeVisible()
  await page.setViewportSize({ width: 1280, height: 800 })
  await page.reload()
  await expect(page.getByText('Scan your code')).toBeVisible()
})

test('a setup link reads as never connected, not as waiting for a code', async ({ page }) => {
  await logIn(page)
  await open(page, '/devices/add')
  await page.getByLabel('Device name').fill('Rosa tablet')
  await page.getByRole('radio', { name: 'Somewhere else' }).check()
  await page.getByRole('button', { name: 'Add device' }).click()
  await expect(page.getByText('setup link ends in', { exact: false })).toBeVisible()
  await expect(page.getByText('Waiting for the first handshake')).toHaveCount(0)
})

test('the page of a device: whose DNS, how many of the person, the file, one paused line', async ({ page, request }) => {
  await logIn(page)
  await silent(request)
  const state = await (await request.get('/api/v1/state', { headers: { Authorization: 'Bearer session-1' } })).json()
  state.devices[0].dns = { address: '192.168.1.53' }
  state.devices[1].person = 'Rosa'
  await world(request, { state: { devices: state.devices } })
  await open(page, '/devices/view?id=k7m2q9x4')
  await expect(page.getByText('Asked outside this exit.')).toBeVisible()
  await expect(page.getByRole('link', { name: 'Rosa, 2 devices' })).toBeVisible()
  await page.getByText('Show the WireGuard file').click()
  await expect(page.locator('pre.code')).toContainText('PrivateKey = (not stored on the server)')
  await page.getByRole('button', { name: 'Change exit' }).click()
  await expect(page.getByRole('dialog', { name: 'Change exit' })).toContainText('No new code is needed.')
  await page.keyboard.press('Escape')
  state.devices[0] = { ...state.devices[0], status: 'paused', since: 1798102800 }
  await world(request, { state: { devices: state.devices }, live: { devices: { k7m2q9x4: { state: 'paused', down: 0, up: 0, day: 0 } } } })
  await expect(page.getByText('It cannot connect, also after a restart.')).toBeVisible()
  expect((await page.locator('main').innerText()).match(/Paused/g)).toHaveLength(1)
})

test('an exit that is gone is not called a device', async ({ page }) => {
  await logIn(page)
  await open(page, '/exits/view?id=7999')
  await expect(page.getByRole('heading', { name: 'This exit does not exist any more.' })).toBeVisible()
})

test('a button of a fact is named once', async ({ page }) => {
  await logIn(page)
  await open(page, '/settings')
  await expect(page.getByRole('button', { name: 'Hide ForestVPN', exact: true })).toBeVisible()
})

test('an IPv6 address of the server stands in brackets before the port', async ({ page, request }) => {
  await logIn(page)
  await world(request, { server: { address: '2001:db8::7' }, live: { old_address: ['k7m2q9x4'] } })
  await expect(page.locator('.banner .copy').first()).toContainText('[2001:db8::7]:51820')
})

test('a write that was never answered names what to look at', async ({ page }) => {
  await logIn(page)
  await open(page, '/devices/view?id=k7m2q9x4')
  await page.route('**/api/v1/devices/*/pause', (route) => route.abort())
  await page.getByRole('button', { name: 'Pause' }).click()
  await expect(page.locator('.banner')).toContainText('Look at Rosa phone before you try again.')
  problems.length = 0
})

test('the mark takes the colour of the theme', async ({ page }) => {
  await page.emulateMedia({ colorScheme: 'dark' })
  await logIn(page)
  const accent = await page.evaluate(() => {
    const probe = document.body.appendChild(document.createElement('p'))
    probe.style.color = 'var(--accent)'
    return getComputedStyle(probe).color
  })
  expect(await page.locator('.brand svg').evaluate((e) => getComputedStyle(e).color)).toBe(accent)
})

test('1,000 devices: the list comes, search answers and a tick stays short', async ({ page, request }) => {
  await logIn(page)
  const state = await (await request.get('/api/v1/state', { headers: { Authorization: 'Bearer session-1' } })).json()
  const devices = Array.from({ length: 1000 }, (_, i) => ({ ...state.devices[0], id: `d${i}`, name: `Phone ${i}`, person: `Person ${i % 90}` }))
  const live = Object.fromEntries(devices.map((d) => [d.id, { state: 'online', handshake: 1798102798, down: 1000, up: 1000, day: 1e9 }]))
  await world(request, { state: { devices }, live: { devices: live } })
  await expect(page.locator('tbody tr')).toHaveCount(1000, { timeout: 5000 })
  const started = Date.now()
  await page.getByRole('searchbox').fill('phone 777')
  await expect(page.locator('tbody tr')).toHaveCount(1)
  expect(Date.now() - started).toBeLessThan(3000)
  await page.getByRole('searchbox').fill('')
  // The longest the main thread was held while the list sat there, ticking once a second.
  const longest = await page.evaluate(
    () =>
      new Promise<number>((done) => {
        let worst = 0
        new PerformanceObserver((list) => list.getEntries().forEach((e) => (worst = Math.max(worst, e.duration)))).observe({ type: 'longtask' })
        setTimeout(() => done(worst), 3500)
      }),
  )
  console.log('longest task with 1,000 devices, ms:', longest)
  expect(longest).toBeLessThan(400)
})

test('every dialog and sheet passes axe and does not scroll sideways', async ({ page, request }) => {
  test.setTimeout(180_000)
  await page.setViewportSize({ width: 375, height: 812 })
  await logIn(page)
  const DIALOGS: [string, (string | RegExp)[]][] = [
    ['/exits', ['Add WireGuard file', 'Turn on ForestVPN Free', 'Turn on']],
    ['/devices/view?id=k7m2q9x4', ['Replace', 'Remove', 'Change person', 'Change access', 'Change exit', 'Change dns', 'Change address', 'Change end date', 'Change note']],
    ['/settings', ['Change address', 'Change port', 'Change reachable from', 'Change certificate', 'Change ipv6', 'Change dns for new devices', 'Change your password', 'Change two-step codes', 'Change security notices', 'Hide ForestVPN']],
    ['/settings/admins', ['Add admin', 'Remove rosa']],
    ['/settings/tokens', ['Make a token', 'Remove test']],
    ['/settings/networks', ['Add network']],
    ['/settings/networks/view?id=wg0', ['Change range', 'Change engine', 'Stop']],
  ]
  for (const [screen, buttons] of DIALOGS)
    for (const name of buttons) {
      await open(page, '/check')
      await open(page, screen)
      await page.getByRole('button', { name, exact: true }).first().click()
      await expect(page.getByRole('dialog'), `${screen} ${name}`).toBeVisible()
      await expect(page.locator('dialog [aria-busy="true"]')).toHaveCount(0)
      await sound(page, `${screen} ${name}`)
    }
})

test('copying works without a clipboard, over plain HTTP', async ({ page }) => {
  await logIn(page, 'http://plain.test:8781')
  await open(page, '/devices/view?id=k7m2q9x4')
  expect(await page.evaluate(() => !!navigator.clipboard)).toBe(false)
  await page.getByRole('button', { name: 'Copy key' }).click()
  await expect(page.getByRole('button', { name: 'Copy key' })).toHaveText('Copied')
})

test('a preset password leads to choosing one', async ({ page, request }) => {
  await world(request, { answers: { 'POST /login': { status: 200, body: { choose: 'welcome' } } } })
  await page.goto('/login/')
  await page.getByLabel('Name', { exact: true }).fill('admin')
  await page.getByLabel('Password', { exact: true }).fill('from the provider')
  await page.getByRole('button', { name: 'Log in' }).click()
  await expect(page.getByRole('heading', { name: 'Choose your password' })).toBeVisible()
})

test('a fault that is not of the route is still said', async ({ page, request }) => {
  await logIn(page)
  for (const [code, words] of [
    ['disk_full', 'disk is full'],
    ['clock_unsure', 'clock cannot be trusted'],
    ['certificate_expiring', 'certificate ends soon'],
    ['kept_removing', 'keeps removing'],
    ['route_left_out', 'got no route'],
  ]) {
    await world(request, { live: { faults: [{ step: 'save', code, values: { range: '192.0.2.0/24' }, since: 1798102000 }] } })
    await expect(page.locator('.banner', { hasText: words! })).toBeVisible()
  }
})

test('after Remove the focus goes to the heading of the list', async ({ page }) => {
  await logIn(page)
  await page.getByRole('button', { name: 'Actions for Rosa phone, Rosa' }).click()
  await page.getByRole('button', { name: 'Remove' }).click()
  await page.getByRole('dialog').getByRole('button', { name: 'Remove' }).click()
  await expect(page.getByRole('dialog')).toHaveCount(0)
  await expect(page.getByRole('heading', { level: 1 })).toBeFocused()
})

test('the theme is a line of the list, its three choices side by side', async ({ page }) => {
  await logIn(page)
  await open(page, '/settings')
  const tops = await page.locator('dl .themes label').evaluateAll((all) => all.map((e) => e.getBoundingClientRect().top))
  expect(tops).toHaveLength(3)
  expect(new Set(tops).size).toBe(1)
  await page.getByRole('radio', { name: 'Dark' }).check()
  await expect(page.locator('html')).toHaveAttribute('data-theme', 'dark')
})


test('a proxy is set by its address, and the way back is the certificate of the server itself', async ({ page, request }) => {
  const asked = async () => {
    const seen = (await (await request.get('/__seen')).json()) as { method: string; path: string; body: string }[]
    return seen.filter((s) => s.method === 'PATCH' && s.path === '/settings').map((s) => JSON.parse(s.body))
  }
  await logIn(page)
  await open(page, '/settings')
  await page.getByRole('button', { name: 'Change certificate' }).click()
  const dialog = page.getByRole('dialog')
  await expect(dialog.getByRole('radio')).toHaveCount(2)
  await dialog.getByRole('radio', { name: 'That of a proxy' }).check()
  await expect(dialog.getByRole('radio', { name: 'That of a proxy' })).toBeFocused()
  await dialog.getByLabel('Name of the page').fill('dash.example.net')
  await dialog.getByLabel('IP address').fill('traefik')
  await dialog.getByRole('button', { name: 'Save' }).click()
  await expect(dialog).toContainText('Type the IP address of the proxy, not its name')
  expect(await asked()).toEqual([])
  await sound(page, 'Certificate, a proxy')
  await dialog.getByLabel('IP address').fill('172.20.0.5')
  await dialog.getByRole('button', { name: 'Save' }).click()
  await expect(dialog).toHaveCount(0)
  const certificate = { proxy: { name: 'dash.example.net', from: '172.20.0.5/32' } }
  expect(await asked()).toEqual([{ certificate }])

  await world(request, { server: { certificate } })
  await expect(page.locator('main')).toContainText('dash.example.net, behind a proxy at 172.20.0.5')
  await page.getByRole('button', { name: 'Change certificate' }).click()
  await expect(dialog.getByLabel('IP address')).toHaveValue('172.20.0.5/32')
  await dialog.getByRole('radio', { name: "The server's own" }).check()
  await expect(dialog.getByRole('textbox')).toHaveCount(0)
  await dialog.getByRole('button', { name: 'Save' }).click()
  await expect(dialog).toHaveCount(0)
  expect((await asked())[1]).toEqual({ certificate: 'own' })
})

test('a kernel without IPv6: Settings says so and offers no switch', async ({ page, request }) => {
  await world(request, { server: { no_ipv6: true } })
  await logIn(page)
  await open(page, '/settings')
  await expect(page.getByText("Not available: this machine's kernel has no IPv6.", { exact: false })).toBeVisible()
  await expect(page.getByRole('button', { name: 'Change dns for new devices' })).toBeVisible()
  await expect(page.getByRole('button', { name: 'Change ipv6' })).toHaveCount(0)
  await open(page, '/devices/view?id=k7m2q9x4')
  await expect(page.locator('main')).toContainText('10.86.12.2')
  await expect(page.locator('main')).not.toContainText('fd4c:91e2')
})
