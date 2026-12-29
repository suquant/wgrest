// Where ForestVPN is offered, and where it is not.

import { APP_SCREENS, CHECK, expect, logIn, open, test, world } from './helpers.ts'

test('ForestVPN is named only where it may be', async ({ page, request }) => {
  for (const door of ['/login/', '/welcome/#welcome', '/setup/#code']) {
    await page.goto(door)
    await expect(page.locator('h1')).toBeVisible()
    expect(await page.locator('body').innerText(), door).not.toContain('ForestVPN')
  }
  await logIn(page)
  const named = async () => {
    const found: string[] = []
    for (const screen of APP_SCREENS.filter((s) => s !== '/devices/add?with=app')) {
      await open(page, screen)
      if ((await page.locator('body').innerText()).includes('ForestVPN')) found.push(screen)
    }
    return found
  }
  await world(request, { live: { check: CHECK } })
  // The question in Add device, Exits, the line beside a fault, Engines, the way to hide it, and
  // the list of what is stored.
  expect(await named()).toEqual(['/devices/add', '/exits', '/check', '/settings', '/settings/engines', '/settings/data'])
  await expect(page.getByText('This link tells', { exact: false })).toHaveCount(0)

  await world(request, { server: { hide_forestvpn: true } })
  await open(page, '/settings')
  await expect(page.getByText('ForestVPN is hidden')).toBeVisible()
  await expect(page.getByRole('button', { name: 'Show again forestvpn' })).toBeVisible()
  for (const screen of ['/devices', '/devices/add', '/exits', '/check', '/settings/networks', '/settings/data']) {
    await open(page, screen)
    expect(await page.locator('body').innerText(), screen).not.toContain('ForestVPN')
  }
})

test('the line of the app stands beside a closed port, once', async ({ page, request }) => {
  await logIn(page)
  await world(request, { live: { check: CHECK } })
  await open(page, '/check')
  await expect(page.getByRole('link', { name: 'Use the ForestVPN app' })).toHaveCount(1)
  await expect(page.getByText('2 more steps, not reached')).toBeVisible()
  await world(request, { live: { check: { ...CHECK, steps: [{ step: 'nat', result: 'broken', code: 'nat_missing' }] } } })
  await expect(page.getByRole('heading', { name: 'The NAT rule is missing' })).toBeVisible()
  await expect(page.getByRole('link', { name: 'Use the ForestVPN app' })).toHaveCount(0)
  await expect(page.getByRole('button', { name: 'Put it back now' })).toBeVisible()
})

test('the question starts on the WireGuard app, and is not there when the app cannot be', async ({ page, request }) => {
  await logIn(page)
  await open(page, '/devices/add')
  await page.getByRole('radio', { name: /ForestVPN app/ }).check()
  await page.getByRole('button', { name: 'Show the steps' }).click()
  await expect(page.getByRole('heading', { name: 'Connect with the ForestVPN app' })).toBeVisible()
  await open(page, '/devices/add')
  await expect(page.getByRole('radio', { name: /WireGuard app/ })).toBeChecked()
  const gone = () => expect(page.getByRole('group', { name: 'How will this device connect?' })).toHaveCount(0)
  await world(request, { state: { apps: { possible: false, on: false, host_name: 'attic-server' } } })
  await gone()
  await world(request, { state: { apps: { possible: true, on: false, host_name: 'attic-server' } }, server: { host: { exits_and_engines_off: true } } })
  await gone()
})

test('no check result but a closed way in or a used-up exit names ForestVPN', async ({ page, request }) => {
  await logIn(page)
  await open(page, '/check')
  const codes = ['engine_stopped', 'module_missing', 'no_packets', 'port_taken', 'no_public_address', 'forwarding_off', 'dropped_by', 'nat_missing', 'address_clash', 'exit_no_answer', 'free_used_up', 'dns_no_answer', 'large_packets_lost']
  const named: string[] = []
  let before = ''
  for (const code of codes) {
    const at = code.startsWith('exit') || code === 'free_used_up' ? { step: 'exit', exit: '7101' } : { step: ['no_packets', 'port_taken', 'no_public_address'].includes(code) ? 'port' : 'nat' }
    await world(request, { live: { check: { ...CHECK, steps: [{ ...at, result: 'broken', code }] } } })
    await expect.poll(() => page.locator('.path h3').last().innerText()).not.toBe(before)
    before = await page.locator('.path h3').last().innerText()
    if ((await page.locator('main').innerText()).includes('ForestVPN')) named.push(code)
  }
  expect(named).toEqual(['no_packets', 'no_public_address', 'free_used_up'])
})

test('the step of the ForestVPN app says its state', async ({ page, request }) => {
  await logIn(page)
  await open(page, '/check')
  await world(request, {
    state: { apps: { possible: true, on: true, host_name: 'attic-server' } },
    live: { apps: { state: 'waiting', using: 0, name: 'attic-server' }, check: { ...CHECK, steps: [{ step: 'apps', result: 'warn' }] } },
  })
  await expect(page.getByRole('heading', { name: 'Waiting for you in the app' })).toBeVisible()
  await world(request, { live: { apps: { state: 'on', using: 2 }, check: { ...CHECK, steps: [{ step: 'apps', result: 'fine' }] } } })
  await expect(page.getByText('2 devices use it now.')).toBeVisible()
})

test('a server that is linked can be unlinked while the app is off', async ({ page, request }) => {
  await world(request, { state: { exits: [], apps: { possible: true, on: false, host_name: 'attic-server' } }, live: { apps: null, forestvpn: { linked: true, tier: 'free', city: null } } })
  await logIn(page)
  await open(page, '#/exits')
  const app = page.locator('#app')
  await expect(app.getByRole('button', { name: 'Turn on' })).toBeVisible()
  await expect(app.getByText('Leaves from')).toHaveCount(0)
  await app.getByRole('button', { name: /Unlink/ }).click()
  await expect(page.getByRole('dialog').getByText('Unlink ForestVPN?')).toBeVisible()
  await world(request, { live: { forestvpn: { linked: false, tier: 'free', city: null } } })
  await page.reload()
  await expect(page.locator('#app').getByRole('button', { name: /Unlink/ })).toHaveCount(0)
})

test('with ForestVPN hidden, the steps of an app that is on still open', async ({ page, request }) => {
  await logIn(page)
  await world(request, { server: { hide_forestvpn: true }, state: { apps: { possible: true, on: true, host_name: 'attic-server' } }, live: { apps: { state: 'on', using: 1 } } })
  await open(page, '/exits')
  await page.getByRole('link', { name: 'Show the steps' }).click()
  await expect(page.getByRole('heading', { name: 'Connect with the ForestVPN app' })).toBeVisible()
})

test('“Hide ForestVPN” leaves it on Settings only, also by address', async ({ page, request }) => {
  await logIn(page)
  await world(request, { server: { hide_forestvpn: true }, live: { check: CHECK } })
  for (const screen of APP_SCREENS.filter((s) => s !== '/settings' && s !== '/settings/engines')) {
    await open(page, screen)
    expect(await page.locator('body').innerText(), screen).not.toContain('ForestVPN')
  }
  // The page Engines is gone: its address shows Settings.
  await open(page, '/settings/engines')
  await expect(page.getByRole('heading', { level: 1 })).toHaveText('Settings')
})

test('the licence of the engine is read on the page', async ({ page }) => {
  await logIn(page)
  await open(page, '/settings/engines')
  await page.getByText('Licence', { exact: true }).click()
  await expect(page.getByText('You may use this program free of charge.')).toBeVisible()
})

test('an installed engine can be updated from the page, not only removed', async ({ page, request }) => {
  await logIn(page)
  await world(request, { installed: '0.23.0' })
  await open(page, '/settings/engines')
  await expect(page.getByText('version 0.23.0')).toBeVisible()
  await expect(page.getByRole('button', { name: 'Remove' })).toBeVisible()
  await world(request, { installed: '0.24.0' })
  await page.getByRole('button', { name: 'Download and verify' }).click()
  await expect(page.getByText('version 0.24.0')).toBeVisible()
  const seen = (await (await request.get('/__seen')).json()) as { method: string; path: string }[]
  expect(seen.some((s) => s.method === 'POST' && s.path.endsWith('/engine/install'))).toBe(true)
})

test('a refused change of place is said, and the refused place is not shown as the one in use', async ({ page, request }) => {
  await logIn(page)
  await world(request, {
    state: { exits: [{ id: 'forestvpn', name: null, location: 'nl', when_down: 'block', ipv6: false, etag: 'a1' }] },
    live: { exits: { forestvpn: { state: 'off' } }, forestvpn: { linked: true, tier: 'free', city: 'Amsterdam', refused_change: { location: 'nl', code: 'cp.quota_exceeded', again: null } } },
  })
  await open(page, '/exits/view?id=forestvpn')
  await expect(page.getByText('Rotterdam could not be used: ForestVPN Free is used up for now. The exit stays in Amsterdam for now. Choose Rotterdam again to try.')).toBeVisible()
  // Choosing it again may cost a connection: the page asks before it does.
  await page.getByRole('button', { name: 'Change location', exact: true }).click()
  await page.getByRole('button', { name: 'Save', exact: true }).click()
  await expect(page.getByText("This can use one of today's 5 connections.")).toBeVisible()
  const asked = page.waitForRequest((r) => r.method() === 'PATCH')
  await page.getByRole('button', { name: 'Go on', exact: true }).click()
  expect((await asked).postDataJSON()).toEqual({ location: 'nl', spend_connection: true })
})
