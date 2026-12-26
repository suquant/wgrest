// What the page's tests share: a page that fails its test on any error, and the way to a screen.

import { AxeBuilder } from '@axe-core/playwright'
import { expect, test as plain } from '@playwright/test'
import type { APIRequestContext, Page } from '@playwright/test'

export { expect }

/** What went wrong in the page; a test may empty it. */
export const problems: string[] = []

export const test = plain.extend({
  page: async ({ page, request }, use) => {
    await request.post('/__reset')
    problems.length = 0
    page.on('pageerror', (e) => problems.push(e.message))
    page.on('console', (m) => {
      // A refused request and a stream that was cut on purpose are not the page's faults.
      if (m.type() === 'error' && !m.text().startsWith('Failed to load resource')) problems.push(m.text())
    })
    await use(page)
    expect(problems, 'errors and policy violations').toEqual([])
  },
})

export const world = (request: APIRequestContext, data: object) => request.post('/__world', { data })

export async function logIn(page: Page, origin = '') {
  await page.goto(`${origin}/login/`)
  await page.getByLabel('Name', { exact: true }).fill('rosa')
  await page.getByLabel('Password', { exact: true }).fill('a few words are fine')
  await page.getByRole('button', { name: 'Log in' }).click()
  await expect(page.getByRole('heading', { level: 1, name: 'Devices' })).toBeVisible()
}

export async function open(page: Page, hash: string) {
  await page.evaluate((to) => (location.hash = to), hash)
  await expect(page.locator('main h1, main h2').first()).toBeVisible()
  await expect(page.locator('[aria-busy="true"]')).toHaveCount(0)
}

export async function sound(page: Page, what: string) {
  const sideways = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)
  expect(sideways, `${what}: sideways scroll`).toBeLessThanOrEqual(0)
  const found = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa']).analyze()
  expect(found.violations.map((v) => `${v.id}: ${v.nodes[0]?.target}`), what).toEqual([])
}

export const APP_SCREENS = [
  '/devices',
  '/devices?person=Rosa',
  '/devices/add',
  '/devices/add?with=app',
  '/devices/view?id=k7m2q9x4',
  '/exits',
  '/exits/view?id=direct',
  '/check',
  '/settings',
  '/settings/networks',
  '/settings/networks/view?id=wg0',
  '/settings/networks/view?file=wg0',
  '/settings/admins',
  '/settings/backup',
  '/settings/log',
  '/settings/engines',
  '/settings/tokens',
  '/settings/data',
]

export const CHECK = {
  at: 1798102794,
  passive: false,
  running: false,
  steps: [
    { step: 'engine', result: 'fine' },
    { step: 'port', result: 'broken', code: 'no_packets' },
    { step: 'forwarding', result: 'not_reached' },
    { step: 'nat', result: 'not_reached' },
  ],
}
