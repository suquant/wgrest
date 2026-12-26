// What the rows share: the browser with its watch, and the machines around it.

import { AxeBuilder } from '@axe-core/playwright'
import { expect } from '@playwright/test'
import type { Browser, BrowserContext, Page } from '@playwright/test'
import { execFileSync } from 'node:child_process'
import { createHmac } from 'node:crypto'
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import jsQR from 'jsqr'

export const T = process.env.T!
export const WIDTH = Number(process.env.WIDTH)
const SCHEME = process.env.SCHEME as 'light' | 'dark'
export const LINK = new URL(process.env.LINK!)
/** The setup link is written for HTTPS also by a build that has none. */
export const ORIGIN = process.env.KIND === 'plain' ? `http://${LINK.hostname}:8080` : LINK.origin
export const PASSWORD = 'a few words are fine'

/** Everything a page did that it must not: errors, policy violations, other hosts, lost files. */
export const problems: string[] = []

export async function browserAt(browser: Browser): Promise<{ context: BrowserContext; page: Page }> {
  const context = await browser.newContext({ viewport: { width: WIDTH, height: 812 }, colorScheme: SCHEME, ignoreHTTPSErrors: true, acceptDownloads: true })
  context.on('page', watch)
  const page = await context.newPage()
  return { context, page }
}

function watch(page: Page) {
  page.on('pageerror', (e) => problems.push(`page error: ${e.message}`))
  page.on('console', (m) => {
    // A refusal and a server that was killed on purpose are not the page's faults; what was
    // answered is judged below, by its status.
    if (m.type() === 'error' && !m.text().startsWith('Failed to load resource')) problems.push(`console: ${m.text()}`)
  })
  page.on('request', (r) => {
    const url = r.url()
    if (!url.startsWith(`${ORIGIN}/`) && !url.startsWith('blob:') && !url.startsWith('data:')) problems.push(`request elsewhere: ${url}`)
  })
  page.on('response', (r) => {
    if (r.status() === 404 || (r.status() >= 500 && r.status() !== 503)) problems.push(`${r.status()} ${r.request().method()} ${r.url()}`)
  })
}

/** No sideways scroll, and axe finds nothing serious. */
export async function sound(page: Page, what: string) {
  await expect(page.locator('[aria-busy="true"]')).toHaveCount(0)
  const sideways = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)
  const wide = () => [...document.querySelectorAll<HTMLElement>('body *')].filter((e) => e.getBoundingClientRect().right > document.documentElement.clientWidth + 1).map((e) => `${e.tagName}.${e.getAttribute('class')} ${Math.round(e.getBoundingClientRect().right)} "${e.textContent?.slice(0, 40)}"`)
  expect(sideways, `${what}: sideways scroll ${sideways > 0 ? (await page.evaluate(wide)).join('; ') : ''}`).toBeLessThanOrEqual(0)
  const found = await new AxeBuilder({ page }).analyze()
  const serious = found.violations.filter((v) => v.impact === 'serious' || v.impact === 'critical')
  expect(serious.map((v) => `${v.id}: ${v.nodes[0]?.target}`), `axe, ${what}`).toEqual([])
}

export async function open(page: Page, hash: string) {
  await page.goto(`${ORIGIN}/#${hash}`)
  await expect(page.locator('main h1').first()).toBeVisible()
  await expect(page.locator('[aria-busy="true"]')).toHaveCount(0)
}

/** A device's own page, by the name in the list. */
export async function device(page: Page, name: string) {
  await open(page, '/devices')
  await page.getByRole('link', { name, exact: true }).click()
  await expect(page.getByRole('heading', { level: 1, name })).toBeVisible()
}

/** The text of the code on the screen, read as a phone's camera would read it. */
export async function code(page: Page, label: string): Promise<string> {
  const svg = page.getByRole('img', { name: label })
  await svg.scrollIntoViewIfNeeded()
  const side = Number((await svg.getAttribute('viewBox'))!.split(' ')[2])
  const d = (await svg.locator('path').getAttribute('d'))!
  const scale = 4
  const pixels = new Uint8ClampedArray((side * scale) ** 2 * 4).fill(255)
  for (const [, x, y] of d.matchAll(/M(\d+) (\d+)h1v1h-1z/g))
    for (let row = 0; row < scale; row++)
      for (let col = 0; col < scale; col++) {
        const at = ((Number(y) + 1) * scale + row) * side * scale + (Number(x) + 1) * scale + col
        pixels.set([0, 0, 0], at * 4)
      }
  const read = jsQR(pixels, side * scale, side * scale)
  expect(read, 'the code cannot be read').toBeTruthy()
  return read!.data
}

const inClient = (...command: string[]) =>
  execFileSync('ip', ['netns', 'exec', 'client', ...command], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], maxBuffer: 8_000_000 })

/**
 * The device brings a file up with the stock tool, under the interface's name. Some systems
 * confine `wg-quick` to /etc/wireguard and to the programs they know, so the device has its own
 * folder there, not the server's, and a stand-in for resolvconf, which would set the DNS of this
 * whole machine, stands where the real one does. Both only for this one command.
 */
const quick = (verb: string, name: string) =>
  inClient(
    'unshare',
    '--mount',
    'sh',
    '-c',
    `mount --bind ${T}/client /etc/wireguard && mount --bind ${T}/resolvconf "$(readlink -f "$(command -v resolvconf)")" && wg-quick ${verb} ${name}`,
  )
export function up(name: string, file: string) {
  mkdirSync(`${T}/client`, { recursive: true })
  writeFileSync(`${T}/client/${name}.conf`, file, { mode: 0o600 })
  quick('up', name)
}
export const down = (name: string) => quick('down', name)
export const fileOf = (name: string) => readFileSync(`${T}/client/${name}.conf`, 'utf8')

/** The address that the internet sees the device come from, or '' when it gets nothing. */
export function seenAs(path = ''): string {
  try {
    return inClient('curl', '-s', '-m', '3', `http://203.0.113.80/${path}`)
  } catch {
    return ''
  }
}
export const reaches = (as: string) => expect.poll(() => seenAs(), { timeout: 60_000 }).toBe(as)
export const cut = () => expect.poll(() => seenAs(), { timeout: 60_000 }).toBe('')

export const run = (program: string, ...args: string[]) => execFileSync(program, args, { encoding: 'utf8' })
export const keeperPid = () => Number(readFileSync(`${T}/keep.pid`, 'utf8'))

/** The six digits of a two-step secret for the time step that is now, or a later one. */
let lastStep = 0
export async function totp(secret: string): Promise<string> {
  let bits = ''
  for (const c of secret) bits += 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'.indexOf(c).toString(2).padStart(5, '0')
  const key = Buffer.from(bits.match(/.{8}/g)!.map((b) => parseInt(b, 2)))
  // A code counts once, so each use waits for a step of its own.
  while (Math.floor(Date.now() / 30_000) <= lastStep) await new Promise((r) => setTimeout(r, 1000))
  lastStep = Math.floor(Date.now() / 30_000)
  const step = Buffer.alloc(8)
  step.writeBigUInt64BE(BigInt(lastStep))
  const hash = createHmac('sha1', key).update(step).digest()
  const at = hash[19]! & 15
  return String((hash.readUInt32BE(at) & 0x7fffffff) % 1_000_000).padStart(6, '0')
}
