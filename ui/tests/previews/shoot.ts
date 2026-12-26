// Makes the pictures of the README from the built page. Run by run.sh, which starts the server.
//   node --experimental-strip-types tests/previews/shoot.ts <out> <temporary folder>

import assert from 'node:assert/strict'
import { copyFileSync, readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { chromium } from '@playwright/test'
import type { Browser, Page } from '@playwright/test'
import type jsQR from 'jsqr'
import { BROKEN, NEW_DEVICE, NEW_FILE, NOW, world } from './demo.ts'

const [out, tmp] = process.argv.slice(2) as [string, string]
const BASE = `http://127.0.0.1:${process.env.PORT}`
type Scheme = 'light' | 'dark'

const post = async (path: string, data: object = {}) => {
  const answer = await fetch(BASE + path, { method: 'POST', body: JSON.stringify(data) })
  assert(answer.ok, path)
}

async function context(browser: Browser, scheme: Scheme, viewport: { width: number; height: number }, scale: number, phone = false) {
  const c = await browser.newContext({ baseURL: BASE, viewport, deviceScaleFactor: scale, isMobile: phone, hasTouch: phone, colorScheme: scheme, reducedMotion: 'reduce', locale: 'en-GB', timezoneId: 'UTC' })
  await c.clock.setFixedTime(NOW * 1000)
  await c.addInitScript(() => localStorage.setItem('backup-asked', '1'))
  return c
}

/** Nothing loading, no focus ring, no pointer over anything, the fonts in. */
async function still(page: Page) {
  await page.locator('[aria-busy="true"], .spin').first().waitFor({ state: 'detached' })
  await page.mouse.move(0, 0)
  await page.evaluate(async () => {
    ;(document.activeElement as HTMLElement | null)?.blur()
    scrollTo(0, 0)
    await document.fonts.ready
    await new Promise((done) => requestAnimationFrame(() => requestAnimationFrame(done)))
  })
}

/** A window may end above the footer. Nothing else may reach past it, and no line of text may be
 *  sliced by its edge. */
async function framed(page: Page, file: string, bottom?: number) {
  const cut = await page.evaluate((end) => {
    const limit = end ?? innerHeight
    const found: string[] = []
    const walk = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT)
    for (let node = walk.nextNode(); node; node = walk.nextNode()) {
      const range = document.createRange()
      range.selectNodeContents(node)
      const box = range.getBoundingClientRect()
      const parent = node.parentElement!
      if (!node.textContent!.trim() || !box.height || parent.closest('.sr, .skip, [popover], details:not([open]) > :not(summary)')) continue
      // With a given end, what is wholly below it is left out on purpose; a sliced line is not.
      const out = box.right > innerWidth || (end === undefined ? box.bottom > limit && (box.top < limit || !parent.closest('footer')) : box.top < limit && box.bottom > limit)
      if (out) found.push(node.textContent!.trim())
    }
    return found
  }, bottom)
  if (cut.length) process.exitCode = (console.error(`${file}: outside its frame: ${cut.join(' | ')}`), 1)
}

async function shot(page: Page, file: string) {
  await framed(page, file)
  // No empty band under a short page, and no footer cut in half at the foot of a long one.
  const height = await page.evaluate(() => {
    const footer = document.querySelector('footer')?.getBoundingClientRect()
    if (footer) return footer.bottom <= innerHeight ? footer.bottom : Math.min(footer.top, innerHeight)
    const main = document.querySelector('main')!.getBoundingClientRect()
    return Math.min(main.bottom + 32, innerHeight)
  })
  const clip = { x: 0, y: 0, width: page.viewportSize()!.width, height: Math.floor(height) }
  writeFileSync(file, await page.screenshot({ animations: 'disabled', caret: 'hide', clip }))
}

async function logIn(page: Page) {
  await page.goto('/login/')
  await page.getByLabel('Name', { exact: true }).fill('rosa')
  await page.getByLabel('Password', { exact: true }).fill('a few words are fine')
  await page.getByRole('button', { name: 'Log in' }).click()
  await page.getByRole('heading', { level: 1, name: 'Devices' }).waitFor()
}

async function open(page: Page, hash: string, heading: string) {
  await page.evaluate((to) => (location.hash = to), hash)
  await page.getByRole('heading', { level: 1, name: heading }).waitFor()
}

/** The new device is written by a given answer, so the key in the code is the made-up one. */
const answers = {
  'POST /devices': { status: 200, body: { revision: '1', confirm: null, faults: [], device: { device: NEW_DEVICE, new_code_needed: false, file: NEW_FILE } } },
}

/** "Add device", name it, the code; then the device arrives. `frame` is called at each step, the
 *  first with the empty name: the list before it is the hero's picture already. */
async function add(page: Page, frame: (seconds: number) => Promise<void>) {
  await page.getByRole('link', { name: 'Add device' }).click()
  const name = page.getByLabel('Device name')
  await name.waitFor()
  await frame(0.8)
  for (const part of ['Ni', 'Nina', 'Nina ph', 'Nina phone']) {
    await name.fill(part)
    await frame(part === NEW_DEVICE.name ? 0.7 : 0.2)
  }
  const button = page.getByRole('button', { name: 'Add device' })
  await button.hover()
  await frame(0.4)
  await button.click()
  await page.getByRole('img', { name: /QR code/ }).waitFor()
  await post('/__world', world('waiting'))
  await frame(3.2)
  await post('/__world', world('online'))
  await page.locator('.route').getByText('Online', { exact: true }).waitFor()
  await frame(3.4)
}

/** Reads the code out of the picture itself, as a phone camera would. */
async function decode(browser: Browser, file: string) {
  const page = await browser.newPage()
  await page.addScriptTag({ path: join(import.meta.dirname, '../../node_modules/jsqr/dist/jsQR.js') })
  const text = await page.evaluate(async (data) => {
    const image = new Image()
    image.src = data
    await image.decode()
    const canvas = Object.assign(document.createElement('canvas'), { width: image.width, height: image.height })
    const paint = canvas.getContext('2d')!
    paint.drawImage(image, 0, 0)
    const read = (globalThis as unknown as { jsQR: typeof jsQR }).jsQR
    return read(paint.getImageData(0, 0, image.width, image.height).data, image.width, image.height)?.data
  }, `data:image/png;base64,${readFileSync(file, 'base64')}`)
  await page.close()
  assert.equal(text, NEW_FILE, `${file}: the code does not decode to the file`)
  console.log(`${file}: QR code decodes`)
}

/** The list of devices on a computer. */
async function computer(browser: Browser, scheme: Scheme, file: string) {
  await post('/__reset')
  await post('/__world', world('waiting'))
  const desk = await context(browser, scheme, { width: 1000, height: 774 }, 1.4)
  const page = await desk.newPage()
  await logIn(page)
  await page.getByText('Home server').waitFor()
  await page.getByText('6 of 9 online').waitFor()
  await still(page)
  await framed(page, file)
  writeFileSync(file, await page.screenshot({ animations: 'disabled', caret: 'hide' }))
  await desk.close()
}

/** The page that a relative opens on her phone. */
async function mobile(browser: Browser, scheme: Scheme, file: string) {
  await post('/__reset')
  await post('/__world', { answers: { 'POST /links/open': { status: 200, body: { kind: 'device', name: NEW_DEVICE.name, until: NOW + 20 * 3600 } } } })
  const phone = await context(browser, scheme, { width: 360, height: 710 }, 376 / 360, true)
  const relative = await phone.newPage()
  await relative.goto('/setup/#code')
  await relative.getByRole('button', { name: 'Save my settings' }).waitFor()
  await still(relative)
  await framed(relative, file)
  writeFileSync(file, await relative.screenshot({ animations: 'disabled', caret: 'hide' }))
  await phone.close()
}

const url = (file: string) => `data:image/png;base64,${readFileSync(file, 'base64')}`

/** A page of our own around shots of the real one, saved with what is see-through kept so. */
async function compose(browser: Browser, viewport: { width: number; height: number }, scale: number, html: string, file: string) {
  const page = await browser.newPage({ viewport, deviceScaleFactor: scale })
  await page.setContent(`<!doctype html>${html}`)
  await page.evaluate(async () => {
    await Promise.all([...document.images].map((image) => image.decode()))
    await document.fonts.ready
  })
  writeFileSync(file, await page.screenshot({ omitBackground: true }))
  await page.close()
}

// The colours of ui/src/wgrest.css: line, grey and the shadow of what floats; `ground` is the blue
// of the product, under the hero. The shadow ends well inside the 28 px around it.
const HERO = {
  light: { line: '#d2d8dc', grey: '#7a838b', float: '0 4px 16px rgb(16 20 24 / .3)', ground: '#175e8e' },
  dark: { line: '#2d3238', grey: '#6b737c', float: '0 4px 16px rgb(0 0 0 / .6)', ground: '#12344c' },
}

/** A shot with the hero's edge, a 1 px line and 10 px corners, at the size it was taken. */
async function edged(browser: Browser, scheme: Scheme, width: number, height: number, scale: number, shot: Buffer, file: string) {
  await compose(browser, { width, height }, scale, `<style>
    html, body { margin: 0; width: ${width}px; height: ${height}px; overflow: hidden; }
    div { position: relative; width: ${width}px; height: ${height}px; border-radius: 10px; overflow: hidden; }
    img { display: block; width: ${width}px; height: ${height}px; }
    div::after { content: ''; position: absolute; inset: 0; border: 1px solid ${HERO[scheme].line}; border-radius: 10px; }
  </style><div><img src="data:image/png;base64,${shot.toString('base64')}" alt=""></div>`, file)
}

/** The computer and, over its corner, the phone, on the blue. */
async function hero(browser: Browser, scheme: Scheme, tmp: string) {
  const [desk, phone] = [join(tmp, `computer-${scheme}.png`), join(tmp, `mobile-${scheme}.png`)]
  await computer(browser, scheme, desk)
  await mobile(browser, scheme, phone)
  const c = HERO[scheme]
  // 580 wide: any wider and the phone lies over the buttons of the list, not only over its edge.
  await compose(browser, { width: 838, height: 540 }, 2, `<style>
    html, body { margin: 0; width: 838px; height: 540px; overflow: hidden; }
    body { position: relative; }
    main { position: absolute; inset: 0; background: ${c.ground}; border-radius: 14px; }
    html { background: transparent; }
    img { position: absolute; display: block; box-sizing: border-box; }
    .desk { left: 28px; top: 28px; width: 580px; border: 1px solid ${c.line}; border-radius: 10px; }
    .phone { right: 28px; bottom: 28px; width: 216px; border: 1.5px solid ${c.grey}; border-radius: 24px; box-shadow: ${c.float}; }
  </style><main></main><img class="desk" src="${url(desk)}" alt=""><img class="phone" src="${url(phone)}" alt="">`, join(out, `hero-${scheme}.png`))
}

/** The check that names the broken step, down to the steps it did not reach. */
async function check(browser: Browser, scheme: Scheme) {
  const file = join(out, `check-${scheme}.png`)
  await post('/__reset')
  await post('/__world', BROKEN)
  const desk = await context(browser, scheme, { width: 760, height: 700 }, 2)
  const page = await desk.newPage()
  await logIn(page)
  await open(page, '/check', 'Check')
  await page.getByRole('heading', { name: 'Another program uses UDP 51820' }).waitFor()
  await still(page)
  const last = (await page.getByText('6 more steps, not reached').boundingBox())!
  const height = Math.ceil(last.y + last.height + 32)
  await framed(page, file, height)
  await edged(browser, scheme, 760, height, 2, await page.screenshot({ animations: 'disabled', caret: 'hide', fullPage: true, clip: { x: 0, y: 0, width: 760, height } }), file)
  await desk.close()
}

const stillName = (scheme: Scheme) => `first-device-still${scheme === 'dark' ? '-dark' : ''}.png`

/** The film: its frames and the arguments of img2webp, and the still with the code. */
async function film(browser: Browser, scheme: Scheme, frames: string) {
  await post('/__reset')
  await post('/__world', { ...world(), answers })
  // The code page is longer than any window: this height ends between the note under the code
  // and the first of the three steps, so no line is sliced.
  const height = 780
  const c = await context(browser, scheme, { width: 800, height }, 1.5)
  const page = await c.newPage()
  await logIn(page)
  // The top line of the footer would stand alone under the list; a change of hash keeps this.
  // A constructed sheet: the page's policy refuses a <style> of ours.
  await page.evaluate(() => {
    const sheet = new CSSStyleSheet()
    sheet.replaceSync('footer { visibility: hidden }')
    document.adoptedStyleSheets = [...document.adoptedStyleSheets, sheet]
  })
  await page.getByText('Home server').waitFor()
  const list: string[] = []
  let total = 0
  const frame = async (seconds: number) => {
    // A button takes 120 ms to change its colour under the pointer.
    await page.waitForTimeout(300)
    await page.evaluate(async () => {
      ;(document.activeElement as HTMLElement | null)?.blur()
      await document.fonts.ready
      await new Promise((done) => requestAnimationFrame(() => requestAnimationFrame(done)))
    })
    const file = join(frames, `${scheme}-${String(list.length).padStart(2, '0')}.png`)
    await framed(page, file, height)
    await edged(browser, scheme, 800, height, 1.5, await page.screenshot({ animations: 'disabled', caret: 'hide' }), file)
    // The picture of the code is the moment before the device arrives.
    if (seconds === 3.2) copyFileSync(file, join(out, stillName(scheme)))
    list.push(`-d ${seconds * 1000} ${file}`)
    total += seconds
  }
  await add(page, frame)
  assert(total <= 12, `the film is ${total} s`)
  writeFileSync(join(frames, `${scheme}.list`), list.join('\n') + '\n')
  await c.close()
}

/** The picture that a link to the repository shows: the name, what it is, the hero. */
async function social(browser: Browser) {
  const mark = readFileSync(join(import.meta.dirname, '../../public/mark.svg'), 'utf8')
  await compose(browser, { width: 1280, height: 640 }, 1, `<style>
    body { margin: 0; width: 1280px; height: 640px; overflow: hidden; position: relative; background: #175e8e; color: #fff; font-family: system-ui, sans-serif; -webkit-font-smoothing: antialiased; }
    div { position: absolute; left: 48px; top: 0; height: 640px; display: flex; flex-direction: column; justify-content: center; }
    svg { width: 64px; height: 64px; color: #fff; }
    h1 { font-size: 64px; letter-spacing: -.02em; margin: 16px 0 12px; }
    p { font-size: 28px; line-height: 1.35; margin: 0; white-space: nowrap; }
    p + p { font-size: 20px; line-height: 1.45; margin-top: 20px; color: rgb(255 255 255 / .8); }
    img { position: absolute; right: 32px; top: 37px; width: 800px; }
  </style><div>${mark.replace('color="#175e8e"', '')}<h1>wgrest</h1><p>WireGuard REST API<br>and web UI</p><p>for your own server<br>or OpenWrt router</p></div><img src="${url(join(out, 'hero-light.png'))}" alt="">`, join(out, 'social.png'))
}

const browser = await chromium.launch({ args: ['--font-render-hinting=none', '--disable-lcd-antialiasing', '--force-color-profile=srgb', '--disable-gpu'] })
try {
  for (const scheme of ['light', 'dark'] as const) {
    await hero(browser, scheme, tmp)
    await check(browser, scheme)
    await film(browser, scheme, tmp)
  }
  for (const scheme of ['light', 'dark'] as const) await decode(browser, join(out, stillName(scheme)))
  await social(browser)
} finally {
  await browser.close()
}
