// The one script in front of the page of the demo: in place of the network a server in memory, in
// place of the browser's storage a map that a reload forgets, and one line that says it is a demo.
// The page itself is built from ui/src as it is.

import state from '../../tests/doubles/state.json' with { type: 'json' }
import { demoServer } from './server.ts'

const INSTALL = 'https://github.com/suquant/wgrest#install'

function memory(start: Record<string, string> = {}): Storage {
  const kept = new Map(Object.entries(start))
  return {
    getItem: (key) => kept.get(key) ?? null,
    setItem: (key, value) => void kept.set(key, String(value)),
    removeItem: (key) => void kept.delete(key),
    clear: () => kept.clear(),
    key: (i) => [...kept.keys()][i] ?? null,
    get length() {
      return kept.size
    },
  }
}
// Logged in from the start, and not asked for a backup that the demo cannot make.
Object.defineProperty(window, 'localStorage', { value: memory({ session: 'demo', name: 'rosa', 'backup-asked': '1' }) })
Object.defineProperty(window, 'sessionStorage', { value: memory() })

// `?found` shows a server whose WireGuard is still to be taken over.
const server = demoServer(state, () => Date.now() / 1000, location.search === '?found')
const streams = new Set<ReadableStreamDefaultController<Uint8Array>>()
const encoder = new TextEncoder()
const message = () => encoder.encode(`data: ${JSON.stringify(server.live())}\n\n`)
const push = () => streams.forEach((s) => s.enqueue(message()))

const network = window.fetch.bind(window)
window.fetch = async (input, init = {}) => {
  if (typeof input !== 'string' || !input.startsWith('/api/v1/')) return network(input, init)
  const path = input.slice('/api/v1'.length)
  const method = init.method ?? 'GET'
  if (path === '/events') {
    let mine: ReadableStreamDefaultController<Uint8Array>
    const body = new ReadableStream<Uint8Array>({
      start(controller) {
        streams.add((mine = controller))
        controller.enqueue(message())
        init.signal?.addEventListener('abort', () => streams.delete(controller) && controller.error(init.signal!.reason))
      },
      cancel: () => void streams.delete(mine),
    })
    return new Response(body, { headers: { 'Content-Type': 'text/event-stream' } })
  }
  const reply = server.request(method, path, typeof init.body === 'string' ? JSON.parse(init.body) : init.body)
  if (path === '/logout') {
    say('This is the demo: there is nothing to log out of. On your own server it works.')
    // No answer: after one the page would leave for a login that is not here.
    return new Promise<Response>(() => {})
  }
  // The note has said why; the page's own "That did not work" would look like a fault.
  if (method !== 'GET') document.body.classList.toggle('demo-refused', !!reply.cannot)
  if (reply.cannot) say(reply.cannot)
  if (path === '/links/use') {
    used = true
    setTimeout(names)
  }
  if (method !== 'GET') setTimeout(push)
  return new Response(JSON.stringify(reply.body), { status: reply.status, headers: { 'Content-Type': 'application/json' } })
}

setInterval(() => {
  server.tick()
  push()
}, 1000)

function element<K extends keyof HTMLElementTagNameMap>(tag: K, props: Partial<HTMLElementTagNameMap[K]> = {}, ...children: (Node | string)[]) {
  const made = Object.assign(document.createElement(tag), props)
  made.append(...children)
  return made
}

/** Above any dialog of the page. */
function say(text: string) {
  const dialog = element(
    'dialog',
    { className: 'demo-says' },
    element('p', {}, text),
    element('form', { method: 'dialog' }, element('button', { className: 'btn main', textContent: 'OK' })),
  )
  dialog.setAttribute('aria-label', 'Demo')
  dialog.addEventListener('close', () => dialog.remove())
  document.body.append(dialog)
  dialog.showModal()
}

const act = (work: () => void) => () => {
  work()
  names()
  push()
}
const exit = element('button', { type: 'button', className: 'linkbtn' })
const port = element('button', { type: 'button', className: 'linkbtn' })
exit.onclick = act(() => server.exitStops())
port.onclick = act(() => server.portTaken())
// The page of a setup link is the other page of the demo: it has no faults to try.
const setup = location.pathname.endsWith('/setup/')
let used = false
const first = element('span')
function names() {
  const code = used || location.hash.startsWith('#/devices/add?made=')
  const sentence = code ? 'Demo: this code connects to nothing. It goes online by itself.' : 'Demo with made-up data.'
  if (first.textContent !== sentence) first.textContent = sentence
  const stopped = server.stoppedExit()
  const running = server.firstExit()
  exit.hidden = !stopped && !running
  exit.textContent = stopped ? `Start exit ${stopped}` : `Stop exit ${running}`
  port.textContent = server.broken() ? 'Free the port' : 'Let another program take the port'
}
names()
// A repair on the page changes what the buttons would do.
setInterval(names, 1000)
addEventListener('hashchange', names)
// A new try at a form shows its own errors again; the note's OK is not a try.
addEventListener('submit', (e) => (e.target as Element).closest('.demo-says') || document.body.classList.remove('demo-refused'), true)

// The first line stays on the screen; the second scrolls away with the page.
const line = element(
  'aside',
  { className: 'demo' },
  first,
  ' ',
  setup ? element('a', { href: '/wgrest/', textContent: 'The dashboard' }) : element('a', { href: '/wgrest/setup/#demo', textContent: 'What Nina sees' }),
  ' ',
  element('a', { href: INSTALL, rel: 'noreferrer', textContent: 'Install wgrest' }),
)
const more = element('div', { className: 'demo-more' }, element('span', {}, 'What you type stays in your browser.'))
if (!setup) more.append(element('span', {}, 'Try a fault: ', exit, ' ', port))
line.setAttribute('aria-label', 'Demo')
document.body.prepend(line, more)
