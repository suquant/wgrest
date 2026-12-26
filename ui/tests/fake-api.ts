// The server of the page's browser tests until the real web process stands: it serves `out/` as
// that process must (the policy, and only the public files without the cookie) and answers the
// routes of fake-world.ts from the same world the other doubles use.

import { readFileSync } from 'node:fs'
import { createServer as http } from 'node:http'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { createServer as https } from 'node:https'
import { extname, join, normalize } from 'node:path'
import { answer, forgetLogins, lastSession } from './fake-world.ts'

const ui = join(import.meta.dirname, '..')
const out = join(ui, 'out')
const start = () => structuredClone(JSON.parse(readFileSync(join(ui, '../tests/doubles/state.json'), 'utf8')))
const POLICY =
  "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
const TYPES: Record<string, string> = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript', '.css': 'text/css', '.svg': 'image/svg+xml', '.json': 'application/json' }

// The world of one test; `/__world` replaces parts of it.
let world = start()
let seen: { method: string; path: string; body: string }[] = []
let answers: Record<string, { status: number; body: unknown }> = {}
const streams = new Set<ServerResponse>()
let down = false

const json = (res: ServerResponse, body: unknown, status = 200, more: Record<string, string> = {}) => {
  res.writeHead(status, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', ...more })
  res.end(JSON.stringify(body))
}
const push = () => streams.forEach((s) => s.write(`data: ${JSON.stringify(world.live)}\n\n`))

function api(method: string, path: string, body: Record<string, unknown>, res: ServerResponse): void {
  const given = answers[`${method} ${path}`]
  if (given) return json(res, given.body, given.status)
  if (method === 'GET' && path === '/events') {
    if (down) return void res.destroy()
    res.writeHead(200, { 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-store' })
    res.write(`data: ${JSON.stringify(world.live)}\n\n`)
    streams.add(res)
    res.on('close', () => streams.delete(res))
    return
  }
  const [status, sent, headers, changed] = answer(world, method, path, body)
  if (status === 204) return void res.writeHead(204).end()
  json(res, sent, status, headers)
  if (changed) push()
}

function file(req: IncomingMessage, res: ServerResponse, path: string) {
  let name = normalize(decodeURIComponent(path)).replace(/^\/+/, '')
  if (name === '' || name.endsWith('/')) name += 'index.html'
  if (!extname(name)) name += '/index.html'
  const open: string[] = JSON.parse(readFileSync(join(out, 'public.json'), 'utf8'))
  if (!open.includes(name) && !req.headers.cookie?.includes('page=1')) {
    // The page of the app sends a stranger to the login by itself.
    if (name !== 'index.html') return void res.writeHead(404).end()
    return void res.writeHead(302, { Location: '/login/' }).end()
  }
  try {
    const bytes = readFileSync(join(out, name))
    res.writeHead(200, { 'Content-Type': TYPES[extname(name)] ?? 'application/octet-stream', 'Content-Security-Policy': POLICY, 'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer' })
    res.end(bytes)
  } catch {
    res.writeHead(404).end()
  }
}

async function serve(req: IncomingMessage, res: ServerResponse) {
  const path = new URL(req.url ?? '/', 'http://x').pathname
  let text = ''
  for await (const chunk of req) text += chunk
  const body = text.startsWith('{') ? JSON.parse(text) : {}
  if (path === '/__reset') {
    ;[world, seen, answers, down] = [start(), [], {}, false]
    forgetLogins()
    streams.forEach((s) => s.destroy())
    return json(res, {})
  }
  if (path === '/__world') {
    Object.assign(world.state, body.state)
    Object.assign(world.live, body.live)
    // A server that wgrest has no network on yet: what the world had lies in a file, to be taken over.
    if (body.unadopted) {
      world.behind = { networks: world.state.networks, devices: world.state.devices }
      Object.assign(world.state, { networks: [], devices: [] })
      world.files = [{ file: 'wg0', ours: false, devices: world.behind.devices.map((d: { name: string }) => d.name), unnamed: 0, commands: [], edits: [], seen: 'aa' }]
    }
    world.state.server = { ...world.state.server, ...body.server }
    world.files = body.files ?? world.files
    world.installed = body.installed ?? world.installed
    answers = { ...answers, ...body.answers }
    down = body.down ?? down
    if (body.down) streams.forEach((s) => s.destroy())
    world.state.revision = world.live.revision = `${Date.now()}`
    push()
    return json(res, {})
  }
  if (path === '/__seen') return json(res, seen)
  if (!path.startsWith('/api/v1/')) return file(req, res, path)
  const route = path.slice('/api/v1'.length)
  seen.push({ method: req.method!, path: route, body: text })
  const open = route === '/login' || route.startsWith('/links/')
  if (!open && req.headers.authorization !== `Bearer ${lastSession()}`) return json(res, { code: 'login_needed' }, 401)
  api(req.method!, route, body, res)
}

const [key, cert] = [process.env.TLS_KEY, process.env.TLS_CERT]
http((req, res) => void serve(req, res)).listen(Number(process.env.PORT ?? 8781), '127.0.0.1')
if (key && cert) https({ key: readFileSync(key), cert: readFileSync(cert) }, (req, res) => void serve(req, res)).listen(Number(process.env.TLS_PORT ?? 8782), '127.0.0.1')
