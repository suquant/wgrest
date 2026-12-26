// What the made-up server of the tests does not do: it keeps what the page writes, and time passes.
// The household is tests/previews/demo.ts, the routes that only read are tests/fake-world.ts. No
// browser and no Node here, and no state outside `world`: a reload starts anew.

import { answer } from '../tests/fake-world.ts'
import { BROKEN, NEW_FILE, NOW, PRIVATE_KEY, world as household } from '../tests/previews/demo.ts'

/** Endpoint and routes from the documentation ranges (RFC 5737): a scanned code reaches nothing. */
export const FILE =
  '# wgrest demo. This file connects to nothing.\n' +
  NEW_FILE.replace(PRIVATE_KEY, '<private key>')
    .replace(/^DNS = .*\n/m, '')
    .replace(/Endpoint = .*/, 'Endpoint = 203.0.113.1:51820')
    .replace(/AllowedIPs = .*/, 'AllowedIPs = 192.0.2.0/24')

/** What needs a real server or a real network answers with one of these. */
const CANNOT: [RegExp, string][] = [
  [/^\/(backup|restore)/, 'it has no backup file to make or to read'],
  [/^\/certificate/, 'it has no certificate to get'],
  [/^\/(exits\/forestvpn|engine)/, 'it cannot link ForestVPN or download a program'],
  [/^\/upgrade/, 'there is no program here to upgrade'],
  [/^\/(password|two-step|login)/, 'there is no password or code to change'],
  [/^\/logout/, 'there is nothing to log out of'],
  [/^\/admins/, 'it makes no links for other people'],
]
export const sentenceFor = (path: string) =>
  /^\/devices\/[^/]+\/link/.test(path)
    ? 'This is the demo: it makes no links for other people. "What Nina sees", at the top, shows the page that such a link opens.'
    : `This is the demo: ${CANNOT.find(([route]) => route.test(path))?.[1] ?? 'it cannot do this'}. On your own server it works.`

/** Seconds until a new device comes online. */
export const ARRIVES = 6

export type Reply = { status: number; body?: unknown; cannot?: string }

/** How a day's traffic is spread over its 24 hours, the oldest first. */
const HOURS = [2, 1, 1, 1, 1, 2, 4, 6, 5, 4, 4, 5, 6, 5, 4, 4, 5, 7, 9, 10, 9, 7, 5, 3]

const randomKey = () => btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(32))))

/** The file of one device: the demo's, with that device's addresses. */
const fileOf = (d: any) => FILE.replace(/Address = .*/, `Address = ${d.address4}/32, ${d.address6}/128`)

// The documents are JSON; the page's own types check what reads them.
export function demoServer(start: any, clock: () => number, unadopted = false) {
  const shift = Math.round(clock()) - NOW
  const house = household()
  const world = structuredClone(start)
  Object.assign(world.state, house.state)
  world.state.server = { ...world.state.server, ...house.server, hide_forestvpn: false, address: 'demo.example.net', installed: house.server.installed + shift }
  for (const d of world.state.devices) {
    if (d.since) d.since += shift
    d.public_key = randomKey()
  }

  /** What each device and exit does when nothing is wrong. */
  const usual: Record<string, any> = {}
  for (const [id, l] of Object.entries<any>(house.live.devices)) usual[id] = { ...l, ...(l.handshake ? { handshake: l.handshake + shift } : {}) }
  const arrives: Record<string, number> = {}
  const stopped: Record<string, number> = {}
  let taken: { port: number; since: number } | null = null
  let pending: { id: string; until: number; undo: () => void } | null = null
  let check: any = null
  let made = 0
  let revision = 0
  /** When the phone of the setup link arrives. */
  let nina = Infinity

  const state = world.state
  const log: any[] = [{ at: state.devices.find((d: any) => d.since)?.since ?? Math.round(clock()), admin: 'rosa', action: 'device_paused', device: 'd6demo00' }]
  const find = (id: string) => state.devices.find((d: any) => d.id === id)
  const touch = () => {
    state.revision = `demo-${++revision}`
  }
  const port = () => state.networks[0]?.port
  const broken = () => !!taken && taken.port === port()
  // A server that wgrest has no network on yet: the house lies in a file, to be taken over.
  let behind: any = null
  if (unadopted) {
    behind = { networks: state.networks, devices: state.devices }
    Object.assign(state, { networks: [], devices: [] })
    world.files = [{ file: 'wg0', ours: false, devices: behind.devices.map((d: any) => d.name), unnamed: 0, commands: [], edits: [], seen: 'aa' }]
  }
  const down = (exit: string) => stopped[exit] !== undefined
  const blocked = (d: any) => down(d.exit) && state.exits.find((e: any) => e.id === d.exit)?.when_down === 'block'
  const onExit = (id: string) => state.devices.filter((d: any) => d.exit === id)

  function liveOf(d: any) {
    const l = usual[d.id] ?? { state: 'never_connected', down: 0, up: 0, day: 0 }
    const still = { handshake: l.handshake ?? null, down: 0, up: 0, day: l.day }
    if (d.status === 'paused') return { state: 'paused', ...still }
    if (l.state !== 'online') return l
    if (broken()) return { state: 'last_seen', ...still, handshake: taken!.since }
    if (blocked(d)) return { ...l, state: 'no_internet', reason: 'exit_no_answer', values: { exit: state.exits.find((e: any) => e.id === d.exit).name }, down: 0, up: 0 }
    return l
  }

  function live() {
    const now = Math.round(clock())
    const used = state.exits.map((e: any) => [e.id, down(e.id) ? { state: 'no_answer', since: stopped[e.id] } : onExit(e.id).length ? { state: 'open', since: now - 20 } : { state: 'off' }])
    return {
      ...world.live,
      revision: state.revision,
      at: now,
      faults: broken() ? [{ ...BROKEN.live.faults[0]!, since: taken!.since }] : [],
      devices: Object.fromEntries(state.devices.map((d: any) => [d.id, liveOf(d)])),
      exits: Object.fromEntries(used),
      arrived: { wg0: now - 1 },
      confirm: pending && { id: pending.id, until: pending.until },
      check,
    }
  }

  /** One second passes. */
  function tick() {
    const now = Math.round(clock())
    for (const [id, at] of Object.entries(arrives)) {
      if (now < at) continue
      delete arrives[id]
      usual[id] = { state: 'online', handshake: now, from: '198.51.100.24', down: 40_000, up: 12_000, day: 1e6, rate: [40_000, 12_000], young: true }
    }
    for (const l of Object.values(usual)) {
      if (l.state !== 'online') continue
      l.rate ??= [l.down, l.up]
      l.down = Math.round(l.rate[0] * (0.6 + Math.random() * 0.8))
      l.up = Math.round(l.rate[1] * (0.6 + Math.random() * 0.8))
      l.day += l.down + l.up
      if (now - l.handshake > 120) l.handshake = now - 2
    }
    if (pending && now >= pending.until) {
      pending.undo()
      pending = null
      touch()
    }
  }

  function runCheck() {
    const at = Math.round(clock())
    if (broken()) return { ...BROKEN.live.check, at }
    const fine = (step: string, more: object = {}) => ({ step, result: 'fine', ...more })
    const exits = state.exits
      .filter((e: any) => onExit(e.id).length)
      .map((e: any) =>
        down(e.id)
          ? { step: 'exit', exit: e.id, result: 'broken', code: 'exit_no_answer', values: { since: stopped[e.id], devices: onExit(e.id).length } }
          : fine('exit', { exit: e.id, values: { ms: 24 } }),
      )
    const steps = [fine('engine'), fine('port', { values: { ago: 1 } }), fine('forwarding'), fine('other_firewalls'), fine('nat'), fine('exit', { exit: 'direct' }), ...exits, fine('dns', { values: { ms: 12 } }), fine('large_packets', { values: { bytes: 1416 } })]
    return { at, passive: false, running: false, steps }
  }

  /** A change that could cut the admin off: it waits for "Keep", or undoes itself. */
  function risky(change: () => void, undo: () => void) {
    change()
    pending = { id: `c${++made}`, until: Math.round(clock()) + 60, undo }
  }

  const written = (more: object = {}): Reply => {
    touch()
    return { status: 200, body: { revision: state.revision, confirm: pending && { id: pending.id, until: pending.until }, faults: [], ...more } }
  }
  const refuse = (path: string): Reply => ({ status: 400, body: { code: 'bad_request' }, cannot: sentenceFor(path) })
  const exitAdd = (devices: string[], id: string) => state.devices.forEach((d: any) => devices.includes(d.id) && (d.exit = id))

  /** A new key for a device: it arrives a few seconds later. */
  function fresh(device: any): Reply {
    delete usual[device.id]
    arrives[device.id] = Math.round(clock()) + ARRIVES
    return written({ device: { device, new_code_needed: false, file: fileOf(device) } })
  }

  const no = (status: number, code: string, field: string, values?: object): Reply => ({ status, body: { code, field, values } })

  /** What the server refuses in a device: a date that has passed, a name the person has already. */
  function wrongDevice(body: any, old?: any): Reply | undefined {
    if (body.ends && body.ends <= clock()) return no(422, 'date_past', 'ends')
    if (!('name' in body) && !('person' in body)) return
    const same = (a?: string | null, b?: string | null) => (a ?? '').trim().toLowerCase() === (b ?? '').trim().toLowerCase()
    const name = body.name ?? old?.name
    const person = 'person' in body ? body.person : old?.person
    if (state.devices.some((d: any) => d !== old && same(d.name, name) && same(d.person, person))) return no(409, 'name_taken', 'name', person ? { person } : undefined)
  }

  /** The change log: what a write changed, newest first. */
  function note(method: string, path: string, body: any, before: { exit?: string }, reply: any) {
    const [, kind, id = '', what = ''] = path.split(/[/?]/)
    const removed = method === 'DELETE'
    let entry: object
    if (kind === 'devices') {
      const action = !id ? 'device_added' : removed ? 'device_removed' : what === 'pause' ? 'device_paused' : what === 'resume' ? 'device_resumed' : what === 'replace' ? 'device_replaced' : 'device_edited'
      entry = { action, device: id || reply.device.device.id }
    } else if (kind === 'people') entry = { action: removed ? 'device_removed' : what === 'pause' ? 'device_paused' : 'device_resumed', subject: decodeURIComponent(id) }
    else if (kind === 'exits') entry = { action: 'exit_changed', subject: before.exit ?? body.name }
    else if (kind === 'settings') entry = { action: 'settings_changed' }
    else if (kind === 'networks') entry = { action: 'network_changed' }
    else if (kind === 'tokens') entry = { action: 'token_changed' }
    else return
    log.unshift({ at: Math.round(clock()), admin: 'rosa', ...entry })
  }

  function write(method: string, path: string, body: any): Reply {
    const [, kind, id = '', what = ''] = path.split(/[/?]/)
    if (kind === 'files' && what === 'adopt' && behind) {
      Object.assign(state, behind)
      behind = null
      world.files = []
      return written()
    }
    if (kind === 'check' && !id) {
      check = runCheck()
      return { status: 200, body: check }
    }
    // The page of a setup link: the link is good, and the phone arrives a few seconds after its use.
    if (kind === 'links') {
      const now = Math.round(clock())
      if (id === 'open') return { status: 200, body: { kind: 'device', name: 'Nina phone', until: now + 72000 } }
      if (id === 'use') {
        nina = now + ARRIVES
        return { status: 200, body: { file: { file: FILE }, watch: 'demo' } }
      }
      if (id === 'watch') return { status: 200, body: now >= nina ? 'online' : 'waiting' }
    }
    if (kind === 'confirm') {
      pending = null
      return written()
    }
    if (kind === 'devices' && !id) {
      // A setup link would need a page at another address.
      if (body.link) return refuse('/devices/new/link')
      const wrong = wrongDevice(body)
      if (wrong) return wrong
      const n = ++made + 8
      const device = {
        ...state.devices[0],
        id: `n${n}demo00`,
        name: body.name,
        person: body.person ?? null,
        access: body.access ?? 'everything',
        ends: body.ends ?? null,
        site_lan: body.site_lan ?? [],
        exit: state.server.new_device_exit,
        status: 'active',
        public_key: body.public_key,
        address4: `10.86.12.${n + 1}`,
        address6: `fd4c:91e2:77a0::${(n + 1).toString(16)}`,
      }
      state.devices.push(device)
      return fresh(device)
    }
    if (kind === 'devices' && find(id)) {
      const device = find(id)
      if (method === 'DELETE' && !what) state.devices.splice(state.devices.indexOf(device), 1)
      else if (method === 'PATCH') {
        const wrong = wrongDevice(body, device)
        if (wrong) return wrong
        Object.assign(device, body)
      }
      else if (what === 'pause') Object.assign(device, { status: 'paused', since: Math.round(clock()) })
      else if (what === 'resume') device.status = 'active'
      else if (what === 'replace') return body.link ? refuse('/devices/new/link') : fresh(device)
      else return refuse(path)
      return written()
    }
    if (kind === 'people') {
      const theirs = state.devices.filter((d: any) => d.person === decodeURIComponent(id))
      for (const d of theirs) {
        if (method === 'DELETE') state.devices.splice(state.devices.indexOf(d), 1)
        else Object.assign(d, what === 'pause' ? { status: 'paused', since: Math.round(clock()) } : { status: 'active' })
      }
      return written()
    }
    if (kind === 'exits' && !id) {
      // Only the shape of the file is read; what is in it goes nowhere.
      if (!['[Interface]', 'PrivateKey', '[Peer]', 'PublicKey'].every((part) => String(body.file).includes(part))) return no(422, 'exit_file_invalid', 'file', { line: 1 })
      const exit = { id: `x${++made}`, name: body.name || 'My exit', etag: '0000000000000001', when_down: body.when_down ?? 'block', resolver: '9.9.9.9', ipv6: true }
      state.exits.push(exit)
      exitAdd(body.devices ?? [], exit.id)
      return written({ exit: { notes: [] } })
    }
    const exit = kind === 'exits' && state.exits.find((e: any) => e.id === id)
    if (exit && !what) {
      if (body.devices) onExit(id).forEach((d: any) => (d.exit = 'direct'))
      if (body.devices) exitAdd(body.devices, id)
      if (body.when_down) exit.when_down = body.when_down
      if (method === 'DELETE') {
        onExit(id).forEach((d: any) => (d.exit = 'direct'))
        state.exits.splice(state.exits.indexOf(exit), 1)
        if (state.server.new_device_exit === id) state.server.new_device_exit = 'direct'
      }
      return written()
    }
    const network = kind === 'networks' && state.networks.find((n: any) => n.name === id)
    if ((kind === 'settings' || (network && !what)) && method === 'PATCH') {
      const target = network || state.server
      const before = { ...target }
      // Address, port and who may reach the page can cut the admin off.
      if (['address', 'port', 'reachable'].some((key) => key in body)) {
        if (pending) return { status: 409, body: { code: 'change_pending', values: { retry_in: pending.until - Math.round(clock()) } } }
        risky(
          () => Object.assign(target, body),
          () => Object.assign(target, before),
        )
      } else Object.assign(target, body)
      // What was tested is not what stands now.
      check = null
      return written()
    }
    if (kind === 'tokens' && method === 'POST') {
      state.tokens.push({ name: body.name, kind: body.kind, made: Math.round(clock()) })
      return written({ token: { name: body.name, token: 'wgr_demo_not_a_token' } })
    }
    if (kind === 'tokens') {
      state.tokens = state.tokens.filter((t: any) => t.name !== decodeURIComponent(id))
      return written()
    }
    return refuse(path)
  }

  return {
    live,
    tick,
    request(method: string, path: string, body: unknown): Reply {
      if (method !== 'GET') {
        const before = { exit: state.exits.find((e: any) => e.id === path.split('/')[2])?.name }
        const reply = write(method, path, body ?? {})
        if (reply.status === 200) note(method, path, body ?? {}, before, reply.body)
        return reply
      }
      path = path.split('?')[0]!
      if (path === '/state') return { status: 200, body: state }
      if (path === '/live') return { status: 200, body: live() }
      if (path === '/log') return { status: 200, body: log }
      // Nothing about ForestVPN's program is made up: no version, size, hash, licence or contacts.
      if (path === '/engine')
        return { status: 200, body: { available: true, downloads: true, publisher: 'ForestVPN', licence: null, contacts: [], version: null, installed: null, size: null, sha256: null, url: null } }
      if (path === '/check/report') return { status: 200, body: 'This is a report of the wgrest demo.\n' }
      const device = find(path.split('/')[2] ?? '')
      if (device && path.endsWith('/traffic')) {
        // The day of the list, in the hours up to when the device was last heard.
        const hour = Math.floor(clock() / 3600) * 3600
        const { day, handshake } = liveOf(device)
        const young = usual[device.id]?.young
        const weights = HOURS.map((w, i) => (young ? +(i === 23) : hour - (23 - i) * 3600 <= (handshake ?? 0) ? w : 0))
        const all = weights.reduce((a, b) => a + b, 0) || 1
        return {
          status: 200,
          body: weights.map((w, i) => {
            const bytes = Math.round((day * w) / all)
            const up = Math.round(bytes * 0.15)
            return { at: hour - (23 - i) * 3600, down: bytes - up, up }
          }),
        }
      }
      if (device && path.endsWith('/file')) return { status: 200, body: { file: fileOf(device).replace('<private key>', '(the demo keeps no key)') } }
      const [status, out] = answer(world, method, path, {})
      return { status, body: out }
    },
    /** The first exit stops answering, or answers again. False when there is no exit. */
    exitStops(): boolean {
      const exit = state.exits[0]
      if (!exit) return false
      if (down(exit.id)) delete stopped[exit.id]
      else stopped[exit.id] = Math.round(clock())
      check = null
      touch()
      return true
    },
    /** Another program takes the port of the network, or gives it back. */
    portTaken() {
      taken = broken() ? null : { port: port(), since: Math.round(clock()) }
      check = null
      touch()
    },
    stoppedExit: () => state.exits.find((e: any) => down(e.id))?.name as string | undefined,
    firstExit: () => state.exits[0]?.name as string | undefined,
    broken,
  }
}
