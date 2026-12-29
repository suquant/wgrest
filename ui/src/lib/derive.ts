// Codes and states into words. The page decides nothing about health; `live()` in the server does.

import words from '../../../api/words.json' with { type: 'json' }
import type { components } from './api.d.ts'

export type S = components['schemas']
export type Code = S['Code']
export type Values = Record<string, string | number>
export type Glyph = 'ok' | 'bad' | 'warn' | 'seen' | 'never' | 'paused' | 'ended' | 'off'
export type StateWords = { glyph: Glyph; word: string; more: string }

const pad = (n: number) => String(n).padStart(2, '0')
export const clock = (at: number) => `${pad(new Date(at * 1000).getHours())}:${pad(new Date(at * 1000).getMinutes())}`
const MONTHS = 'January February March April May June July August September October November December'.split(' ')
export const day = (at: number) => `${new Date(at * 1000).getDate()} ${MONTHS[new Date(at * 1000).getMonth()]}`
export function ago(seconds: number): string {
  const s = Math.max(0, Math.round(seconds))
  if (s < 60) return `${s} s`
  if (s < 3600) return `${Math.floor(s / 60)} min`
  if (s < 2 * 86400) return `${Math.floor(s / 3600)} h`
  return `${Math.floor(s / 86400)} days`
}
export const gb = (bytes: number) => (bytes / 1e9).toFixed(2)
/** Bytes per second as Mbit/s. */
export const mbit = (bytes: number) => ((bytes * 8) / 1e6).toFixed(1)
export const count = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`
export const list = (items: string[]) => (items.length < 2 ? items.join('') : `${items.slice(0, -1).join(', ')} and ${items.at(-1)}`)
export const fileName = (name: string, suffix = 'conf') =>
  `${name.normalize('NFKD').replace(/\p{M}/gu, '').toLowerCase().replace(/[^\p{L}\p{N}]+/gu, '-').replace(/^-+|-+$/g, '') || 'device'}.${suffix}`

const TIMES = ['since', 'until', 'time']

/** The sentence of a code with its values put in; times are the server's unix seconds. */
export function sentence(code: string, values: Values = {}): string {
  // Admins, tokens and devices of nobody have names too.
  if (code === 'name_taken' && values.person === undefined) return 'This name is taken.'
  // A file that is gone, or a save that never ended, has no line.
  if (code === 'file_invalid' && values.line === 0) return `${values.file} cannot be read. Nothing was changed.`
  const found = (words as Record<string, string>)[code] ?? words.bad_request
  return found.replace(/\{(\w+)\}/g, (_, key: string) => {
    const value = values[key]
    if (typeof value === 'number' && TIMES.includes(key)) return clock(value)
    return value === undefined ? '–' : String(value)
  })
}

const at = (value: string | number | undefined) => (typeof value === 'number' ? clock(value) : (value ?? '–'))

/** What became of a choice of place that ForestVPN refused; `city` is where the exit stays, said only with `stays`: it is open, or no device uses it. */
export function refusedPlace(change: S['RefusedChange'], place: string, city: string | null | undefined, free: boolean, now: number, stays: boolean): string {
  const limit = change.code === 'cp.quota_exceeded' || change.code === 'cp.data_cap_reached'
  const why = !limit ? `ForestVPN refused it (${change.code})` : free ? 'ForestVPN Free is used up for now' : "the plan's limit is used up"
  const kept = stays ? ` The exit stays ${city ? `in ${city}` : 'where it was'} for now` : ''
  const { again } = change
  const when = !again ? '' : again > now ? `${again - now > 86400 ? `on ${day(again)} ` : ''}at ${clock(again)}` : 'as soon as the exit runs'
  const next = again ? `${kept ? `${kept}, and ` : ' '}wgrest tries ${place} again ${when}.` : `${kept ? `${kept}.` : ''} Choose ${place} again to try.`
  return `${place.charAt(0).toUpperCase()}${place.slice(1)} could not be used: ${why}.${next}`
}

/** "No internet: <short reason>" in a row. */
export function shortReason(code: string, values: Values = {}): string {
  switch (code) {
    case 'engine_stopped':
    case 'module_missing':
      return 'the network is not running'
    case 'port_taken':
      return 'the port is taken'
    case 'forwarding_off':
    case 'dropped_by':
    case 'nat_missing':
      return 'this server does not pass traffic on'
    case 'address_clash':
      return 'two networks share its addresses'
    case 'exit_no_answer':
      return `exit ${values.exit ?? values.name ?? ''} does not answer`.replace('  ', ' ')
    case 'free_used_up':
      return `ForestVPN Free is used up until ${at(values.until)}`
    case 'dns_no_answer':
      return 'DNS does not answer'
    case 'large_packets_lost':
      return 'large packets get lost'
    case 'server_offline':
      return 'this server has no internet'
    default:
      return sentence(code, values).replace(/\.$/, '')
  }
}

export function routeWord(code: string, values: Values = {}): string {
  const fixed: Record<string, string> = {
    engine_stopped: 'Not running',
    module_missing: 'Not running',
    no_packets: 'No packet yet',
    port_taken: 'Port taken',
    no_public_address: 'No public address',
    forwarding_off: 'Forwarding off',
    dropped_by: `Blocked by ${values.name ?? 'a firewall'}`,
    nat_missing: 'NAT rule missing',
    address_clash: 'Address clash',
    exit_no_answer: 'No answer',
    free_used_up: 'Used up',
    dns_no_answer: 'No DNS',
    large_packets_lost: 'Large packets lost',
    server_offline: 'This server has no internet',
  }
  return fixed[code] ?? sentence(code, values).replace(/\.$/, '')
}

export type CheckContext = {
  port: number
  leaves: string
  lan: string
  resolver: string
  openwrt: boolean
  container: boolean
  /** IPv6 is on: it is set and this kernel has it. */
  ipv6: boolean
  /** The check is about one device. */
  one?: boolean
}

const PRIVATE = /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/

export function checkWords(step: S['CheckStep'], c: CheckContext): { title: string; text: string } {
  const values = ('values' in step ? step.values : undefined) as Values | undefined
  const v = values ?? {}
  const code = 'code' in step ? step.code : undefined
  const w = (title: string, text = '') => ({ title, text })
  const router = PRIVATE.test(c.lan)
  switch (code) {
    case 'engine_stopped':
      return w('The network is not running', `WireGuard stopped at ${at(v.since)}.`)
    case 'module_missing':
      return w(
        'This server has no WireGuard module',
        c.container ? 'This is a container. Its host has to load the module. Ask your provider, or see Engines.' : 'Install it:',
      )
    case 'no_packets':
      return router
        ? w(`Your router has to forward UDP ${c.port}`, `Forward it to ${c.lan}.`)
        : w(`No packet has reached UDP ${c.port}`, `Something in front of this server blocks it. Usually it is your provider's own firewall: open UDP ${c.port} in its panel.`)
    case 'port_taken':
      return w(`Another program uses UDP ${c.port}`, `Its name is ${v.name ?? '–'}. Stop it, or choose another port.`)
    case 'no_public_address':
      return w('Phones outside cannot reach this router', 'Its address belongs to your provider and is shared (CGNAT). WireGuard cannot get through that. Tailscale can.')
    case 'forwarding_off':
      return w('Forwarding is off', 'Packets reach this server and stop here.')
    case 'dropped_by':
      return w(`${v.name ?? 'A firewall'} drops this traffic`, 'No device has internet until these rules are in place:')
    case 'nat_missing':
      return w('The NAT rule is missing', 'wgrest puts it back within 10 seconds. If this stays, another program keeps removing it.')
    case 'address_clash':
      return w(`Two networks use ${v.range ?? '–'}`, `${v.name ?? 'A network'} and this server's LAN have the same addresses, so traffic takes the wrong way. Change one of them.`)
    case 'exit_no_answer':
      return w(
        `Exit ${step.exit ?? ''} does not answer`,
        `Since ${at(v.since)}. ${c.one || v.devices === undefined ? '' : `${count(Number(v.devices), 'device uses', 'devices use')} it. `}Block is on, so nothing of ${c.one || v.devices === undefined ? 'it' : 'theirs'} leaves from this server's address.`,
      )
    case 'free_used_up':
      return w(`ForestVPN Free is used up until ${at(v.until)}`)
    case 'dns_no_answer':
      return w('DNS does not answer', `${c.resolver} did not answer within 3 seconds. The connection works, but no page opens.`)
    case 'large_packets_lost':
      return w('Large packets get lost', `Small pages load, big ones hang. Packets up to ${v.bytes ?? '–'} pass.`)
    case 'server_offline':
      return w('This server has no internet', 'Its own line is down. No exit can work until it is back.')
  }
  if (code) return w(sentence(code, v))
  const exit = step.exit === 'direct' || !step.exit ? undefined : step.exit
  const fine = step.result === 'fine'
  switch (step.step) {
    case 'engine':
      return fine ? w('WireGuard runs', "Built into this server's kernel.") : w('Engine')
    case 'port':
      return fine ? w(`Packets arrive on UDP ${c.port}`, v.ago === undefined ? '' : `The last one ${ago(Number(v.ago))} ago.`) : w('Port')
    case 'forwarding':
      return fine ? w('Forwarding is on', c.ipv6 ? 'IPv4 and IPv6.' : 'IPv4.') : w('Forwarding')
    case 'other_firewalls':
      if (!fine) return w('Other firewalls')
      return v.name ? w(`${v.name} lets this traffic through`, `${v.rules ?? 2} rules added by wgrest, marked with its name.`) : w('No firewall is in the way')
    case 'nat':
      return fine ? w('NAT rule in place', `Devices leave from ${c.leaves}.`) : w('NAT')
    case 'address_clash':
      return fine ? w('No shared addresses', 'Every network has its own range.') : w('Shared addresses')
    case 'exit':
      if (!exit) return w(fine ? 'Direct is open' : 'Direct', "Leaves from this server's own address.")
      return w(fine ? `Exit ${exit} answers` : `Exit ${exit}`, fine && v.ms !== undefined ? `In ${v.ms} ms.` : '')
    case 'dns':
      return fine ? w('DNS answers', `${c.resolver}, in ${v.ms ?? '–'} ms.`) : w('DNS')
    case 'large_packets':
      return fine ? w('Large packets pass', `${v.bytes ?? '–'} bytes.`) : w('Large packets', step.result === 'not_tested' ? 'Not tested.' : '')
    case 'clock':
      return w(fine ? 'The clock is right' : 'Clock')
    case 'device':
      return w('This device')
    case 'apps':
      return w('ForestVPN apps can use this server')
  }
}

/** The commands that let the devices through a firewall that drops them, in that firewall's words. */
export function firewallCommands(tool: string | number | undefined, network: string, uplink: string | number, port: number): string {
  if (tool === 'ufw') return `ufw route allow in on ${network} comment wgrest\nufw allow ${port}/udp comment wgrest`
  if (tool === 'firewalld')
    return [`--add-interface=${network}`, '--add-forward', `--add-port=${port}/udp`].map((rule) => `firewall-cmd --permanent ${rule}`).join('\n') + '\nfirewall-cmd --reload'
  const ours = '-j ACCEPT -m comment --comment wgrest'
  return `iptables -I DOCKER-USER -i ${network} -o ${uplink} ${ours}\niptables -I DOCKER-USER -o ${network} -m conntrack --ctstate RELATED,ESTABLISHED ${ours}`
}

const NOTICES = ['disk_full', 'clock_unsure', 'certificate_expiring', 'kept_removing', 'route_left_out', 'page_port_taken', 'file_invalid', 'port_missing']

/** IPv6 in fact: a kernel without it gives devices none, whatever is set. */
export const ipv6On = (server: S['ServerDoc']) => server.ipv6 && !server.no_ipv6

/** Faults that break no step of the route still have to be said, each file that cannot be read too. */
export function notices(faults: S['FaultDoc'][]) {
  const said = faults.filter((f) => NOTICES.includes(f.code))
  return said.map((f, i) => ({ key: `${f.code} ${i}`, text: sentence(f.code, f.values as Values) }))
}

/** What the banner says of a file that was edited outside: the line that cannot be read, if one cannot. */
export function changedWords({ file, at, broken }: S['ChangedFile']) {
  return broken ? sentence(broken.code, { line: broken.line, file: `${file}.conf` }) : `${file}.conf was changed outside wgrest at ${clock(at)}.`
}

/** The fault that means the server, not the devices. A quiet port never does: phones sleep. */
export function serverFault(faults: S['FaultDoc'][]): S['FaultDoc'] | undefined {
  const server = ['engine_stopped', 'module_missing', 'port_taken', 'forwarding_off', 'dropped_by', 'nat_missing', 'server_offline']
  return faults.find((f) => server.includes(f.code))
}

export function deviceState(device: S['DeviceDoc'], live: S['LiveDevice'] | undefined, now: number): StateWords {
  const s = (glyph: Glyph, word: string, more = '') => ({ glyph, word, more })
  const soon = device.ends && device.ends > now && device.ends - now <= 3 * 86400
  const ends = soon ? `, ends in ${count(Math.ceil((device.ends! - now) / 86400), 'day')}` : ''
  if (!live) return s('off', '–')
  switch (live.state) {
    case 'online':
      return s('ok', 'Online', ends || (live.handshake ? `, handshake ${ago(now - live.handshake)} ago` : ''))
    case 'last_seen':
      return s('seen', 'Last seen', (live.handshake ? ` ${ago(now - live.handshake)} ago` : '') + ends)
    case 'never_connected': {
      const link = device.status === 'waiting' && device.link_until ? `, setup link ends in ${ago(device.link_until - now)}` : ''
      return s('never', 'Never connected', link || ends)
    }
    case 'paused':
      return s('paused', 'Paused', device.status === 'paused' ? ` since ${day(device.since)}` : '')
    case 'ended':
      return s('ended', 'Ended', device.status === 'ended' ? ` ${day(device.since)}` : '')
    case 'no_internet':
      return s('bad', 'No internet', `: ${shortReason(live.reason, live.values as Values | undefined)}`)
  }
}

const fold = (text: string) => text.normalize('NFKD').replace(/\p{M}/gu, '').toLowerCase()
/** Every typed word stands somewhere in the text, in any order, without case or accents. */
export const matches = (text: string, query: string) => fold(query).split(/\s+/).every((word) => fold(text).includes(word))

export type Sortable = { name: string; person?: string | null; state: string }
/** No internet first, then by person (nobody last), then by name. */
export function sorted<T extends Sortable>(rows: T[]): T[] {
  return [...rows].sort(
    (a, b) =>
      Number(b.state === 'no_internet') - Number(a.state === 'no_internet') ||
      Number(!a.person) - Number(!b.person) ||
      (a.person ?? '').localeCompare(b.person ?? '') ||
      a.name.localeCompare(b.name),
  )
}

export function appWords(apps: S['AppsLive']): { glyph: Glyph; head: string; text: string } {
  const w = (glyph: Glyph, head: string, text = '') => ({ glyph, head, text })
  const name = apps.name ?? 'this server'
  switch (apps.state) {
    case 'connecting':
      return w('never', 'Connecting to ForestVPN')
    case 'waiting':
      return w('warn', 'Waiting for you in the app', `Open ForestVPN on a device you already use, then Devices, and allow ${name}. If 16 devices are connected there, remove one first.`)
    case 'on':
      return w('ok', `On, ${apps.using === 0 ? 'nobody uses' : count(apps.using, 'device uses', 'devices use')} it now`)
    case 'no_answer':
      return w('warn', `No answer from ForestVPN since ${apps.since ? clock(apps.since) : '–'}`, 'App devices may not get through now. WireGuard devices are not affected. Trying again.')
    case 'unlinked':
      return w('warn', 'This server is not on your account any more', 'It was removed in the app, or restored from a backup. Link it again, or turn this off.')
    case 'refused':
      if (apps.reason === 'exit_limit') return w('warn', 'Your account has no room for another exit', "It can have 10. Turn one off in the app; this page then goes on by itself.")
      if (apps.reason === 'refused_in_app') return w('warn', 'Refused in the app', `Somebody on your account said no to ${name}. It can ask again after 7 days.`)
      return w('warn', "This server's firewall cannot do it", 'Its nftables lacks a part that ForestVPN needs. Nothing else is affected.')
  }
}

export type Stop = { s: 'ok' | 'bad' | 'warn' | 'off'; glyph?: Glyph; name: string; word: string; cut?: boolean }
export type Route = { stops: Stop[]; branches: Stop[] }

export const exitName = (id: string, exits: S['ExitDoc'][], tier?: string | null): string => {
  if (id === 'direct') return 'Direct'
  const exit = exits.find((e) => e.id === id)
  if (exit?.name) return exit.name
  return id === 'forestvpn' || id === '7100' || exit?.location ? `ForestVPN ${tier === 'premium' ? 'Premium' : 'Free'}` : id
}

export function exitState(state: S['ExitState'] | undefined, now = 0): StateWords {
  const s = (glyph: Glyph, word: string, more = '') => ({ glyph, word, more })
  switch (state?.state) {
    case 'open':
      return s('ok', 'Open')
    case 'no_answer':
      return s('bad', 'No answer', ` since ${clock(state.since)}`)
    case 'used_up':
      return s('bad', 'Used up', state.until ? ` until ${clock(state.until)}` : '')
    case 'connecting':
      return s('never', 'Connecting')
    case 'refused':
      return s('bad', 'Refused', state.until && state.until > now ? `, trying again at ${clock(state.until)}` : '')
    case 'off':
      return s('off', 'Off')
    default:
      return s('off', '–')
  }
}

/** The first stop of a device's line. A phone that reaches the server is connected, wherever the line breaks later. */
export function deviceStop(device: S['DeviceDoc'] | undefined, live: S['LiveDevice'] | undefined, now: number): Stop {
  const name = device?.name ?? 'New device'
  if (!device || !live) return { s: 'off', glyph: 'never', name, word: 'Not yet', cut: true }
  if (live.state === 'online') return { s: 'ok', name, word: 'Online' }
  if (live.state === 'no_internet' && live.handshake) return { s: 'ok', name, word: 'Connected' }
  const { glyph, word } = deviceState(device, live, now)
  return { s: glyph === 'bad' ? 'bad' : 'off', glyph, name, word, cut: true }
}

/** The line on top of the devices: network, server, exits. */
export function route(state: S['StateDoc'], live: S['Live']): Route {
  const found = (codes: string[]) => live.faults.find((f) => codes.includes(f.code))
  const network = found(['engine_stopped', 'module_missing', 'port_taken'])
  const server = found(['forwarding_off', 'dropped_by', 'nat_missing', 'server_offline'])
  const stop = (name: string, fault: S['FaultDoc'] | undefined, fine: string, reached: boolean): Stop => {
    if (!reached) return { s: 'off', name, word: 'Not reached' }
    return fault ? { s: 'bad', name, word: routeWord(fault.code, fault.values as Values), cut: true } : { s: 'ok', name, word: fine }
  }
  const online = Object.values(live.devices).some((d) => d.state === 'online')
  // No tick for a server nobody has connected to.
  const tried = online || Object.keys(live.arrived).length > 0 || Object.values(live.devices).some((d) => 'handshake' in d && d.handshake)
  if (!tried && !network && !server) {
    const idle = (name: string, word: string): Stop => ({ s: 'off', glyph: 'never', name, word })
    return { stops: [idle('Network', 'Quiet'), idle('Server', 'No traffic yet')], branches: [idle('Direct', 'Not tried yet')] }
  }
  const stops = [stop('Network', network, online ? 'Receiving' : 'Quiet', true), stop('Server', server, 'Passing traffic', !network)]
  if (network || server) return { stops, branches: [{ s: 'off', name: 'Direct', word: 'Not reached' }] }
  const used = state.exits.filter((e) => state.devices.some((d) => d.exit === e.id))
  const all = used.map((e): Stop => {
    const words = exitState(live.exits[e.id])
    const s = words.glyph === 'ok' ? 'ok' : words.glyph === 'bad' ? 'bad' : 'off'
    return { s, name: exitName(e.id, state.exits, live.forestvpn?.tier), word: words.word }
  })
  let branches: Stop[] = [{ s: 'ok', name: 'Direct', word: 'Open' }, ...all]
  if (branches.length > 3) {
    const first = branches.slice(0, 1).concat(all.filter((b) => b.s === 'bad').slice(0, 1))
    const rest = branches.filter((b) => !first.includes(b))
    const bad = rest.find((b) => b.s === 'bad')
    branches = [...first, { s: bad?.s ?? 'ok', name: `${rest.length} more`, word: bad?.word ?? 'Open' }]
  }
  return { stops, branches }
}

/** What the row Certificate says; nothing for the server's own. */
export function certificate(c: S['Certificate']) {
  if (c === 'own') return
  if ('lets_encrypt' in c) return c.lets_encrypt
  if ('off' in c) return c.off
  const { name, from } = c.proxy
  return `${name}, behind a proxy at ${from.replace(from.includes(':') ? /\/128$/ : /\/32$/, '')}`
}

/** A typed address as the range of it alone; nothing for a name, or for a range too wide to be one proxy's. */
export function range(from: string) {
  const [ip = '', bits] = from.split('/')
  const six = ip.includes(':')
  if (!(six ? /^[\da-f:.]+$/i : /^[\d.]+$/).test(ip) || Number(bits ?? 128) < (six ? 32 : 8)) return
  return bits ? from : `${ip}/${six ? 128 : 32}`
}

/** An address that devices find only in the server's own network: of a LAN's range, or a name that only a home router or the machines themselves know. */
export function homeOnly(address: string | null | undefined): boolean {
  const range = /^(10|192\.168|169\.254|172\.(1[6-9]|2\d|3[01])|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7]))\.[\d.]+$|^(f[cd][\da-f]|fe[89ab])[\da-f]:/i
  const name = /^[^.:]+$|\.(local|lan|home|internal|home\.arpa|fritz\.box)$/i
  return !!address && (range.test(address) || name.test(address))
}

/** Where the page is with these settings, when it does not answer at this name. */
export function elsewhere(s: S['ServerDoc'], host: string) {
  const c = s.certificate
  const name = c === 'own' ? undefined : 'lets_encrypt' in c ? c.lets_encrypt : 'off' in c ? c.off : c.proxy.name
  const answers = /^[\d.]+$|:|^localhost$/.test(host) || [s.address, name].some((n) => n?.toLowerCase() === host)
  if (answers) return
  const known = name ?? s.address
  const ip = "the server's IP address"
  // Plain HTTP for a proxy on the same machine: only the proxy leads to the page.
  return !known ? ip : c !== 'own' && 'off' in c ? known : `${known} or at ${ip}`
}
