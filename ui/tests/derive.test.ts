// The words of the page for every state and every fault, word for word.
import assert from 'node:assert/strict'
import { test } from 'node:test'
import openapi from '../../api/openapi.json' with { type: 'json' }
import words from '../../api/words.json' with { type: 'json' }
import * as d from '../src/lib/derive.ts'

const now = Date.UTC(2026, 11, 25, 12, 0, 0) / 1000
const dev = (more: object = {}) =>
  ({ id: 'k7m2q9x4', name: 'Rosa phone', person: 'Rosa', status: 'active', exit: 'direct', access: 'everything', address4: '192.0.2.11', network: 'wg0', ends: null, ...more }) as never
const live = (state: string, more: object = {}) => ({ state, down: 0, up: 0, day: 0, ...more }) as never

test('every code of the API has its sentence', () => {
  for (const code of openapi.components.schemas.Code.enum) assert.ok((words as Record<string, string>)[code], code)
})

test('a sentence takes its values, and an unknown code gets the plain one', () => {
  assert.equal(d.sentence('slow_down', { retry_in: 30 }), 'Too many tries. Wait 30 seconds.')
  assert.equal(d.sentence('name_taken', { person: 'Rosa' }), 'Rosa already has a device with this name.')
  assert.equal(d.sentence('no_such_code'), 'That did not work. Nothing was changed.')
})

test("the dashboard's own port is said in words of its own, and is no fault of the devices", () => {
  assert.equal(d.sentence('page_port_taken', { port: 8443 }), 'Another program uses TCP 8443, so this page does not answer there.')
  assert.equal(d.serverFault([{ step: 'listen', code: 'page_port_taken', since: now, values: { port: 8443 } } as never]), undefined)
})

test('the words of the errors', () => {
  assert.equal(d.sentence('login_wrong'), 'Name or password is wrong.')
  assert.equal(d.sentence('code_wrong'), 'This code is wrong or too old. Try the next one.')
  assert.equal(d.sentence('address_taken', { name: 'Office laptop' }), 'Office laptop already uses this address.')
  assert.equal(d.sentence('password_short'), 'Use at least 12 characters.')
  assert.equal(d.sentence('free_connection_cost'), "This can use one of today's 5 connections.")
})

test('every state of a device', () => {
  const w = (v: d.StateWords) => v.word + v.more
  assert.equal(w(d.deviceState(dev(), live('online', { handshake: now - 48 }), now)), 'Online, handshake 48 s ago')
  assert.equal(w(d.deviceState(dev({ ends: now + 3 * 86400 }), live('online', { handshake: now - 2 }), now)), 'Online, ends in 3 days')
  assert.equal(w(d.deviceState(dev(), live('last_seen', { handshake: now - 7200 }), now)), 'Last seen 2 h ago')
  assert.equal(w(d.deviceState(dev(), live('never_connected'), now)), 'Never connected')
  assert.equal(w(d.deviceState(dev({ status: 'waiting', link_until: now + 21 * 3600 }), live('never_connected'), now)), 'Never connected, setup link ends in 21 h')
  assert.equal(w(d.deviceState(dev({ status: 'paused', since: Date.UTC(2026, 11, 12, 12) / 1000 }), live('paused'), now)), 'Paused since 12 December')
  assert.equal(w(d.deviceState(dev({ status: 'ended', since: Date.UTC(2026, 11, 20, 12) / 1000 }), live('ended'), now)), 'Ended 20 December')
  assert.equal(w(d.deviceState(dev(), live('no_internet', { reason: 'nat_missing' }), now)), 'No internet: this server does not pass traffic on')
  assert.equal(d.deviceState(dev(), undefined, now).word, '–')
})

test('the short reason of every fault in a row', () => {
  const rows: [string, object, string][] = [
    ['engine_stopped', {}, 'the network is not running'],
    ['module_missing', {}, 'the network is not running'],
    ['port_taken', {}, 'the port is taken'],
    ['forwarding_off', {}, 'this server does not pass traffic on'],
    ['dropped_by', { name: 'Docker' }, 'this server does not pass traffic on'],
    ['nat_missing', {}, 'this server does not pass traffic on'],
    ['address_clash', {}, 'two networks share its addresses'],
    ['exit_no_answer', { exit: 'Rotterdam' }, 'exit Rotterdam does not answer'],
    ['free_used_up', { until: '18:40' }, 'ForestVPN Free is used up until 18:40'],
    ['dns_no_answer', {}, 'DNS does not answer'],
    ['large_packets_lost', {}, 'large packets get lost'],
    ['server_offline', {}, 'this server has no internet'],
  ]
  for (const [code, values, want] of rows) assert.equal(d.shortReason(code, values as d.Values), want, code)
})

const step = (name: string, result: string, more: object = {}) => ({ step: name, result, ...more }) as never
const ctx: d.CheckContext = { port: 51820, leaves: '198.51.100.24', lan: '203.0.113.2', resolver: '198.51.100.53', openwrt: false, container: false, ipv6: true }
const text = (s: never, c = ctx) => {
  const w = d.checkWords(s, c)
  return `${w.title}|${w.text}`
}

test('the check when a step is fine', () => {
  assert.equal(text(step('engine', 'fine')), "WireGuard runs|Built into this server's kernel.")
  assert.equal(text(step('port', 'fine', { values: { ago: 2 } })), 'Packets arrive on UDP 51820|The last one 2 s ago.')
  assert.equal(text(step('forwarding', 'fine')), 'Forwarding is on|IPv4 and IPv6.')
  assert.equal(text(step('forwarding', 'fine'), { ...ctx, ipv6: false }), 'Forwarding is on|IPv4.')
  assert.equal(text(step('other_firewalls', 'fine')), 'No firewall is in the way|')
  assert.equal(text(step('nat', 'fine')), 'NAT rule in place|Devices leave from 198.51.100.24.')
  assert.equal(text(step('address_clash', 'fine')), 'No shared addresses|Every network has its own range.')
  assert.equal(text(step('exit', 'fine', { exit: 'Rotterdam', values: { ms: 24 } })), 'Exit Rotterdam answers|In 24 ms.')
  assert.equal(text(step('exit', 'fine', { exit: 'direct' })), "Direct is open|Leaves from this server's own address.")
  assert.equal(text(step('dns', 'fine', { values: { ms: 14 } })), 'DNS answers|198.51.100.53, in 14 ms.')
  assert.equal(text(step('large_packets', 'fine', { values: { bytes: 1420 } })), 'Large packets pass|1420 bytes.')
})

test('the check for every fault of the table', () => {
  const broken = (name: string, code: string, values: object = {}) => text(step(name, 'broken', { code, values }))
  assert.equal(broken('engine', 'engine_stopped', { since: '14:06' }), 'The network is not running|WireGuard stopped at 14:06.')
  assert.equal(broken('engine', 'module_missing'), 'This server has no WireGuard module|Install it:')
  assert.equal(broken('port', 'no_packets'), 'No packet has reached UDP 51820|Something in front of this server blocks it. Usually it is your provider\'s own firewall: open UDP 51820 in its panel.')
  assert.equal(broken('port', 'port_taken', { name: 'dnsmasq' }), 'Another program uses UDP 51820|Its name is dnsmasq. Stop it, or choose another port.')
  assert.equal(text(step('port', 'broken', { code: 'no_packets' }), { ...ctx, lan: '192.168.1.2' }), 'Your router has to forward UDP 51820|Forward it to 192.168.1.2.')
  assert.equal(broken('port', 'no_public_address'), "Phones outside cannot reach this router|Its address belongs to your provider and is shared (CGNAT). WireGuard cannot get through that. Tailscale can.")
  assert.equal(broken('forwarding', 'forwarding_off'), 'Forwarding is off|Packets reach this server and stop here.')
  assert.equal(broken('other_firewalls', 'dropped_by', { name: 'Docker' }), 'Docker drops this traffic|No device has internet until these rules are in place:')
  assert.equal(broken('nat', 'nat_missing'), 'The NAT rule is missing|wgrest puts it back within 10 seconds. If this stays, another program keeps removing it.')
  assert.equal(broken('address_clash', 'address_clash', { range: '192.0.2.0/24', name: 'Attic router' }), "Two networks use 192.0.2.0/24|Attic router and this server's LAN have the same addresses, so traffic takes the wrong way. Change one of them.")
  assert.equal(text(step('exit', 'broken', { exit: 'Rotterdam', code: 'exit_no_answer', values: { since: '14:06', devices: 2 } })), "Exit Rotterdam does not answer|Since 14:06. 2 devices use it. Block is on, so nothing of theirs leaves from this server's address.")
  assert.equal(text(step('exit', 'broken', { exit: 'Rotterdam', code: 'exit_no_answer', values: { since: '14:06' } }), { ...ctx, one: true }), "Exit Rotterdam does not answer|Since 14:06. Block is on, so nothing of it leaves from this server's address.")
  assert.equal(broken('exit', 'free_used_up', { until: '18:40' }), 'ForestVPN Free is used up until 18:40|')
  assert.equal(broken('dns', 'dns_no_answer'), 'DNS does not answer|198.51.100.53 did not answer within 3 seconds. The connection works, but no page opens.')
  assert.equal(text(step('large_packets', 'warn', { code: 'large_packets_lost', values: { bytes: 1380 } })), 'Large packets get lost|Small pages load, big ones hang. Packets up to 1380 pass.')
})

test('the words on the route for a broken step', () => {
  const want = { engine_stopped: 'Not running', module_missing: 'Not running', no_packets: 'No packet yet', port_taken: 'Port taken', no_public_address: 'No public address', forwarding_off: 'Forwarding off', dropped_by: 'Blocked by Docker', nat_missing: 'NAT rule missing', address_clash: 'Address clash', exit_no_answer: 'No answer', free_used_up: 'Used up', dns_no_answer: 'No DNS', large_packets_lost: 'Large packets lost', server_offline: 'This server has no internet' }
  for (const [code, word] of Object.entries(want)) assert.equal(d.routeWord(code, { name: 'Docker' }), word, code)
})

test('the banner is for a server fault only, and never for a quiet port', () => {
  const fault = (step: string, code: string) => ({ step, code, since: now, values: {} }) as never
  assert.equal(d.serverFault([fault('exit', 'exit_no_answer'), fault('listen', 'no_packets')]), undefined)
  assert.equal(d.serverFault([fault('other_firewalls', 'dropped_by')])?.code, 'dropped_by')
  assert.equal(d.serverFault([fault('devices', 'engine_stopped')])?.code, 'engine_stopped')
})

test('search finds every word in any order, without case or accents', () => {
  const hay = 'Rosa phone Rosa 192.0.2.11 Online'
  for (const q of ['rosa phone', 'phone rosa', 'ROSA  online', 'róśa 2.11']) assert.ok(d.matches(hay, q), q)
  assert.ok(!d.matches(hay, 'greta tv'))
})

test('only no internet moves a row up; then person, then name', () => {
  const rows = [['Zed', 'Ann', 'last_seen'], ['Amp', 'Bo', 'online'], ['Old', 'Cy', 'no_internet'], ['Guest', null, 'online']].map(([name, person, state]) => ({ name, person, state })) as never[]
  assert.deepEqual(d.sorted(rows).map((r: { name: string }) => r.name), ['Old', 'Zed', 'Amp', 'Guest'])
})

test('the states of the ForestVPN app', () => {
  const app = (state: string, more: object = {}) => d.appWords({ state, using: 0, name: 'attic-server', ...more } as never)
  assert.equal(app('connecting').head, 'Connecting to ForestVPN')
  assert.equal(app('waiting').head, 'Waiting for you in the app')
  assert.equal(app('on').head, 'On, nobody uses it now')
  assert.equal(app('on', { using: 1 }).head, 'On, 1 device uses it now')
  assert.equal(app('on', { using: 3 }).head, 'On, 3 devices use it now')
  assert.match(app('no_answer', { since: now }).head, /^No answer from ForestVPN since \d\d:\d\d$/)
  assert.equal(app('refused', { reason: 'exit_limit' }).head, 'Your account has no room for another exit')
  assert.equal(app('refused', { reason: 'refused_in_app' }).head, 'Refused in the app')
  assert.equal(app('refused', { reason: 'not_possible_here' }).head, "This server's firewall cannot do it")
  assert.equal(app('unlinked').head, 'This server is not on your account any more')
})

test('numbers', () => {
  assert.equal(d.gb(1_840_000_000), '1.84')
  assert.equal(d.mbit(400_000), '3.2')
  assert.equal(d.ago(30), '30 s')
  assert.equal(d.ago(90), '1 min')
  assert.equal(d.ago(3 * 86400), '3 days')
  assert.equal(d.fileName('Rosa’s phone'), 'rosa-s-phone.conf')
})

const fault = (code: string, values: object = {}) => ({ step: 'forwarding', code, since: now, values }) as never
const exits = (n: number) => Array.from({ length: n }, (_, i) => ({ id: String(7101 + i), name: `E${i}` }))
const world = (faults: unknown[], exitStates: object = {}, more: object = {}) =>
  d.route({ exits: [], devices: [], ...more } as never, { faults, devices: {}, exits: exitStates, arrived: { wg0: now } } as never)
const told = (r: d.Route) => [...r.stops, ...r.branches].map((s) => `${s.name}: ${s.word}${s.cut ? ' |' : ''}`)

test('the route of a quiet, healthy server', () => {
  assert.deepEqual(told(world([])), ['Network: Quiet', 'Server: Passing traffic', 'Direct: Open'])
})

test('the route stops where the traffic stops', () => {
  assert.deepEqual(told(world([fault('nat_missing')])), ['Network: Quiet', 'Server: NAT rule missing |', 'Direct: Not reached'])
  assert.deepEqual(told(world([fault('engine_stopped')])), ['Network: Not running |', 'Server: Not reached', 'Direct: Not reached'])
})

test('a failing exit is one broken branch, and at most three branches show', () => {
  const states = Object.fromEntries(exits(6).map((e, i) => [e.id, { state: i === 1 ? 'no_answer' : 'open', since: now }]))
  const devices = exits(6).map((e) => ({ exit: e.id }))
  assert.deepEqual(told(world([], states, { exits: exits(6), devices })).slice(2), ['Direct: Open', 'E1: No answer', '5 more: Open'])
})

test('a taken name without a person says so without a gap', () => {
  assert.equal(d.sentence('name_taken'), 'This name is taken.')
  assert.equal(d.sentence('name_taken', { person: 'Rosa' }), 'Rosa already has a device with this name.')
})

test('a server nobody has connected to shows no tick', () => {
  const line = d.route({ exits: [], devices: [] } as never, { faults: [], devices: {}, exits: {}, arrived: {} } as never)
  assert.deepEqual([...line.stops, ...line.branches].map((s) => [s.s, s.word]), [['off', 'Quiet'], ['off', 'No traffic yet'], ['off', 'Not tried yet']])
})

test('three refusals that the server gives no value for read without one', () => {
  assert.equal(d.sentence('changed_meanwhile'), 'This was changed a moment ago. Here is the new version.')
  assert.equal(d.sentence('backup_newer'), 'This backup is from a newer version. Upgrade this server first.')
  assert.equal(d.sentence('certificate_limit'), "Let's Encrypt refuses more tries for now. Try again later.")
})

test('the commands for a firewall that drops are that firewall\'s own', () => {
  const docker = d.firewallCommands('Docker', 'wg0', 'ens3', 51820)
  assert.match(docker, /^iptables -I DOCKER-USER -i wg0 -o ens3 -j ACCEPT -m comment --comment wgrest\niptables -I DOCKER-USER -o wg0 /)
  assert.equal(d.firewallCommands('ufw', 'wg0', 'ens3', 51820), 'ufw route allow in on wg0 comment wgrest\nufw allow 51820/udp comment wgrest')
  assert.equal(
    d.firewallCommands('firewalld', 'wg0', 'ens3', 51820),
    'firewall-cmd --permanent --add-interface=wg0\nfirewall-cmd --permanent --add-forward\nfirewall-cmd --permanent --add-port=51820/udp\nfirewall-cmd --reload',
  )
})

test('a line that cannot be read is said on top of the page, with its file and line', () => {
  const fault = (file: string, line: number) => ({ step: 'save', code: 'file_invalid', since: now, values: { file, line } }) as never
  assert.deepEqual(d.notices([fault('wgrest.conf', 4)]).map((n) => n.text), ['Line 4 of wgrest.conf cannot be read. Nothing was changed.'])
  // A file as a whole: one that is gone has no line.
  assert.deepEqual(d.notices([fault('wgrest.conf', 0)]).map((n) => n.text), ['wgrest.conf cannot be read. Nothing was changed.'])
  // Two files, two banners.
  assert.equal(new Set(d.notices([fault('a', 1), fault('b', 2)]).map((n) => n.key)).size, 2)
  const changed = { file: 'wg0', at: now, edits: [], broken: { file: 'wg0.conf', line: 7, code: 'file_invalid' } } as never
  assert.equal(d.changedWords(changed), 'Line 7 of wg0.conf cannot be read. Nothing was changed.')
  assert.match(d.changedWords({ file: 'wg0', at: now, edits: [], broken: null } as never), /^wg0\.conf was changed outside wgrest at \d\d:\d\d\.$/)
})

test('a proxy is said by its name and where it connects from, and typed with or without a range', () => {
  const behind = (from: string) => d.certificate({ proxy: { name: 'dash.example.net', from } })
  assert.equal(behind('172.20.0.5/32'), 'dash.example.net, behind a proxy at 172.20.0.5')
  assert.equal(behind('fd00::5/128'), 'dash.example.net, behind a proxy at fd00::5')
  assert.equal(behind('fd00::/32'), 'dash.example.net, behind a proxy at fd00::/32')
  assert.equal(d.certificate({ lets_encrypt: 'vpn.example.net' }), 'vpn.example.net')
  assert.equal(d.certificate({ off: 'vpn.example.net' }), 'vpn.example.net')
  assert.equal(d.certificate('own'), undefined)
  assert.equal(d.range('172.20.0.5'), '172.20.0.5/32')
  assert.equal(d.range('fd00::5'), 'fd00::5/128')
  assert.equal(d.range('172.20.0.0/16'), '172.20.0.0/16')
  assert.equal(d.range('10.0.0.0/7'), undefined)
  assert.equal(d.range('fd00::/31'), undefined)
  // A container's name is no address.
  assert.equal(d.range('traefik'), undefined)
})

test('a change that takes the name of the page away says where it is then', () => {
  const at = (address: string | null, certificate: unknown) => ({ address, certificate }) as never
  const proxy = { proxy: { name: 'dash.example.net', from: '172.20.0.5/32' } }
  for (const host of ['192.0.2.1', '[fd00::1]', 'localhost', 'dash.example.net', 'vpn.example.net'])
    assert.equal(d.elsewhere(at('VPN.example.net', proxy), host), undefined, host)
  assert.equal(d.elsewhere(at('vpn.example.net', proxy), 'old.example.net'), "dash.example.net or at the server's IP address")
  assert.equal(d.elsewhere(at('vpn.example.net', { off: 'dash.example.net' }), 'old.example.net'), 'dash.example.net')
  assert.equal(d.elsewhere(at('vpn.example.net', 'own'), 'dash.example.net'), "vpn.example.net or at the server's IP address")
  assert.equal(d.elsewhere(at(null, 'own'), 'dash.example.net'), "the server's IP address")
})

test('an address that only works at home is told from one that the internet finds', () => {
  for (const home of ['10.210.0.18', '192.168.1.2', '172.16.0.1', '172.31.255.1', '169.254.3.4', '100.64.0.1', '100.127.9.9', 'nas.fritz.box', 'fd00::1', 'fe80::1', 'umbrel', 'casaos.local', 'nas.home.arpa', 'Server.LAN']) assert.equal(d.homeOnly(home), true, home)
  for (const out of ['203.0.113.7', '172.32.0.1', '100.63.0.1', '100.128.0.1', '2001:db8::1', 'vpn.example.net', '10.example.net', 'local.example.net', 'fdic.example.net', null, undefined]) assert.equal(d.homeOnly(out), false, String(out))
})

test('a refused change of place says where the exit stays and what comes next', () => {
  const change = (code: string, again?: number) => ({ location: 'de-fra', code, again })
  const quota = change('cp.quota_exceeded', now + 7200)
  const why = 'Frankfurt could not be used: ForestVPN Free is used up for now.'
  assert.equal(d.refusedPlace(quota, 'Frankfurt', 'Amsterdam', true, now, true), `${why} The exit stays in Amsterdam for now, and wgrest tries Frankfurt again at ${d.clock(now + 7200)}.`)
  // Used up, down or connecting: nothing is said of where the exit stays.
  assert.equal(d.refusedPlace(quota, 'Frankfurt', 'Amsterdam', true, now, false), `${why} wgrest tries Frankfurt again at ${d.clock(now + 7200)}.`)
  // The engine was down at that time: it is not said as if it were still to come.
  assert.equal(d.refusedPlace(quota, 'Frankfurt', 'Amsterdam', true, now + 7200, false), `${why} wgrest tries Frankfurt again as soon as the exit runs.`)
  assert.equal(
    d.refusedPlace(change('cp.data_cap_reached', now + 3 * 86400), 'Frankfurt', 'Amsterdam', false, now, true),
    `Frankfurt could not be used: the plan's limit is used up. The exit stays in Amsterdam for now, and wgrest tries Frankfurt again on ${d.day(now + 3 * 86400)} at ${d.clock(now + 3 * 86400)}.`,
  )
  assert.equal(
    d.refusedPlace(change('cp.client_too_old'), 'Frankfurt', null, true, now, true),
    'Frankfurt could not be used: ForestVPN refused it (cp.client_too_old). The exit stays where it was for now. Choose Frankfurt again to try.',
  )
  assert.equal(
    d.refusedPlace(change('cp.client_too_old'), 'the nearest place', null, true, now, false),
    'The nearest place could not be used: ForestVPN refused it (cp.client_too_old). Choose the nearest place again to try.',
  )
})
