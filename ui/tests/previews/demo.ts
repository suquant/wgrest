// The demo household of the pictures, sent to tests/fake-api.ts through `/__world`. Names are made
// up, addresses are from the documentation ranges, the clock is fixed, so two runs look the same.

export const NOW = Date.UTC(2026, 11, 12, 18, 40) / 1000
const HOUR = 3600
const DAY = 24 * HOUR

// The made-up key of tests/contract/files/wg0.conf, and the public key of the server there.
export const PRIVATE_KEY = 'SGVsbG8sIHRoaXMgaXMgYSB0ZXN0IGtleSAxMjM0NTY='
const SERVER_KEY = 'Zbz9BRbxGOb8xvpXqQJIJIwgXKuYNlKELSsHyHG3LF8='

export const NEW_FILE = `[Interface]
PrivateKey = ${PRIVATE_KEY}
Address = 10.86.12.10/32, fd4c:91e2:77a0::a/128
DNS = 10.86.12.1

[Peer]
PublicKey = ${SERVER_KEY}
Endpoint = vpn.example.net:51820
AllowedIPs = 0.0.0.0/0, ::/0
`

const device = (n: number, name: string, person: string | null, more: object = {}) => ({
  id: `d${n}demo00`,
  etag: '0000000000000001',
  network: 'wg0',
  name,
  person,
  note: null,
  access: 'everything',
  dns: 'auto',
  exit: 'direct',
  ends: null,
  status: 'active',
  public_key: SERVER_KEY,
  address4: `10.86.12.${n + 1}`,
  address6: `fd4c:91e2:77a0::${(n + 1).toString(16)}`,
  site_lan: [],
  ...more,
})

/** Rates in Mbit/s, the day in GB, the handshake in seconds before now. */
const online = (handshake: number, down: number, up: number, day: number) => ({
  state: 'online',
  handshake: NOW - handshake,
  from: '198.51.100.24',
  down: down * 125_000,
  up: up * 125_000,
  day: day * 1e9,
})
const quiet = (state: string, handshake: number, day: number) => ({ state, handshake: NOW - handshake, down: 0, up: 0, day: day * 1e9 })

const HOUSE: [object, object][] = [
  [device(1, 'Rosa phone', 'Rosa'), online(14, 6.4, 0.8, 1.84)],
  [device(2, 'Rosa laptop', 'Rosa'), quiet('last_seen', 3 * HOUR, 0.62)],
  [device(3, 'Martin phone', 'Martin', { exit: 'ams' }), online(41, 2.1, 0.3, 0.97)],
  [device(4, 'Martin laptop', 'Martin'), online(73, 18.6, 3.2, 6.31)],
  [device(5, 'Lena phone', 'Lena'), online(8, 0.4, 0.1, 0.45)],
  [device(6, 'Lena tablet', 'Lena', { status: 'paused', since: NOW - 3 * DAY }), quiet('paused', 3 * DAY, 0)],
  [device(7, 'Living room TV', null), online(27, 11.8, 0.2, 4.08)],
  [device(8, 'Home server', null), online(52, 0.9, 4.7, 2.73)],
]

export const NEW_DEVICE = device(9, 'Nina phone', null)

const exit = (id: string, name: string) => ({ id, name, etag: '0000000000000001', when_down: 'block', resolver: '9.9.9.9', ipv6: true })

/** The body of `/__world`: `added` is the new device's live state once it exists. */
export function world(added?: 'waiting' | 'online') {
  const house: [object, object][] = added
    ? [...HOUSE, [NEW_DEVICE, added === 'online' ? online(2, 0.3, 0.1, 0.01) : { state: 'never_connected', handshake: null, down: 0, up: 0, day: 0 }]]
    : HOUSE
  return {
    state: {
      devices: house.map(([d]) => d),
      exits: [exit('ams', 'Amsterdam'), exit('lon', 'London')],
      apps: { possible: false, on: false, host_name: 'attic-server' },
    },
    live: {
      at: NOW,
      faults: [],
      devices: Object.fromEntries(house.map(([d, l]) => [(d as { id: string }).id, l])),
      exits: { ams: { state: 'open', since: NOW - 20 }, lon: { state: 'off' } },
      arrived: { wg0: NOW - 1 },
      check: null,
    },
    server: { hide_forestvpn: true, installed: NOW - 46 * DAY },
  }
}

/** Another program holds the port: the one broken step, with its repair. */
export const BROKEN = {
  live: {
    faults: [{ step: 'listen', code: 'port_taken', since: NOW - 12 * 60, values: { name: 'openvpn' } }],
    check: {
      at: NOW - 6,
      passive: false,
      running: false,
      steps: [
        { step: 'engine', result: 'fine' },
        { step: 'port', result: 'broken', code: 'port_taken', values: { name: 'openvpn' } },
        { step: 'forwarding', result: 'not_reached' },
        { step: 'other_firewalls', result: 'not_reached' },
        { step: 'nat', result: 'not_reached' },
        { step: 'exit', exit: 'direct', result: 'not_reached' },
        { step: 'dns', result: 'not_reached' },
        { step: 'large_packets', result: 'not_reached' },
      ],
    },
  },
}
