// The routes of the made-up server, with no socket: fake-api.ts serves them to the tests and the
// pictures, and the demo (ui/demo) answers from them inside the browser. No import may stand here.

/** Status, body, extra headers, and whether what moves has to be sent again. */
export type Answer = [status: number, body: unknown, headers?: Record<string, string>, changed?: boolean]

const FILE = '[Interface]\nPrivateKey = <private key>\nAddress = 10.86.12.4/32\nDNS = 10.86.12.1\n\n[Peer]\nPublicKey = Zbz9BRbxGOb8xvpXqQJIJIwgXKuYNlKELSsHyHG3LF8=\nEndpoint = vpn.example.net:51820\nAllowedIPs = 0.0.0.0/0, ::/0\n'
// As the server has it: a login of a browser that is logged in ends the session it had.
let logins = 0
const session = () => ({ session: `session-${++logins}`, until: 1900000000 })
export const lastSession = () => `session-${logins}`
export const forgetLogins = () => {
  logins = 0
}

export function answer(world: any, method: string, path: string, body: Record<string, unknown>): Answer {
  const written = (object: object = {}) => ({ revision: world.state.revision, confirm: null, faults: [], ...object })
  if (path === '/login') return [200, session(), { 'Set-Cookie': 'page=1; HttpOnly; SameSite=Strict; Path=/' }]
  if (path === '/links/welcome') return [200, session(), { 'Set-Cookie': 'page=1; HttpOnly; SameSite=Strict; Path=/' }]
  if (path === '/links/open') return [200, body.code === 'welcome' ? { kind: 'welcome', until: 1900000000 } : { kind: 'device', name: 'Rosa phone', until: 1900000000 }]
  if (path === '/links/use') return [200, { file: { file: FILE }, watch: 'watch' }]
  if (path === '/links/watch') return [200, 'waiting']
  if (method === 'GET') {
    if (path === '/state') return [200, world.state]
    if (path === '/live') return [200, world.live]
    if (path.endsWith('/traffic')) return [200, Array.from({ length: 24 }, (_, i) => ({ at: 1798016400 + i * 3600, down: (i % 7) * 1e7, up: 1e6 }))]
    if (path.endsWith('/file')) return [200, { file: FILE }]
    if (path === '/files') return [200, world.files ?? []]
    if (path.startsWith('/files/')) return [200, (world.files ?? [])[0] ?? { file: 'wg0', ours: false, devices: ['Rosa phone'], unnamed: 1, commands: ['PostUp = /usr/local/bin/up.sh'], edits: [], seen: 'aa' }]
    if (path === '/log') return [200, [{ at: 1798102700, admin: 'rosa', action: 'device_paused', device: 'k7m2q9x4' }]]
    if (path === '/engine')
      return [200, { available: true, downloads: true, publisher: 'ForestVPN', licence: 'You may use this program free of charge.', contacts: ['Your devices only'], version: '0.24.0', installed: world.installed ?? null, size: 4e6, sha256: 'ab'.repeat(32), url: 'https://downloads.example.com/fv.tar.gz' }]
    if (path === '/exits/forestvpn/locations') return [200, [{ id: 'nl', city: 'Rotterdam', country: 'Netherlands', locked: false, min_tier: 'free' }]]
    if (path === '/check/report') return [200, 'report']
    return [404, { code: 'not_found' }]
  }
  if (method === 'POST' && (path === '/devices' || path.endsWith('/replace'))) {
    const id = path === '/devices' ? 'n4w1d000' : path.split('/')[2]!
    const old = world.state.devices.find((d: { id: string }) => d.id === id)
    const device = old ?? { ...world.state.devices[1], id, name: body.name, person: body.person ?? null, site_lan: body.site_lan ?? [], ...(body.link ? { status: 'waiting', link_until: 1798189200 } : {}) }
    if (!old) world.state.devices.push(device)
    world.live.devices[id] = { state: 'never_connected', down: 0, up: 0, day: 0 }
    world.state.revision = world.live.revision = `${Date.now()}`
    return [200, written({ device: { device, new_code_needed: false, ...(body.link ? { link: 'linkcode' } : { file: FILE }) } }), undefined, true]
  }
  if (path === '/logout') return [204, undefined]
  if (path.endsWith('/adopt') && world.behind) {
    Object.assign(world.state, world.behind)
    Object.assign(world, { behind: undefined, files: [] })
    world.state.revision = world.live.revision = `${Date.now()}`
    return [200, written(), undefined, true]
  }
  if (path === '/backup') return [200, 'backup-bytes']
  if (path === '/check') return [200, world.live.check ?? { at: world.live.at, passive: false, running: false, steps: [] }]
  if (path === '/admins') return [200, written({ admin: { name: body.name, link: 'firstlogin' } })]
  if (path === '/tokens') return [200, written({ token: { name: body.name, token: 'wgr_example' } })]
  return [200, written()]
}
