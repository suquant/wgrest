// "Does everybody have internet?"

import { useEffect, useRef, useState } from 'react'
import { count, deviceState, gb, matches, mbit, sentence, serverFault } from '../lib/derive.ts'
import { request } from '../lib/http.ts'
import type { S } from '../lib/derive.ts'
import { act, quick } from '../store.ts'
import { swap } from '../router.ts'
import { Ask, Banner, Button, Copy, Icon, Nil, State } from '../ui.tsx'
import { ExitDown, Head, Link, name, rows } from './common.tsx'
import type { Props } from './common.tsx'
import { AddNetwork } from './networks.tsx'
import { Remove, Rename, Replace, pause } from './dialogs.tsx'

type Row = ReturnType<typeof rows>[number]
const stored = (key: string) => localStorage.getItem(key) === '1'

const short = (key: string) => `${key.slice(0, 4)}…${key.slice(-4)}`

export function Devices({ state, live, now, route }: Props) {
  const q = route.q.get('q') ?? ''
  const person = route.q.get('person')
  const show = route.q.get('show')
  const [deep, setDeep] = useState(stored('addresses'))
  const [menu, setMenu] = useState<Row>()
  const from = useRef<HTMLButtonElement>(null)
  const [open, setOpen] = useState<[string, Row | null]>()
  const [found, setFound] = useState<S['FoundDoc'][]>()
  const [network, setNetwork] = useState(false)
  const empty = state.devices.length === 0
  useEffect(() => {
    if (empty) request<S['FoundDoc'][]>('GET', '/files').then(setFound, () => setFound([]))
  }, [empty])

  const all = rows(state, live)
  const online = all.filter((r) => r.state === 'online').length
  const broken = all.filter((r) => r.state === 'no_internet').length
  const two = state.networks.length > 1
  const old = new Set(live.old_address)
  const shown = all.filter(
    (r) =>
      (!person || r.person === person) &&
      (show !== 'no-internet' || r.state === 'no_internet') &&
      (show !== 'old-address' || old.has(r.device.id)) &&
      (!q || matches(`${r.name} ${r.person ?? ''} ${r.device.address4 ?? ''} ${r.device.address6 ?? ''} ${deviceState(r.device, r.live, now).word}`, q)),
  )
  const paused = shown.length > 0 && shown.every((r) => r.state === 'paused')
  const with_ = (key: string, value: string) => {
    const next = new URLSearchParams(route.q)
    if (value) next.set(key, value)
    else next.delete(key)
    swap(`/devices?${next}`)
  }

  if (empty) {
    const own = state.server.openwrt || /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/.test(state.server.lan_address ?? '')
    // Without a network no device can be added: the way on is a file that can be taken over, or a new network.
    const none = state.networks.length === 0
    const others = (found ?? []).filter((f) => !f.ours)
    const files = none ? others.filter((f) => !f.broken) : others.filter((f) => !f.broken).slice(0, 1)
    const broken = others.filter((f) => f.broken)
    const look = (f: S['FoundDoc'], kind: string) => (
      <a className={kind} href={`#/settings/networks/view?file=${f.file}`}>
        Look at it
      </a>
    )
    const has = (f: S['FoundDoc']) => (
      <>
        This server already has a WireGuard file: <span className="mono">{f.file}.conf</span>, {count(f.devices.length + f.unnamed, 'device')}.
      </>
    )
    const faults = broken.map((f) => (
      <p key={f.file}>
        This server has a WireGuard file that cannot be taken over. {sentence(f.broken!.code, { line: f.broken!.line, file: `${f.file}.conf` })} {look(f, 'tap')}
      </p>
    ))
    return (
      <>
      <Head title="Devices" />
      <div className="gap" />
      <div className="empty">
        <h2>No devices yet.</h2>
        {!(none && files.length) && (
          <p>
            Your devices will appear from <span className="mono">{state.server.leaves_from ?? state.server.address}</span>.{' '}
            {own ? "This is your own line's address." : 'This is a data-centre address in the country where you rent the server. Some banks and streaming sites refuse such addresses.'}
          </p>
        )}
        {!none && (
          <>
            <Link to="/devices/add" kind="main" icon="plus">
              Add device
            </Link>
            {files.map((f) => (
              <p key={f.file}>
                {has(f)} {look(f, 'tap')}
              </p>
            ))}
          </>
        )}
        {none &&
          found &&
          (files.length ? (
            <>
              {files.map((f, i) => (
                <div key={f.file}>
                  <p>{has(f)}</p>
                  {look(f, i ? 'btn' : 'btn main')}
                </div>
              ))}
              <p>
                <button className="linkbtn" type="button" onClick={() => setNetwork(true)}>
                  Add network
                </button>
              </p>
            </>
          ) : (
            <Button kind="main" icon="plus" onClick={() => setNetwork(true)}>
              Add network
            </Button>
          ))}
        {faults}
        {network && <AddNetwork close={() => setNetwork(false)} />}
      </div>
      </>
    )
  }

  const address = state.server.address
  const endpoint = `${address?.includes(':') ? `[${address}]` : address}:${state.networks[0]?.port}`
  return (
    <>
      {old.size > 0 && (
        <Banner
          s="warn"
          title={`${count(old.size, 'device still uses', 'devices still use')} the old address`}
          acts={
            <a className="btn" href="#/devices?show=old-address">
              Show them
            </a>
          }
        >
          <p>In the WireGuard app, edit the tunnel and set Endpoint to:</p>
          <Copy value={endpoint} said="Copy the new address" />
          <Copy value={`Open the WireGuard app, tap the VPN, tap Edit, and change Endpoint to ${endpoint}. Then save.`} label="Copy as a message" />
        </Banner>
      )}
      {[...new Set(all.filter((r) => r.live?.state === 'no_internet' && r.live.reason === 'exit_no_answer').map((r) => r.device.exit))].map((exit) => (
        <ExitDown key={exit} state={state} live={live} exit={exit}>
          <Link to="/check">Run check</Link>
          <Link to={`/exits/view?id=${exit}&change=move`}>Choose another exit</Link>
        </ExitDown>
      ))}
      {person ? (
        <a className="back" href="#/devices">
          All devices
        </a>
      ) : (
        <Backup online={online} />
      )}
      <Head
        title={person ? <bdi>{person}</bdi> : 'Devices'}
        under={
          person ? (
            `${count(shown.length, 'device')}${paused ? ', all paused' : ''}`
          ) : (
            <>
              {online} of {all.length} online, sorted by person
              {broken > 0 && (
                <>
                  ,{' '}
                  <a className="tap" href="#/devices?show=no-internet">
                    {broken} without internet
                  </a>
                </>
              )}
            </>
          )
        }
      >
        <div className="keep acts">
          {person ? (
            <>
              <Button icon={paused ? 'resume' : 'paused'} onClick={() => quick(act('POST', `/people/${encodeURIComponent(person)}/${paused ? 'resume' : 'pause'}`), `${person}: all ${paused ? 'resumed' : 'paused'}`)}>
                {paused ? 'Resume all' : 'Pause all'}
              </Button>
              <Button icon="remove" onClick={() => setOpen(['person', null])}>
                Remove all
              </Button>
            </>
          ) : (
            <Link to="/devices/add" kind={serverFault(live.faults) ? '' : 'main'} icon="plus">
              Add device
            </Link>
          )}
        </div>
      </Head>
      {show === 'no-internet' && (
        <p>
          {shown.length} of {all.length} shown, the ones without internet.{' '}
          <a className="tap" href="#/devices">
            Show all devices
          </a>
        </p>
      )}
      {show === 'old-address' && (
        <a className="back" href="#/devices">
          All devices
        </a>
      )}
      {!person && <div className="tools">
        <div className="search" role="search">
          <Icon id="search" />
          <input className="input" type="search" aria-label="Find a device or person" placeholder="Device or person" autoComplete="off" value={q} onChange={(e) => with_('q', e.target.value)} />
        </div>
        <Button aria-pressed={deep} onClick={() => (localStorage.setItem('addresses', deep ? '0' : '1'), setDeep(!deep))}>
          Addresses
        </Button>
      </div>}
      {shown.length === 0 ? (
        <div className="empty">
          <h2>{q ? `No device matches “${q}”` : show === 'no-internet' ? 'Every device has internet.' : show === 'old-address' ? 'No device uses the old address.' : 'No devices here.'}</h2>
          {q && <p>Search looks at names, people, addresses and states.</p>}
          <Button onClick={() => swap('/devices')}>{q ? 'Clear search' : 'All devices'}</Button>
        </div>
      ) : (
        // The roles are kept: the phone layout changes `display`.
        <table className="list menus" role="table">
          <caption className="sr">Devices. The ones without internet come first, then by person and name.</caption>
          <thead role="rowgroup">
            <tr role="row">
              {['Device', 'State', 'Exit', ...(two ? ['Network'] : [])].map((h) => (
                <th role="columnheader" scope="col" key={h}>
                  {h}
                </th>
              ))}
              <th role="columnheader" scope="col" className="num wide">
                Down, Mbit/s
              </th>
              <th role="columnheader" scope="col" className="num wide">
                Up, Mbit/s
              </th>
              <th role="columnheader" scope="col" className="num">
                24 h, GB
              </th>
              <th role="columnheader" scope="col" className="tail">
                <span className="sr">Actions</span>
              </th>
            </tr>
          </thead>
          <tbody role="rowgroup">
            {shown.map((row) => {
              const { device, live: l } = row
              const words = deviceState(device, l, now)
              const num = (value: number | undefined, text: (n: number) => string, unit: string, wide = ' wide') => (
                <td role="cell" className={`num${wide}${value ? '' : ' nil'}`} data-u={value ? unit : undefined}>
                  {value ? text(value) : <Nil />}
                </td>
              )
              const label = `Actions for ${device.name}${device.person ? `, ${device.person}` : ''}`
              return (
                <tr role="row" key={device.id}>
                  <th role="rowheader" scope="row">
                    <a href={`#/devices/view?id=${device.id}`}>
                      <bdi>{device.name}</bdi>
                    </a>{' '}
                    {device.person && (
                      <span className="who">
                        <bdi>{device.person}</bdi>
                      </span>
                    )}
                    {device.site_lan.length > 0 && <span className="pill">Site</span>}
                    {deep && <span className="deep mono">{device.address4}</span>}
                  </th>
                  <td role="cell" className="full">
                    <State s={words}>
                      {old.has(device.id) && <span className="more">. Needs the new address</span>}
                      {deep && (
                        <span className="deep">
                          {device.status === 'waiting' ? (
                            'key not made yet'
                          ) : (
                            <>
                              key <span className="mono">{short(device.public_key)}</span>
                            </>
                          )}
                        </span>
                      )}
                    </State>
                  </td>
                  <td role="cell">{device.access === 'lan' ? 'Local network only' : name(state, live, device.exit)}</td>
                  {two && <td role="cell">{state.networks.find((n) => n.name === device.network)?.title ?? device.network}</td>}
                  {num(l?.down, mbit, ' Mbit/s down')}
                  {num(l?.up, mbit, ' Mbit/s up')}
                  {num(l?.day, gb, ' GB in 24 h', '')}
                  <td role="cell" className="tail">
                    <Button kind="bare" popoverTarget="menu" aria-label={label} onClick={(e) => ((from.current = e.currentTarget), setMenu(row), place(e.currentTarget))}>
                      <Icon id="more" />
                    </Button>
                  </td>
                </tr>
              )
            })}
          </tbody>
        </table>
      )}
      <p className="sr" role="status">
        {q ? count(shown.length, 'device') : ''}
      </p>
      <div className="menu" id="menu" popover="auto">
        {menu && (
          <>
            <p>
              <bdi>{menu.name}</bdi>
            </p>
            {menu.device.status !== 'ended' && (
              <button type="button" popoverTarget="menu" popoverTargetAction="hide" onClick={() => pause(menu.device)}>
                <Icon id={menu.device.status === 'paused' ? 'resume' : 'paused'} />
                {menu.device.status === 'paused' ? 'Resume' : 'Pause'}
              </button>
            )}
            {(['Replace', 'Rename', 'Remove'] as const).map((what) => (
              <button
                key={what}
                type="button"
                className={what === 'Remove' ? 'bad' : undefined}
                popoverTarget="menu"
                popoverTargetAction="hide"
                // The dialog gives the focus back to what had it: the row's button, not an item of a closed menu.
                onClick={() => (from.current?.focus(), setOpen([what, menu]))}
              >
                <Icon id={{ Replace: 'replace', Rename: 'edit', Remove: 'remove' }[what]} />
                {what}
              </button>
            ))}
          </>
        )}
      </div>
      {open?.[0] === 'Replace' && <Replace device={open[1]!.device} close={() => setOpen(undefined)} />}
      {open?.[0] === 'Rename' && <Rename device={open[1]!.device} close={() => setOpen(undefined)} />}
      {open?.[0] === 'Remove' && <Remove device={open[1]!.device} close={() => setOpen(undefined)} />}
      {open?.[0] === 'person' && person && (
        <Ask title={`Remove all of ${person}?`} yes="Remove all" no="Keep them" danger close={() => setOpen(undefined)} submit={() => act('DELETE', `/people/${encodeURIComponent(person)}`)}>
          <p>{count(shown.length, 'key stops', 'keys stop')} working at once and the settings are deleted. Older backups still contain them.</p>
        </Ask>
      )}
    </>
  )
}

/** Puts the menu beside its button; on a phone the stylesheet has it from below. */
function place(button: HTMLElement) {
  const at = button.getBoundingClientRect()
  const menu = document.getElementById('menu')!
  if (matchMedia('(max-width: 719px)').matches) return
  menu.style.top = `${Math.min(at.bottom + 4, innerHeight - 200)}px`
  menu.style.left = `${Math.max(8, document.dir === 'rtl' ? at.left : at.right - 232)}px`
}

/** Once, after the first device is online. */
function Backup({ online }: { online: number }) {
  const [asked, setAsked] = useState(stored('backup-asked'))
  if (asked || online === 0) return null
  const done = () => (localStorage.setItem('backup-asked', '1'), setAsked(true))
  return (
    <Banner
      title="Save a backup?"
      acts={
        <>
          <a className="btn" href="#/settings/backup" onClick={done}>
            Save a backup
          </a>
          <Button onClick={done}>Not now</Button>
        </>
      }
    >
      <p>One file is enough to move everything to another server.</p>
    </Banner>
  )
}
