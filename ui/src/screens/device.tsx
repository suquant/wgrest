// "Is it the phone or the server?"

import { useEffect, useState } from 'react'
import { ago, count, day, deviceState, gb, ipv6On, list, mbit } from '../lib/derive.ts'
import type { S } from '../lib/derive.ts'
import { request } from '../lib/http.ts'
import { act, quick, toast } from '../store.ts'
import { go } from '../router.ts'
import { Ask, Button, Check, Copy, Fact, Field, Fold, Radios, State } from '../ui.tsx'
import { Back, ExitDown, Gone, Link, name } from './common.tsx'
import type { Props } from './common.tsx'
import { Remove, Replace, handed, narrowTouch, pause } from './dialogs.tsx'

type Change = 'person' | 'access' | 'exit' | 'dns' | 'address' | 'ends' | 'note' | 'network' | 'replace' | 'remove'

const PRIVATE = /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|f[cd])/i

export const accessWords = (access: S['Access']) =>
  access === 'everything'
    ? ['Everything', 'All its traffic goes through the VPN.']
    : access === 'lan'
      ? ['Local network only', 'It reaches your LAN; its internet stays outside the VPN.']
      : ['Custom', `Only the address ranges you type. ${list(access.custom)}`]

export function Device({ state, live, now, route }: Props) {
  const [open, setOpen] = useState<Change>()
  const id = route.q.get('id')
  const device = state.devices.find((d) => d.id === id)
  if (!device) return <Gone />
  const l = live.devices[device.id]
  const words = deviceState(device, l, now)
  const down = l?.state === 'no_internet' ? l.reason : undefined
  const exit = name(state, live, device.exit)
  const [accessWord, accessText] = accessWords(device.access)
  const dns = device.dns === 'auto' || device.dns === 'server' ? state.server.dns : device.dns
  const resolver = dns === 'server' ? 'This server' : dns.address
  const change = (what: Change) => () => setOpen(what)
  const waiting = device.status === 'waiting'
  const key = device.status === 'waiting' ? undefined : device.public_key
  const relink = () =>
    quick(
      act('POST', `/devices/${device.id}/link`).then((answer) => {
        const made = (answer as { device: { device: S['DeviceDoc']; link?: string } }).device
        handed.made = { device: made.device, link: made.link, where: narrowTouch() ? 'this' : 'next' }
        go(`/devices/add?replace=${device.id}`)
      }),
    )
  return (
    <div className="sheet-col">
      {down === 'exit_no_answer' && (
        <ExitDown state={state} live={live} exit={device.exit} one>
          <Button kind="main" onClick={change('exit')}>
            Choose another exit
          </Button>
          <Link to={`/check?device=${device.id}`}>Run check</Link>
        </ExitDown>
      )}
      <Back to="/devices">All devices</Back>
      <div className="head">
        <div>
          <h1>
            <bdi>{device.name}</bdi>
          </h1>
          <State s={device.status === 'paused' && words.glyph === 'paused' ? { ...words, more: `${words.more}. It cannot connect, also after a restart.` } : words} />
        </div>
        <div className="shrink acts">
          {waiting ? (
            <Button onClick={relink}>Make a new setup link</Button>
          ) : device.status === 'ended' ? (
            <Button kind="main" onClick={change('ends')}>
              Set a new date
            </Button>
          ) : (
            <Button kind={device.status === 'paused' ? 'main' : ''} icon={device.status === 'paused' ? 'resume' : 'paused'} onClick={() => pause(device)}>
              {device.status === 'paused' ? 'Resume' : 'Pause'}
            </Button>
          )}
          <Button icon="replace" onClick={change('replace')}>
            Replace
          </Button>
          {device.status === 'waiting' && device.link_until && <Button onClick={() => quick(act('DELETE', `/devices/${device.id}/link`), 'Link cancelled')}>Cancel link</Button>}
          <Button icon="remove" onClick={change('remove')}>
            Remove
          </Button>
        </div>
      </div>
      {down && down !== 'exit_no_answer' && (
        <div className="acts">
          {down === 'free_used_up' ? (
            <Button kind="main" onClick={change('exit')}>
              Choose another exit
            </Button>
          ) : (
            <Link to={`/check?device=${device.id}`} kind="main">
              Run check
            </Link>
          )}
        </div>
      )}
      <dl className="t5 facts">
        <Fact term="Person" change={change('person')}>
          {device.person ? (
            <a href={`#/devices?person=${encodeURIComponent(device.person)}`}>
              <bdi>{device.person}</bdi>, {count(state.devices.filter((d) => d.person === device.person).length, 'device')}
            </a>
          ) : (
            'Nobody'
          )}
        </Fact>
        <Fact term="Access" change={change('access')}>
          <b>{accessWord}</b>. {accessText}
          {device.access === 'lan' && <LanNote state={state} device={device} />}
        </Fact>
        {device.access !== 'lan' && (
          <Fact term="Exit" change={change('exit')}>
            {exit}
          </Fact>
        )}
        <Fact term="DNS" change={change('dns')}>
          <span className="mono">{resolver}</span>. {device.exit === 'direct' ? "Asked through this server's address." : dns !== 'server' && PRIVATE.test(dns.address) ? 'Asked outside this exit.' : 'Asked through this exit.'}
        </Fact>
        <Fact term="Address" change={change('address')}>
          <span className="mono">{device.address4}</span>
          {ipv6On(state.server) && device.address6 && (
            <>
              {' '}
              and <span className="mono">{device.address6}</span>
            </>
          )}
        </Fact>
        <Fact term="End date" change={change('ends')}>
          {device.ends ? `Ends on ${day(device.ends)}. It then stops working and stays in the list as Ended.` : 'Never ends'}
        </Fact>
        <Fact term="Note" change={change('note')}>
          {device.note || 'None'}
        </Fact>
        {state.networks.length > 1 && <Fact term="Network">{state.networks.find((n) => n.name === device.network)?.title ?? device.network}</Fact>}
        {key && (
          <Fact term="Key">
            <Copy value={key} said="Copy key" />
          </Fact>
        )}
        <Fact term="Handshake">{l?.handshake ? `${ago(now - l.handshake)} ago` : 'Never connected'}</Fact>
        {l?.state === 'online' && (
          <Fact term="Speed now">
            {mbit(l.down)} Mbit/s down, {mbit(l.up)} Mbit/s up
          </Fact>
        )}
        {l?.from && (
          <Fact term="From">
            <span className="mono">{l.from}</span>. Shown while connected, never stored
          </Fact>
        )}
      </dl>
      <Traffic id={device.id} />
      {key && <ServerFile key={key} id={device.id} />}
      {open === 'replace' && <Replace device={device} close={() => setOpen(undefined)} />}
      {open === 'remove' && <Remove device={device} close={() => setOpen(undefined)} then={() => go('/devices')} />}
      {open && open !== 'replace' && open !== 'remove' && <Edit what={open} state={state} live={live} device={device} close={() => setOpen(undefined)} />}
    </div>
  )
}

function LanNote({ state, device }: { state: S['StateDoc']; device: S['DeviceDoc'] }) {
  const network = state.networks.find((n) => n.name === device.network)
  if (network?.lan !== 'routed') return <p className="note">The LAN sees this server's address</p>
  return (
    <p className="note">
      The LAN sees each device's own address. Add this to your main router: {network.address4} goes to {state.server.lan_address}.
    </p>
  )
}

const TITLES: Record<string, string> = { person: 'person', access: 'access', exit: 'exit', dns: 'DNS', address: 'address', ends: 'end date', note: 'note' }

function Edit({ what, state, live, device, close }: { what: string; state: S['StateDoc']; live: S['Live']; device: S['DeviceDoc']; close: () => void }) {
  const start = typeof device.access === 'string' ? device.access : 'custom'
  const [choice, setChoice] = useState(
    what === 'access' ? start : what === 'exit' ? device.exit : typeof device.dns === 'string' ? device.dns : 'address',
  )
  const rescan = what === 'access' || what === 'address'
  const body = (data: FormData) => {
    const text = (key: string) => String(data.get(key) ?? '').trim()
    switch (what) {
      case 'access':
        return { access: choice === 'custom' ? { custom: text('ranges').split(/[\s,]+/).filter(Boolean) } : choice }
      case 'exit':
        return { exit: choice }
      case 'dns':
        return { dns: choice === 'address' ? { address: text('address') } : choice }
      case 'ends':
        return { ends: text('ends') && !data.get('never') ? Math.floor(new Date(`${text('ends')}T23:59:59`).getTime() / 1000) : null }
      case 'address':
        return { address: text('address') }
      case 'person':
        return { person: text('person') || null }
      default:
        return { note: text('note') || null }
    }
  }
  return (
    <Ask
      title={`Change ${TITLES[what]}`}
      yes="Save"
      busy="Saving…"
      close={close}
      submit={async (data) => {
        const answer = await act('PATCH', `/devices/${device.id}`, body(data), device.etag)
        if ((answer as { device?: { new_code_needed?: boolean } }).device?.new_code_needed) toast('The device has to scan a new code after this.')
        else toast('Saved')
      }}
    >
      <p>{rescan ? 'The device has to scan a new code after this.' : 'No new code is needed.'}</p>
      {state.networks.find((n) => n.name === device.network)?.engine === 'fvpnq' && ['access', 'address', 'dns', 'exit'].includes(what) && (
        <p>This device can lose its connection for about 16 seconds.</p>
      )}
      {what === 'person' && <Field label="Person" name="person" defaultValue={device.person ?? ''} />}
      {what === 'note' && <Field label="Note" name="note" defaultValue={device.note ?? ''} />}
      {what === 'address' && <Field label="Address" name="address" mono defaultValue={device.address4 ?? ''} />}
      {what === 'ends' && (
        <>
          <Field label="End date" name="ends" type="date" defaultValue={device.ends ? new Date(device.ends * 1000).toLocaleDateString('sv') : ''} />
          <Check name="never" label="Never ends" />
        </>
      )}
      {what === 'access' && (
        <>
          <Radios
            legend="Access"
            name="access"
            value={choice}
            onChange={setChoice}
            options={[
              ['everything', 'Everything', 'All its traffic goes through the VPN.'],
              ['lan', 'Local network only', 'It reaches your LAN; its internet stays outside the VPN.'],
              ['custom', 'Custom', 'Only the address ranges you type.'],
            ]}
          />
          {choice === 'custom' && <Field label="Address ranges" name="ranges" mono defaultValue={typeof device.access === 'string' ? '' : device.access.custom.join(', ')} />}
        </>
      )}
      {what === 'exit' && (
        <>
          <Radios
            legend="Where its internet traffic leaves"
            name="exit"
            value={choice}
            onChange={setChoice}
            options={[
              ['direct', 'Direct', "Leaves from this server's own address. Always on."],
              ...state.exits.map((e): [string, string, string | undefined] => [e.id, name(state, live, e.id), e.id === 'forestvpn' ? undefined : 'Leaves through the provider of your WireGuard file.']),
            ]}
          />
          {choice !== 'direct' && <p className="note">Whoever runs this exit sees this server's address and where the traffic goes.</p>}
        </>
      )}
      {what === 'dns' && (
        <>
          <Radios
            legend="DNS"
            name="dns"
            value={choice}
            onChange={setChoice}
            options={[
              ['auto', 'Automatic'],
              ['server', "This server's own"],
              ['address', 'An address'],
            ]}
          />
          {choice === 'address' && <Field label="DNS address" name="address" mono defaultValue={typeof device.dns === 'string' ? '' : device.dns.address} />}
        </>
      )}
    </Ask>
  )
}

/** What the server knows of the file: never the private key, which it has not got. */
function ServerFile({ id }: { id: string }) {
  const [file, setFile] = useState<string | null>()
  const load = () =>
    request<S['DeviceFile']>('GET', `/devices/${id}/file?for=wireguard`).then(
      (f) => setFile(f.file.replace('<private key>', () => '(not stored on the server)')),
      () => setFile(null),
    )
  return (
    <Fold title="Show the WireGuard file" onOpen={load}>
      {file === null ? (
        <p>Could not load the file. Nothing was changed.</p>
      ) : (
        file && (
          <pre className="code" tabIndex={0}>
            {file}
          </pre>
        )
      )}
      <p className="note">This is what the server knows of the file. To give the device a new code, use Replace.</p>
    </Fold>
  )
}

/** One bar an hour, zero baseline. */
function Traffic({ id }: { id: string }) {
  const [hours, setHours] = useState<S['Hour'][] | null>()
  useEffect(() => {
    request<S['Hour'][]>('GET', `/devices/${id}/traffic`).then(setHours, () => setHours(null))
  }, [id])
  const total = hours?.reduce((sum, h) => sum + h.down + h.up, 0) ?? 0
  const most = Math.max(1, ...(hours?.map((h) => h.down + h.up) ?? []))
  return (
    <section className="t6 part">
      <h2>Last 24 hours</h2>
      {hours === null ? (
        <p>Could not load the traffic. Nothing was changed.</p>
      ) : total === 0 ? (
        <p className="dim">No traffic in the last 24 hours.</p>
      ) : (
        <figure>
          <svg className="chart" viewBox="0 0 240 72" preserveAspectRatio="none" role="img" aria-label={`Traffic in the last 24 hours, one bar an hour. ${gb(total)} GB in all.`}>
            <path
              d={hours!
                .slice(-24)
                .map((h, i) => {
                  const height = Math.round(((h.down + h.up) / most) * 64)
                  return height ? `M${i * 10 + 1} 72v-${height}h8v${height}z` : ''
                })
                .join('')}
            />
          </svg>
          <figcaption className="note">{gb(total)} GB in 24 hours. Kept in memory only.</figcaption>
        </figure>
      )}
    </section>
  )
}
