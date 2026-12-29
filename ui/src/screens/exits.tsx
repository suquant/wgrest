// "Where does the traffic leave?"

import { useEffect, useState } from 'react'
import type { ReactNode } from 'react'
import { appWords, clock, count, exitState, ipv6On, list, refusedPlace, sentence } from '../lib/derive.ts'
import type { S, Values } from '../lib/derive.ts'
import { request } from '../lib/http.ts'
import { act, quick, toast } from '../store.ts'
import { go } from '../router.ts'
import { Ask, Banner, Button, Dialog, Fact, Field, Radios, State } from '../ui.tsx'
import type { Wrong } from '../ui.tsx'
import { Back, Gone, Head, HostOff, Link, name } from './common.tsx'
import type { Props } from './common.tsx'
import { Account, AppSheet, BLOCK, DevicePicks, ExitSheet, FREE, PREMIUM, directOption, pause15 } from './forestvpn.tsx'

const SEES = "Whoever runs this exit sees this server's address and where the traffic goes."
const ABOUT_DIRECT = "Leaves from this server's own address. Always on."
const ABOUT_FILE = 'Leaves through the provider of your WireGuard file.'
const PRICE = 'https://fvpn.net/pricing/?utm_source=wgrest'

const users = (state: S['StateDoc'], id: string) => state.devices.filter((d) => d.exit === id)
const usedBy = (n: number) => (n ? count(n, 'device') : 'No devices')

export function Exits({ state, live, now, route }: Props) {
  const [open, setOpen] = useState<'file' | 'free' | 'premium' | 'link' | null>(null)
  useEffect(() => {
    if (route.q.has('app')) document.getElementById('app')?.scrollIntoView()
  }, [route])
  if (state.server.host.exits_and_engines_off) return <HostOff />
  const forest = state.exits.find((e) => e.id === 'forestvpn')
  const linked = !!live.forestvpn?.linked
  const tier = live.forestvpn?.tier === 'premium' ? 'premium' : 'free'
  const hidden = state.server.hide_forestvpn && !forest
  const openwrt = state.server.openwrt
  const usedUp = live.exits.forestvpn?.state === 'used_up' ? live.exits.forestvpn : undefined

  const row = (id: string, label: ReactNode, about: ReactNode, words: ReturnType<typeof exitState> | null, button: ReactNode, used: number) => (
    <tr role="row" key={id}>
      <th role="rowheader" scope="row">
        <span className="name">{label}</span>
        <span className="deep">{about}</span>
      </th>
      <td role="cell" className="full">
        <div className="turn">
          {words && <State s={words} />}
          {button}
        </div>
      </td>
      <td role="cell">{usedBy(used)}</td>
    </tr>
  )
  const newPill = (id: string) => state.server.new_device_exit === id && <span className="pill">For new devices</span>
  const forestRow = (plan: 'free' | 'premium') => {
    const on = !!forest && (linked ? true : plan === 'free')
    const title = `ForestVPN ${plan === 'free' ? 'Free' : 'Premium'}`
    const needsAccount = plan === 'premium' && !linked && !!forest
    const button = on ? null : needsAccount ? (
      <Button onClick={() => setOpen('link')}>Link an account</Button>
    ) : (
      <Button aria-label={`Turn on ${title}`} onClick={() => setOpen(plan)}>
        Turn on
      </Button>
    )
    return row(
      plan,
      <>
        {on ? <a href={`#/exits/view?id=forestvpn`}>{title}</a> : title} {on && newPill('forestvpn')}
      </>,
      <>
        {plan === 'free' ? FREE : PREMIUM}
        {plan === 'premium' && (
          <>
            {' '}
            <a href={PRICE} rel="noreferrer" target="_blank">
              See the price
            </a>
            . This link tells ForestVPN you came from wgrest.
          </>
        )}
      </>,
      on ? exitState(live.exits.forestvpn, now) : needsAccount ? { glyph: 'off', word: 'Needs an account', more: '' } : { glyph: 'off', word: 'Off', more: '' },
      button,
      on ? users(state, 'forestvpn').length : 0,
    )
  }
  const down = live.faults.some((f) => f.code === 'server_offline')
  return (
    <>
      {down && <Banner s="bad" title="This server has no internet">Its own line is down. No exit can work until it is back.</Banner>}
      {usedUp && (
        <Banner
          s="bad"
          title={`${sentence('free_used_up', { until: usedUp.until ?? '–' }).replace(/\.$/, '')}. ${count(users(state, 'forestvpn').length, 'device has', 'devices have')} no internet.`}
          acts={
            <>
              <Button onClick={() => quick(moveAll(state, 'forestvpn', 'direct'), 'Moved to Direct')}>Use Direct</Button>
              <Link to="/exits/view?id=forestvpn&change=move">Choose another exit</Link>
              <Button onClick={() => toast('Waiting. The devices stay blocked until then.')}>Wait</Button>
            </>
          }
        >
          <p>Premium has no daily limit.</p>
        </Banner>
      )}
      <Head title="Exits" under="Where the traffic of your devices leaves.">
        {!openwrt && (
          <Button kind="main" icon="plus" onClick={() => setOpen('file')}>
            Add WireGuard file
          </Button>
        )}
      </Head>
      <div className="gap" />
      <table className="list exits" role="table">
        <caption className="sr">Exits</caption>
        <thead role="rowgroup">
          <tr role="row">
            <th role="columnheader" scope="col">
              Exit
            </th>
            <th role="columnheader" scope="col">
              State
            </th>
            <th role="columnheader" scope="col">
              Used by
            </th>
          </tr>
        </thead>
        <tbody role="rowgroup">
          {row(
            'direct',
            <>
              <a href="#/exits/view?id=direct">Direct</a> {newPill('direct')}
            </>,
            ABOUT_DIRECT,
            { glyph: down ? 'bad' : 'ok', word: down ? 'No answer' : 'Open', more: '' },
            null,
            users(state, 'direct').length,
          )}
          {state.exits
            .filter((e) => e.id !== 'forestvpn')
            .map((e) =>
              row(
                e.id,
                <>
                  <a href={`#/exits/view?id=${e.id}`}>{e.name}</a> {newPill(e.id)}
                </>,
                ABOUT_FILE,
                exitState(live.exits[e.id], now),
                null,
                users(state, e.id).length,
              ),
            )}
          {/* Hidden: only what is on stays, or nobody could turn it off. */}
          {!hidden && !openwrt && (linked ? forestRow(tier) : state.server.hide_forestvpn ? forestRow('free') : [forestRow('free'), forestRow('premium')])}
        </tbody>
      </table>
      {(!hidden || state.exits.length > 0) && <p className="note under">Whoever runs an exit sees this server's address and where the traffic goes.</p>}
      {openwrt && <p className="note under">ForestVPN and exits from a WireGuard file are not available on this router yet.</p>}
      <AppSection state={state} live={live} now={now} />
      {open === 'file' && <AddFile state={state} close={() => setOpen(null)} />}
      {(open === 'free' || open === 'premium') && <ExitSheet state={state} live={live} tier={open} close={() => setOpen(null)} />}
      {open === 'link' && (
        <Dialog title="Link an account" close={() => setOpen(null)}>
          <Account live={live} />
          <div className="acts">
            <Button onClick={() => setOpen(null)}>Close</Button>
          </div>
        </Dialog>
      )}
    </>
  )
}

export const moveAll = async (state: S['StateDoc'], from: string, exit: string) => {
  for (const d of users(state, from)) await act('PATCH', `/devices/${d.id}`, { exit }, d.etag)
}

/** All devices of one exit to another. */
function Move({ state, live, from, close }: { state: S['StateDoc']; live: S['Live']; from: string; close: () => void }) {
  const [to, setTo] = useState('direct')
  const n = users(state, from).length
  const others = state.exits.filter((e) => e.id !== from)
  return (
    <Ask title="Choose another exit" yes={`Move ${count(n, 'device')}`} busy="Moving…" close={close} submit={() => moveAll(state, from, to)}>
      <p>
        For the {count(n, 'device')} on {name(state, live, from)}.
      </p>
      <Radios
        legend="Exit"
        name="exit"
        value={to}
        onChange={setTo}
        options={[['direct', 'Direct', "This server's own address."], ...others.map((e): [string, string, string] => [e.id, name(state, live, e.id), `${exitState(live.exits[e.id]).word}.`])]}
      />
      {to !== 'direct' && (
        <p className="note">
          Whoever runs {name(state, live, to)} sees this server's address and where the traffic goes.
        </p>
      )}
    </Ask>
  )
}

function AppSection({ state, live, now }: { state: S['StateDoc']; live: S['Live']; now: number }) {
  const [open, setOpen] = useState<'sheet' | 'off' | 'unlink' | null>(null)
  const on = state.apps.on
  if (state.server.hide_forestvpn && !on) return null
  const possible = state.apps.possible
  const apps = live.apps
  const words = on && apps ? appWords(apps) : undefined
  const host = state.apps.host_name
  const using = apps?.using ?? 0
  return (
    <section className="part stack" id="app">
      <h2>
        ForestVPN app
      </h2>
      <p className="intro">Phones and computers on your ForestVPN account can use this server from that app and leave from its own address.</p>
      <div className="panel stack">
        {!possible && !on ? (
          <>
            <State s={{ glyph: 'off', word: 'Not available for this machine yet', more: '' }} />
            {state.server.openwrt && <p>ForestVPN is not available on this router yet.</p>}
          </>
        ) : !on ? (
          <>
            <State s={{ glyph: 'off', word: 'Off', more: '' }} />
            <p>Can also reach this server where WireGuard is blocked or no port is open. Needs a free account.</p>
            <div className="acts">
              <Button onClick={() => setOpen('sheet')}>Turn on</Button>
            </div>
          </>
        ) : (
          <>
            <State s={words ? { glyph: words.glyph, word: words.head, more: '' } : { glyph: 'never', word: 'Connecting to ForestVPN', more: '' }} />
            {words?.text && <p>{words.text}</p>}
            <div className="acts">
              {apps?.state === 'on' && <Link to="/devices/add?with=app">Show the steps</Link>}
              {apps?.state === 'unlinked' && <Button onClick={() => setOpen('sheet')}>Link again</Button>}
              <Button onClick={() => setOpen('off')}>Turn off</Button>
            </div>
          </>
        )}
      </div>
      {(on || live.forestvpn?.linked) && (
        <dl className="facts">
          {on && (
            <>
              <Fact term="Name in the app">
                <bdi>{host}</bdi>. This server's host name. Rename it in the app.
              </Fact>
              <Fact term="Leaves from">
                <span className="mono">{state.server.leaves_from}</span>
              </Fact>
            </>
          )}
          {live.forestvpn?.linked && (
            <Fact term="Account" label="Unlink" change={() => setOpen('unlink')}>
              Linked
            </Fact>
          )}
          {on && <Fact term="Who may use it">Decided in the app.</Fact>}
        </dl>
      )}
      {open === 'sheet' && <AppSheet state={state} live={live} close={() => setOpen(null)} />}
      {open === 'off' && (
        <Ask title="Turn this off?" yes="Turn off" no="Keep it on" danger close={() => setOpen(null)} submit={async () => {
          await act('DELETE', '/exits/forestvpn/apps')
          toast('Turned off')
        }}>
          <p>
            {using > 0 && `${count(using, 'device uses', 'devices use')} this server from the app now. `}
            The app moves them to another exit of the account, or blocks their internet until another location is chosen there. WireGuard devices keep working. The server stays linked. {pause15(state)}
          </p>
        </Ask>
      )}
      {open === 'unlink' && <Unlink state={state} close={() => setOpen(null)} />}
    </section>
  )
}

function Unlink({ state, close }: { state: S['StateDoc']; close: () => void }) {
  const n = users(state, 'forestvpn').length
  return (
    <Ask title="Unlink ForestVPN?" yes="Unlink" no="Stay linked" danger close={close} submit={() => act('DELETE', '/exits/forestvpn/link')}>
      <p>
        {n > 0 && `${count(n, 'device uses', 'devices use')} Premium. They move to Direct and leave from this server's address. `}
        {state.apps.on && 'ForestVPN apps can no longer use this server.'}
      </p>
    </Ask>
  )
}

function AddFile({ state, close }: { state: S['StateDoc']; close: () => void }) {
  const [when, setWhen] = useState('block')
  const [pasted, setPasted] = useState('')
  return (
    <Ask
      sheet
      title="Add WireGuard file"
      yes="Add exit"
      busy="Saving…"
      close={close}
      submit={async (data) => {
        const file = data.get('file') as File | null
        const text = pasted.trim() ? pasted : file?.size ? await file.text() : ''
        if (!text) throw { code: 'exit_file_invalid', field: 'file', text: 'Choose a file or paste it.' } satisfies Wrong
        const answer = await act('POST', '/exits', { name: String(data.get('name')).trim(), file: text, when_down: when, devices: data.getAll('devices') })
        const notes = (answer as { exit?: { notes: S['Problem'][] } }).exit?.notes ?? []
        toast(notes.length ? notes.map((n) => sentence(n.code, n.values as Values)).join(' ') : 'Exit saved')
      }}
    >
      <p>{SEES}</p>
      {!pasted && <Field label="Choose a file" name="file" type="file" />}
      <Field label="Paste it" name="paste" area mono value={pasted} onChange={(e) => setPasted(e.target.value)} />
      <Field label="Name" name="name" />
      <DevicePicks state={state} />
      <Radios legend="When it stops" name="when" value={when} onChange={setWhen} options={[BLOCK, directOption(state.server.leaves_from ?? '')]} />
    </Ask>
  )
}

export function Exit({ state, live, now, route }: Props) {
  const id = route.q.get('id') ?? ''
  const [open, setOpen] = useState<'devices' | 'stops' | 'remove' | 'place' | 'unlink' | 'move' | null>(route.q.get('change') === 'move' ? 'move' : null)
  const exit = state.exits.find((e) => e.id === id)
  if (state.server.host.exits_and_engines_off) return <HostOff />
  if (!exit && id !== 'direct') return <Gone exit />
  const used = users(state, id)
  const label = name(state, live, id)
  const forest = id === 'forestvpn'
  const l = live.exits[id]
  const premium = live.forestvpn?.tier === 'premium'
  const locked = forest && state.server.openwrt
  const refused = forest ? live.forestvpn?.refused_change : undefined
  const places = usePlaces(!!refused)
  const refusedName = refused && (refused.location === 'smart' ? 'the nearest place' : (places?.find((p) => p.id === refused.location)?.city ?? refused.location))
  const devices = used.length ? `${used.length}: ${list(used.map((d) => d.name))}` : 'No devices'
  return (
    <>
      <Back to="/exits">Exits</Back>
      <h1>{label}</h1>
      <div className="gap" />
      {l && <State s={exitState(l, now)} />}
      {l?.state === 'refused' && l.until && <p>ForestVPN refused the connection. Trying again at {clock(l.until)}.</p>}
      <div className="gap" />
      <dl className="facts">
        <Fact term="About">
          {id === 'direct' ? ABOUT_DIRECT : forest ? (premium ? PREMIUM : FREE) : ABOUT_FILE}
          {locked && ' ForestVPN is not available on this router yet.'}
        </Fact>
        <Fact term="Devices" change={id !== 'direct' && !locked ? () => setOpen('devices') : undefined}>
          {devices}
        </Fact>
        {forest && (
          <Fact term="Location" change={locked ? undefined : () => setOpen('place')}>
            {/* A refused place is in the file, and not in use. */}
            {live.forestvpn?.city ?? (refused ? '–' : (exit?.location ?? '–'))}
            {refused && <p>{refusedPlace(refused, refusedName!, live.forestvpn?.city, !premium, now, l?.state === 'open' || l?.state === 'off')}</p>}
          </Fact>
        )}
        {exit && (
          <Fact term="When it stops" change={locked ? undefined : () => setOpen('stops')}>
            {exit.when_down === 'block' ? `Block. ${BLOCK[2]}` : `Use this server's address. ${directOption(state.server.leaves_from ?? '')[2]}`}
          </Fact>
        )}
        {!(forest && !premium) && (
          <Fact
            term="New devices"
            label="Change"
            change={state.server.new_device_exit === id ? undefined : () => quick(act('PATCH', '/settings', { new_device_exit: id }, state.server.etag), 'Saved')}
          >
            {state.server.new_device_exit === id ? 'Start here' : `Start on ${name(state, live, state.server.new_device_exit)}`}
          </Fact>
        )}
        {forest && !premium && <Fact term="New devices">Not available for new devices: it runs out every day.</Fact>}
        {forest && live.forestvpn?.linked && (
          <Fact term="Account" label="Unlink" change={() => setOpen('unlink')}>
            Linked
          </Fact>
        )}
      </dl>
      {(!ipv6On(state.server) || (exit && !exit.ipv6)) && <p className="note under">Devices use IPv4 only here. Their own IPv6 does not go beside the VPN.</p>}
      {id !== 'direct' && <p className="note under">{SEES}</p>}
      {exit && !locked && (
        <>
          <div className="gap" />
          <Button icon="remove" onClick={() => setOpen('remove')}>
            Remove exit
          </Button>
        </>
      )}
      {open === 'devices' && exit && (
        <Ask title={`Devices on ${label}`} yes="Save" busy="Saving…" close={() => setOpen(null)} submit={(data) => act('PATCH', `/exits/${id}`, { devices: data.getAll('devices') }, exit.etag)}>
          <DevicePicks state={state} chosen={used.map((d) => d.id)} />
        </Ask>
      )}
      {open === 'move' && used.length > 0 && <Move state={state} live={live} from={id} close={() => setOpen(null)} />}
      {open === 'stops' && exit && <Stops exit={exit} leaves={state.server.leaves_from ?? ''} close={() => setOpen(null)} />}
      {open === 'place' && exit && <Place exit={exit} again={premium ? undefined : refused?.location} close={() => setOpen(null)} />}
      {open === 'unlink' && <Unlink state={state} close={() => setOpen(null)} />}
      {open === 'remove' && (
        <Ask
          title={`Remove ${label}?`}
          yes="Remove"
          no="Keep exit"
          danger
          close={() => setOpen(null)}
          submit={async () => {
            await act('DELETE', `/exits/${id}`)
            toast(`${label} removed`)
            go('/exits')
          }}
        >
          <p>
            {used.length > 0 && `${count(used.length, 'device uses', 'devices use')} it. `}
            {used.length > 0 && "They move to Direct and leave from this server's address."}
          </p>
        </Ask>
      )}
    </>
  )
}

function Stops({ exit, leaves, close }: { exit: S['ExitDoc']; leaves: string; close: () => void }) {
  const [when, setWhen] = useState<string>(exit.when_down)
  return (
    <Ask title="When it stops" yes="Save" busy="Saving…" close={close} submit={() => act('PATCH', `/exits/${exit.id}`, { when_down: when }, exit.etag)}>
      <Radios legend="When it stops" name="when" value={when} onChange={setWhen} options={[BLOCK, directOption(leaves)]} />
    </Ask>
  )
}

function usePlaces(wanted: boolean) {
  const [places, setPlaces] = useState<S['LocationDoc'][]>()
  useEffect(() => {
    if (wanted) request<S['LocationDoc'][]>('GET', '/exits/forestvpn/locations').then(setPlaces, () => setPlaces([]))
  }, [wanted])
  return places
}

/** `again`: a place that was refused on Free. The server sees no change in choosing it anew, so the page asks for the word itself. */
function Place({ exit, again, close }: { exit: S['ExitDoc']; again?: string; close: () => void }) {
  const places = usePlaces(true)
  const [choice, setChoice] = useState(exit.location ?? 'smart')
  const [spend, setSpend] = useState(false)
  return (
    <Ask
      title="Location"
      yes={spend ? 'Go on' : 'Save'}
      no="Not now"
      busy="Saving…"
      close={close}
      submit={async () => {
        if (choice === again && !spend) {
          setSpend(true)
          throw { code: 'free_connection_cost', text: sentence('free_connection_cost') } satisfies Wrong
        }
        try {
          await act('PATCH', '/exits/forestvpn', { location: choice, spend_connection: spend }, exit.etag)
        } catch (error) {
          if ((error as Wrong).code === 'free_connection_cost') setSpend(true)
          throw error
        }
      }}
    >
      <div className="field">
        <label htmlFor="place">Place</label>
        <select className="input" id="place" value={choice} onChange={(e) => setChoice(e.target.value)}>
          <option value="smart">The nearest</option>
          {places?.map((p) => (
            <option key={p.id} value={p.id} disabled={p.locked}>
              {p.city}, {p.country}
              {p.locked ? ' (Premium)' : ''}
            </option>
          ))}
        </select>
      </div>
    </Ask>
  )
}

