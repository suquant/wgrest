// The shell: places, route line, banners, and the screen under them.

import { useContext, useEffect, useRef, useState } from 'react'
import type { ComponentType } from 'react'
import { ago, changedWords, checkWords, clock, deviceStop, elsewhere, notices, route as routeLine, sentence, serverFault } from './lib/derive.ts'
import type { S, Stop, Values } from './lib/derive.ts'
import { act, connect, quick, reconnect, refresh, set, useStore } from './store.ts'
import type { Snap } from './store.ts'
import { useRoute } from './router.ts'
import type { Route } from './router.ts'
import { session } from './lib/http.ts'
import { Ask, Banner, Button, Field, Frozen, Icon } from './ui.tsx'
import { Head, name } from './screens/common.tsx'
import type { Props } from './screens/common.tsx'
import { Devices } from './screens/devices.tsx'
import { Add } from './screens/add.tsx'
import { Device } from './screens/device.tsx'
import { Exit, Exits } from './screens/exits.tsx'
import { Check, context } from './screens/check.tsx'
import { Settings } from './screens/settings.tsx'
import { Admins, Backup, Data, Engines, Log, Tokens } from './screens/pages.tsx'
import { Network, Networks } from './screens/networks.tsx'

const SCREENS: Record<string, [ComponentType<Props>, string]> = {
  '/devices': [Devices, 'Devices'],
  '/devices/add': [Add, 'Add device'],
  '/devices/view': [Device, 'Device'],
  '/exits': [Exits, 'Exits'],
  '/exits/view': [Exit, 'Exit'],
  '/check': [Check, 'Check'],
  '/settings': [Settings, 'Settings'],
  '/settings/networks': [Networks, 'Networks'],
  '/settings/networks/view': [Network, 'Network'],
  '/settings/admins': [Admins, 'Admins'],
  '/settings/backup': [Backup, 'Backup'],
  '/settings/log': [Log, 'Change log'],
  '/settings/engines': [Engines, 'Engines'],
  '/settings/tokens': [Tokens, 'Tokens'],
  '/settings/data': [Data, 'What this server stores'],
}
const PLACES = [
  ['devices', 'Devices'],
  ['exits', 'Exits'],
  ['check', 'Check'],
  ['settings', 'Settings'],
]

/** The server's clock; it stands still while the page hears nothing. */
function useNow({ live, at, lost }: Snap) {
  const [, tick] = useState(0)
  useEffect(() => {
    const timer = setInterval(() => tick((n) => n + 1), 1000)
    return () => clearInterval(timer)
  }, [])
  return live ? live.at + Math.max(0, (lost ?? Date.now() / 1000) - at) : Date.now() / 1000
}

export default function App() {
  const snap = useStore()
  const route = useRoute()
  const now = useNow(snap)
  useEffect(() => {
    if (!session.get()) {
      location.replace(`/login/${location.hash}`)
      return
    }
    return connect()
  }, [])
  // Hidden takes the page Engines away, unless a network runs on its engine.
  const gone = route.path === '/settings/engines' && snap.state?.server.hide_forestvpn && !snap.state.networks.some((n) => n.engine === 'fvpnq')
  const [Screen, title] = SCREENS[gone ? '/settings' : route.path] ?? SCREENS['/devices']!
  useEffect(() => {
    document.title = `${title}, wgrest`
  }, [title])
  const { state, live } = snap
  const place = route.path.split('/')[1]
  return (
    <Frozen.Provider value={snap.lost !== null}>
      <a
        className="skip"
        href="#main"
        onClick={(e) => {
          e.preventDefault()
          document.getElementById('main')?.focus()
        }}
      >
        Skip to content
      </a>
      <header className="top">
        <div className="wrap bar">
          <a className="brand" href="#/devices">
            <svg aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.6" strokeLinecap="round" strokeLinejoin="round">
              <path d="M3 7.5 7.5 18.5l4.25-8.5 4.25 8.5L19.5 8" />
              <circle cx="19.7" cy="6.7" r="3" fill="currentColor" stroke="none" />
            </svg>
            wgrest
          </a>
          <nav className="nav" aria-label="Main">
            {PLACES.map(([id, label]) => (
              <a key={id} href={`#/${id}`} aria-current={place === id ? 'page' : undefined}>
                <Icon id={id!} />
                {label}
              </a>
            ))}
          </nav>
          <span className="where mono">{state?.server.address}</span>
        </div>
        {state && live && route.path.startsWith('/devices') && (
          <div className="wrap">
            <RouteLine state={state} live={live} now={now} route={route} />
          </div>
        )}
      </header>
      <main id="main" tabIndex={-1}>
        <div className="wrap">
          {state && live ? (
            <>
              <Banners snap={snap} state={state} live={live} now={now} route={route} />
              <Screen state={state} live={live} now={now} route={route} />
            </>
          ) : (
            <Loading snap={snap} />
          )}
        </div>
      </main>
      <Footer state={state} now={now} />
      {snap.toast && (
        <div className="toast" role="status">
          {snap.toast}
        </div>
      )}
      {snap.again && <Again />}
    </Frozen.Provider>
  )
}

function RouteLine({ state, live, now, route }: Props) {
  const id = route.q.get('id') ?? route.q.get('replace') ?? route.q.get('made')
  const device = route.path === '/devices' ? undefined : state.devices.find((d) => d.id === id)
  const line = routeLine(state, live)
  let { stops, branches } = line
  if (route.path !== '/devices') {
    // It starts at the device, and ends at the one exit the device uses.
    stops = [deviceStop(device, device && live.devices[device.id], now), ...stops]
    const exit = device ? name(state, live, device.exit) : 'Direct'
    const mine = branches.find((b) => b.name === exit) ?? branches[0]!
    branches = [device?.access === 'lan' ? { s: 'ok', name: 'Local network', word: 'Open' } : mine]
  }
  // One device uses one exit: the line goes on to it, with no fork.
  const single = route.path !== '/devices'
  if (single) {
    const end = branches[0]!
    if (end.s !== 'ok') stops = stops.map((s, i) => (i === stops.length - 1 ? { ...s, cut: true } : s))
    stops = [...stops, end]
  }
  const stop = (s: Stop, kind: string) => (
    <li className={kind} data-s={s.s} data-cut={s.cut ? true : undefined} key={s.name}>
      <Icon id={s.glyph ?? s.s} />
      <b>
        <bdi>{s.name}</bdi>
      </b>
      <span className="word">{s.word}</span>
    </li>
  )
  return (
    <ol className="route" aria-label="Route of the traffic">
      {stops.map((s) => stop(s, 'stop'))}
      {!single && (
        <li className="fork">
          <ul aria-label="Exits">{branches.map((b) => stop(b, 'branch'))}</ul>
        </li>
      )}
    </ol>
  )
}

function Banners({ snap, state, live, now, route }: Props & { snap: Snap }) {
  const banners = []
  const confirm = live.confirm
  const [undone, setUndone] = useState(0)
  const waited = useRef<S['Live']['confirm']>(null)
  useEffect(() => {
    // Gone before its time was up: somebody kept it. Gone at its time: the server undid it.
    if (!confirm && waited.current && live.at >= waited.current.until - 1) setUndone(waited.current.until)
    waited.current = confirm
  }, [confirm?.id])
  if (confirm) {
    const left = Math.max(0, Math.round(confirm.until - now))
    const there = elsewhere(state.server, location.hostname)
    banners.push(
      <Banner
        key="confirm"
        s="warn"
        acts={
          !there && (
            <Button kind="main" onClick={() => quick(act('POST', '/confirm', { id: confirm.id }), 'Kept')}>
              Keep the change
            </Button>
          )
        }
      >
        <p>
          This change undoes itself in 0:{String(left).padStart(2, '0')}. {there ? `With it the page no longer answers at ${location.hostname}. Open it at ${there} and keep the change there` : 'If you can read this, the new address works. Keep it'}, or do nothing and the old one comes back.
        </p>
      </Banner>,
    )
  } else if (undone) {
    banners.push(<Banner key="undone" s="warn" acts={<Button onClick={() => setUndone(0)}>Close</Button>}><p>The change was undone. Nobody confirmed it within 60 seconds.</p></Banner>)
  }
  if (snap.refused) {
    banners.push(
      <Banner key="refused" s="warn" acts={<button className="btn" type="button" onClick={() => set({ refused: '' })}>Close</button>}>
        <p role="alert">{snap.refused}</p>
      </Banner>,
    )
  }
  if (snap.away) {
    banners.push(<Banner key="away"><p>The page is there, but the part that manages devices does not answer. Devices stay connected. Trying again.</p></Banner>)
  } else if (snap.lost !== null) {
    banners.push(
      <Banner key="lost" acts={<button className="btn" type="button" onClick={reconnect}>Try now</button>}>
        <p>This page has lost the server. Showing what it knew at {clock(snap.lost)}. Devices stay connected without this page. Trying again.</p>
      </Banner>,
    )
  }
  if (snap.unsure) {
    banners.push(
      <Banner key="unsure" s="warn" acts={<Button onClick={() => (set({ unsure: '' }), void refresh())}>Look now</Button>}>
        <p>Not sure this was saved. The connection broke on the way. Look at {snap.unsure} before you try again.</p>
      </Banner>,
    )
  }
  if (snap.failed) {
    banners.push(
      <Banner key="failed" acts={<Button onClick={() => void refresh()}>Try again</Button>}>
        <p>Could not load the newest settings. Nothing was changed.</p>
      </Banner>,
    )
  }
  const fault = serverFault(live.faults)
  if (fault && route.path !== '/check') {
    const words = checkWords({ step: 'nat', result: 'broken', code: fault.code, values: { since: fault.since, ...fault.values } } as S['CheckStep'], context(state, false))
    banners.push(
      <Banner key="server" s="bad" title="It is the server, not the devices" acts={<a className="btn main" href="#/check">Run check</a>}>
        <p>
          {words.title}. {words.text}
        </p>
      </Banner>,
    )
  }
  for (const { key, text } of notices(live.faults)) {
    banners.push(
      <Banner key={key} s="warn">
        <p>{text}</p>
      </Banner>,
    )
  }
  const changed = live.changed[0]
  if (changed && !route.path.startsWith('/settings/networks')) {
    banners.push(
      <Banner key="changed" s="warn" acts={<a className="btn" href={`#/settings/networks/view?file=${changed.file}`}>Look at it</a>}>
        <p>{changedWords(changed)}</p>
      </Banner>,
    )
  }
  // At most two, the worst first.
  return <>{banners.slice(0, 2)}</>
}

function Loading({ snap }: { snap: Snap }) {
  const [waited, setWaited] = useState(0)
  useEffect(() => {
    const a = setTimeout(() => setWaited(3), 3000)
    const b = setTimeout(() => setWaited(12), 12000)
    return () => (clearTimeout(a), clearTimeout(b))
  }, [])
  if (snap.failed)
    return (
      <Banner acts={<button className="btn" type="button" onClick={() => void refresh()}>Try again</button>}>
        <p>{snap.away ? 'The page is there, but the part that manages devices does not answer. Devices stay connected. Trying again.' : 'Could not load the devices. Nothing was changed.'}</p>
      </Banner>
    )
  return (
    <div aria-busy="true">
      <Head title="Loading" />
      <div className="skel" />
      <div className="skel" />
      {waited === 3 && <p role="status">Still loading.</p>}
      {waited === 12 && (
        <>
          <p role="status">This takes longer than it should.</p>
          <button className="btn" type="button" onClick={() => location.reload()}>
            Try again
          </button>
        </>
      )}
    </div>
  )
}

function Footer({ state, now }: { state?: S['StateDoc']; now: number }) {
  const host = state?.server.host
  return (
    <footer className="foot">
      <div className="wrap">
        {host?.name && (
          <span>
            {host.logo && <img src={host.logo} alt="" height="24" />}
            Provided by {host.name}. {host.support && <a href={host.support}>Support</a>}
          </span>
        )}
        {state && (
          <span>
            wgrest {state.server.version}, installed {ago(now - state.server.installed)} ago. Open source.
          </span>
        )}
        <span>“WireGuard” is a registered trademark of Jason A. Donenfeld.</span>
      </div>
    </footer>
  )
}

/** A step that needs a login younger than 15 minutes: the password, then the step goes on. */
function Again() {
  const { again } = useStore()
  const [code, setCode] = useState(false)
  const frozen = useContext(Frozen)
  if (!again || frozen) return null
  return (
    <Ask
      title="Type your password again"
      yes="Go on"
      busy="Checking…"
      close={() => {
        // After a success `set` has already happened and this stop does nothing.
        again.stop()
        set({ again: null })
      }}
      submit={async (data) => {
        const name = session.name()
        try {
          const answer = await act<{ session: string }>('POST', '/login', { name, password: String(data.get('password')), code: String(data.get('code') ?? '') || undefined })
          session.set(answer.session, name)
          again.go()
        } catch (error) {
          const code_ = (error as { code?: string }).code
          if (code_ === 'code_needed') setCode(true)
          if (code_ === 'login_wrong') throw { code: code_, field: 'password', text: 'This password is wrong.' }
          throw error
        }
      }}
    >
      <p>It then counts for 15 minutes.</p>
      <Field label="Password" name="password" type="password" autoComplete="current-password" />
      {code && <Field label="Code from your app" name="code" inputMode="numeric" autoComplete="one-time-code" />}
    </Ask>
  )
}

