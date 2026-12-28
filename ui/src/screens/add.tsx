// "Did it arrive?" Add and replace, and the steps for the ForestVPN app.

import { useEffect, useState } from 'react'
import { ago, appWords, fileName, list, shortReason } from '../lib/derive.ts'
import type { S, Values } from '../lib/derive.ts'
import { act, quick } from '../store.ts'
import { go, guard, swap } from '../router.ts'
import { Ask, Button, Check, Copy, Field, Fold, Form, Icon, Qr, Radios, save, State, useTry } from '../ui.tsx'
import { request } from '../lib/http.ts'
import { Back, Gone, Head, HomeOnly, Link, NoNetwork, appPossible, name } from './common.tsx'
import type { Props } from './common.tsx'
import { Replace, handed, narrowTouch, whereOptions, write } from './dialogs.tsx'
import type { Made, Where } from './dialogs.tsx'
import { AppSheet } from './forestvpn.tsx'

export function Add(props: Props) {
  const replace = props.route.q.get('replace')
  // Where the app is not offered and not on, its address is the ordinary form.
  if (props.route.q.get('with') === 'app' && (appPossible(props.state) || props.state.apps.on)) return <AppSteps {...props} />
  return <Steps key={replace ?? ''} {...props} replace={replace} />
}

function Steps(props: Props & { replace: string | null }) {
  const { replace, state } = props
  const [made, setMade] = useState<Made | undefined>(() => {
    const given = handed.made
    return given && given.device.id === replace ? given : undefined
  })
  useEffect(() => {
    handed.made = undefined
    // After a reload the code is gone, and its device is no longer the one being added.
    if (props.route.q.has('made')) swap('/devices/add')
  }, [])
  const restart = () => (setMade(undefined), swap('/devices/add'))
  if (made) return <Arrival {...props} made={made} again={restart} />
  if (replace) {
    const device = state.devices.find((d) => d.id === replace)
    return device ? <Replace device={device} close={() => go(`/devices/view?id=${replace}`)} done={setMade} /> : <Gone />
  }
  if (state.networks.length === 0) return <NoNetwork />
  // The address names the device, so the line above follows it.
  return <Name {...props} done={(m) => (setMade(m), swap(`/devices/add?made=${m.device.id}`))} />
}

const OTTERS = ['Quiet otter', 'Green heron', 'Small fox', 'Blue whale', 'Red kite', 'Old badger']

function Name({ state, done }: Props & { done: (made: Made) => void }) {
  const t = useTry()
  const [how, setHow] = useState('wg')
  const [where, setWhere] = useState<Where>(narrowTouch() ? 'this' : 'next')
  const [site, setSite] = useState(false)
  const [access, setAccess] = useState('everything')
  const [device, setDevice] = useState('')
  const app = how === 'app' && appPossible(state)
  const submit = (data: FormData) => {
    if (app) return go('/devices/add?with=app')
    const text = (key: string) => String(data.get(key) ?? '').trim()
    if (!device.trim()) return void t.run(() => Promise.reject({ code: 'name_empty', field: 'name', text: 'Give the device a name.' }))
    const ranges = (key: string) => text(key).split(/[\s,]+/).filter(Boolean)
    const ends = text('ends')
    void t.run(async () =>
      done(
        await write(
          '/devices',
          {
            name: device.trim(),
            network: text('network') || undefined,
            person: text('person') || undefined,
            access: access === 'custom' ? { custom: ranges('ranges') } : access,
            ends: ends ? Math.floor(new Date(`${ends}T23:59:59`).getTime() / 1000) : undefined,
            site_lan: site ? ranges('site_lan') : undefined,
          },
          site ? 'next' : where,
        ),
      ),
    )
  }
  return (
    <>
      <Back to="/devices">All devices</Back>
      <Form className="narrow stack" wrong={t.wrong} submit={submit}>
        <h1>Add device</h1>
        {appPossible(state) && (
          <Radios
            legend="How will this device connect?"
            name="how"
            value={how}
            onChange={setHow}
            options={[
              ['wg', 'WireGuard app', 'Free and open source. No account. You manage the device here.'],
              ['app', 'ForestVPN app', 'Can also get through where WireGuard is blocked or no port is open. Needs a free ForestVPN account. You manage the device in that app, not here.'],
            ]}
          />
        )}
        {app ? (
          <Button type="submit" kind="main">
            Show the steps
          </Button>
        ) : (
          <div className="stack">
            <Field label="Device name" name="name" autoFocus autoComplete="off" value={device} onChange={(e) => setDevice(e.target.value)} hint="Anything you will recognise later. For example: Rosa phone." />
            <button className="linkbtn" type="button" onClick={() => setDevice(`${OTTERS[Math.floor(Math.random() * OTTERS.length)]} phone`)}>
              Pick a name for me
            </button>
            {!site && <Radios legend="Where is the device?" name="where" options={whereOptions} value={where} onChange={(v) => setWhere(v as Where)} />}
            <Fold title="Person, access and end date">
              <Field label="Person" name="person" autoComplete="off" hint="Optional. Groups devices, for example Rosa." />
              <Radios
                legend="Access"
                name="access"
                value={access}
                onChange={setAccess}
                options={[
                  ['everything', 'Everything', 'All its traffic goes through the VPN.'],
                  ['lan', 'Local network only', 'It reaches your LAN; its internet stays outside the VPN.'],
                  ['custom', 'Custom', 'Only the address ranges you type.'],
                ]}
              />
              {access === 'custom' && <Field label="Address ranges" name="ranges" mono />}
              <Field label="End date" name="ends" type="date" />
              {state.networks.length > 1 && (
                <div className="field">
                  <label htmlFor="network">Network</label>
                  <select className="input" id="network" name="network">
                    {state.networks.map((n) => (
                      <option key={n.name} value={n.name}>
                        {n.title ?? n.name}
                      </option>
                    ))}
                  </select>
                </div>
              )}
              <Check name="site" label="This is a router with a network behind it" checked={site} onChange={(e) => setSite(e.target.checked)} />
              {site && <Field label="Its network" name="site_lan" mono hint="For example 203.0.113.128/26" />}
            </Fold>
            <HomeOnly address={state.server.address} />
            <Button type="submit" kind="main" busy={t.busy && 'Adding…'}>
              Add device
            </Button>
          </div>
        )}
      </Form>
    </>
  )
}

const APP_STORE = 'Get the WireGuard app. It is free in the App Store and on Google Play.'
const ALLOW = 'Switch it on. The phone asks once to allow a VPN. Allow it.'
const SCAN = 'Tap the plus sign, then “Create from QR code” (iPhone) or “Scan from QR code” (Android). Point the camera at this code. Any name will do.'
const importStep = (file: string) => `In the WireGuard app tap the plus sign, then “Create from file or archive” (iPhone) or “Import from file or archive” (Android). Choose ${file}.`
const ONCE = 'This browser made it and the server never keeps it'

const FileText = ({ file }: { file: string }) => (
  <Fold title="Show the WireGuard file">
    <pre className="code" tabIndex={0}>
      {file}
    </pre>
  </Fold>
)

function Arrival({ state, live, now, made, again }: Props & { made: Made; again: () => void }) {
  const [started] = useState(() => Date.now())
  const [seconds, setSeconds] = useState(0)
  const [leave, setLeave] = useState<string>()
  const [quantum, setQuantum] = useState<string>()
  const device = state.devices.find((d) => d.id === made.device.id) ?? made.device
  const mine = live.devices[device.id]
  const online = mine?.state === 'online'
  const broken = mine?.state === 'no_internet' ? mine : undefined
  const site = device.site_lan.length > 0
  const conf = fileName(device.name)
  const network = state.networks.find((n) => n.name === device.network)
  const fvpnq = network?.engine === 'fvpnq'
  const waiting = !online && !broken

  useEffect(() => {
    if (!waiting) return
    const tick = setInterval(() => setSeconds(Math.floor((Date.now() - started) / 1000)), 1000)
    return () => clearInterval(tick)
  }, [waiting, started])
  // The key lives only in this page: leaving while it is shown asks first.
  useEffect(() => {
    if (!waiting || !made.file) return
    guard.ask = setLeave
    const unload = (e: BeforeUnloadEvent) => e.preventDefault()
    addEventListener('beforeunload', unload)
    return () => {
      guard.ask = null
      removeEventListener('beforeunload', unload)
    }
  }, [waiting, made.file])

  const others = Object.entries(live.devices).filter(([id]) => id !== device.id)
  const othersOnline = others.filter(([, d]) => d.state === 'online').length
  const proven = others.some(([, d]) => d.state === 'online' || d.handshake)
  const again_ = site ? 'Import the file again' : made.file && made.where === 'next' ? 'Scan the code again' : 'Import the file again'
  const hint =
    othersOnline > 0 ? (
      `${othersOnline === 1 ? '1 other device is' : `${othersOnline} other devices are`} online, so the server is fine. Check that the switch in the WireGuard app is on and that ${device.name} has internet.`
    ) : !live.arrived[device.network] ? (
      <>
        No packet has reached UDP {network?.port}. The usual cause is your provider's own firewall: open UDP {network?.port} in its panel.{' '}
        <a className="tap" href="#/check">
          Run check
        </a>
      </>
    ) : (
      `Something arrives, but not from this code. ${again_}.`
    )
  const leaves = device.exit === 'direct' ? `${state.server.leaves_from ?? state.server.address}, this server's own address` : name(state, live, device.exit)

  const status = online ? (
    <div className="live" data-s="ok">
      <Icon id="ok" />
      <p role="status">
        <span className="word">Online</span>, handshake {Math.max(0, Math.round(now - (mine.handshake ?? now)))} s ago
      </p>
    </div>
  ) : broken ? (
    <div className="live" data-s="bad" role="status">
      <Icon id="bad" />
      <p>
        <span className="word">No internet</span>: {shortReason(broken.reason, broken.values as Values)}
      </p>
    </div>
  ) : made.link ? (
    <div className="live" data-s="off">
      <Icon id="never" />
      <p>
        <span className="word">Never connected</span>
        {device.status === 'waiting' && device.link_until ? `, setup link ends in ${ago(device.link_until - now)}` : ''}
      </p>
    </div>
  ) : seconds >= 30 ? (
    <>
      <div className="live" data-s="warn" role="status">
        <Icon id="warn" />
        <p>
          <span className="word">Nothing from {device.name} yet</span>
        </p>
      </div>
      <p className="dim">{hint}</p>
      {seconds >= 120 && proven && (
        <>
          <p className="dim t2">Try another network, for example mobile data. If it works there, the first network blocks WireGuard.</p>
          {appPossible(state) && (
            <p className="note t2">
              The ForestVPN app can reach this server from such a network, with a free account.{' '}
              <a className="tap" href="#/devices/add?with=app">
                Use the ForestVPN app
              </a>
            </p>
          )}
        </>
      )}
    </>
  ) : (
    <div className="live" data-s="off">
      <Icon id="never" />
      <p>
        <span className="word" role="status">
          Waiting for the first handshake
        </span>{' '}
        <span className="dim">
          0:{String(seconds).padStart(2, '0')}
        </span>
      </p>
    </div>
  )

  const done = (
    <>
      {online && !site && (
        <p>
          Its traffic now leaves from {leaves}.
        </p>
      )}
      {online && site && (
        <p>
          Now open something in {list(device.site_lan)}, for example that router's page. If it does not open, look at step 2.
        </p>
      )}
      {broken && (
        <Link to={`/check?device=${device.id}`} kind="main">
          Run check
        </Link>
      )}
      <div className="acts">
        <Link to="/devices" kind={broken ? '' : 'main'}>
          Done
        </Link>
        <Button onClick={again}>Add another device</Button>
      </div>
    </>
  )

  const file = made.file
  const heading = <h1>{made.replaced ? 'Replace' : 'Add'} <bdi>{device.name}</bdi></h1>
  return (
    <>
      <Back to="/devices">All devices</Back>
      {heading}
      {made.link ? (
        <div className="narrow stack">
          {status}
          <Link_ device={device} link={made.link} done={done} />
        </div>
      ) : site && file ? (
        <div className="narrow stack">
          {status}
          <ol className="steps">
            <li>
              <b>Give the router its file.</b>
              <Button icon="file" onClick={() => save(conf, file)}>
                Download file
              </Button>
              <span>Import it there as a WireGuard connection.</span>
              <FileText file={file} />
              <span>The file holds the router's private key. {ONCE}, so it cannot be shown again. Replace makes a new one.</span>
            </li>
            <li>
              <b>On that router, let traffic pass between the VPN and its network.</b>
              <span>This server cannot do that for you.</span>
            </li>
            {state.server.lan_address && state.server.lan_address !== state.server.leaves_from && (
              <li>
                <span>
                  Devices on this server's network find {list(device.site_lan)} only if their main router knows the way. Add there: {list(device.site_lan)} goes to {state.server.lan_address}.
                </span>
              </li>
            )}
            <li>
              <span>
                If {device.name} is not the main router over there, add on that one: {network?.address4} goes to {device.name}.
              </span>
            </li>
          </ol>
          {done}
        </div>
      ) : file && made.where === 'next' ? (
        <div className="pair moment">
          <div className="m-live stack">{status}</div>
          <div className="m-code">
            <Qr text={file} label={`QR code with the setup of ${device.name}`} />
            <p className="note">The code holds the device's private key. {ONCE}, so the code cannot be shown again. Replace makes a new one.</p>
            {fvpnq && <p className="note">This code is classic WireGuard, without post-quantum or obfuscation.</p>}
            {fvpnq && (
              <Fold title="This device runs Linux: file for quantum clients">
                <Button onClick={() => quick(request<S['DeviceFile']>('GET', `/devices/${device.id}/file?for=fvpnq`).then((f) => setQuantum(f.file.replace('<private key>', () => /PrivateKey = (\S+)/.exec(file)?.[1] ?? ''))))}>
                  Show it
                </Button>
                {quantum && (
                  <pre className="code" tabIndex={0}>
                    {quantum}
                  </pre>
                )}
              </Fold>
            )}
          </div>
          <div className="stack">
            <ol className="steps">
              <li>{APP_STORE}</li>
              <li>{SCAN}</li>
              <li>{ALLOW}</li>
            </ol>
            <FileText file={file} />
            {done}
          </div>
        </div>
      ) : (
        file && (
          <div className="narrow stack">
            {status}
            <ol className="steps">
              <li>{APP_STORE}</li>
              <li>
                <b>Save your settings</b>
                <Button kind={online ? '' : 'main'} icon="file" onClick={() => save(conf, file)}>
                  Download file
                </Button>
                <span>{importStep(conf)}</span>
              </li>
              <li>{ALLOW}</li>
            </ol>
            <FileText file={file} />
            {done}
          </div>
        )
      )}
      {leave !== undefined && (
        <Ask
          title="Leave this page?"
          yes="Leave"
          no="Stay"
          danger
          close={() => setLeave(undefined)}
          submit={async () => {
            guard.ask = null
            go(leave.replace(/^#/, ''))
          }}
        >
          <p>The code cannot be shown again. If the device has not scanned it, use Replace later.</p>
        </Ask>
      )}
    </>
  )
}

function Link_({ device, link, done }: { device: S['DeviceDoc']; link: string; done: React.ReactNode }) {
  const [cancelled, setCancelled] = useState(false)
  const url = `${location.origin}/setup#${link}`
  const until = device.status === 'waiting' && device.link_until
  return (
    <>
      {cancelled ? (
        <p role="status">The link was cancelled.</p>
      ) : (
        <>
          <p>
            Send this to {device.person ?? 'them'}. It opens once and ends {until ? `tomorrow at ${new Date(until * 1000).toTimeString().slice(0, 5)}` : 'in 24 hours'}.
          </p>
          <Copy value={url} label="Copy link" />
          <Button onClick={() => quick(act('DELETE', `/devices/${device.id}/link`).then(() => setCancelled(true)))}>Cancel link</Button>
        </>
      )}
      {done}
    </>
  )
}

function AppSteps({ state, live, now }: Props) {
  const [sheet, setSheet] = useState(false)
  const on = state.apps.on
  const apps = live.apps
  const words = apps && apps.state !== 'on' ? appWords(apps) : undefined
  const host = state.apps.host_name
  return (
    <>
      <Back to="/devices/add">Add device</Back>
      <div className="narrow stack">
        <Head title="Connect with the ForestVPN app" />
        {!on && (
          <>
            <p>First this server joins your ForestVPN account. You do that once.</p>
            <Button kind="main" onClick={() => setSheet(true)}>
              Set up this server
            </Button>
            <p className="dim">After that, on each device:</p>
          </>
        )}
        {words && (
          <>
            <State s={{ glyph: words.glyph, word: words.head, more: '' }} />
            <p>{words.text}</p>
            <Link to="/exits#app">Open the section</Link>
          </>
        )}
        <ol className={on ? 'steps' : 'steps dim'}>
          <li>
            <span>Get the ForestVPN app and put the device on the same account.</span>
            <span>New there? Open the app, then Devices, “I have an account”. It shows a code; type it on a device that is already on the account.</span>
          </li>
          <li>
            <span>In the app open Devices and turn on “Device network”.</span>
            <span>Older versions call it “Connect my devices”.</span>
          </li>
          <li>
            <span>Open Locations. Under “Yours” tap {host}.</span>
            <span>Older versions say “My exits”.</span>
          </li>
        </ol>
        {on && (
          <>
            <p>The device then leaves from {state.server.leaves_from}, this server's own address.</p>
            <p className="note">
              From another network ForestVPN's relay may carry the traffic: slow, about 4 Mbit/s on a free account in our test, and it counts toward the account's monthly data. Whoever runs this server sees where the traffic goes.
            </p>
            <div className="live" role="status">
              <p>{!apps?.using ? 'Nobody uses it now' : apps.using === 1 ? '1 device uses it now' : `${apps.using} devices use it now`}</p>
            </div>
            <div className="acts">
              <Link to="/devices" kind="main">
                Done
              </Link>
              <Link to="/devices/add">Use the WireGuard app instead</Link>
            </div>
            <Fold title="For somebody else">
              <p>Share this server with them in the app: Devices, {host}, “Share with a person”. They keep their own account and need the app as well. Up to 5 people. You end it in the app too.</p>
            </Fold>
            <Fold title="What is different from a WireGuard device">
              <p>It has no row in the list of devices, because this server does not control it. Pause, remove, rename and end dates are in the app. It cannot open this page or your WireGuard devices. It always leaves from this server's own address, not through another exit.</p>
            </Fold>
            <p className="note">The same phone can also have the WireGuard app, with its own row here. It runs one of the two at a time.</p>
          </>
        )}
      </div>
      {sheet && <AppSheet state={state} live={live} close={() => setSheet(false)} />}
    </>
  )
}
