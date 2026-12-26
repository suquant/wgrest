// The program, the account and the sheets that turn on a ForestVPN exit or the app.

import { useEffect, useState } from 'react'
import type { ReactNode } from 'react'
import { count, sentence } from '../lib/derive.ts'
import type { S, Values } from '../lib/derive.ts'
import { request } from '../lib/http.ts'
import { act, toast } from '../store.ts'
import { Button, Check, Copy, Dialog, Err, Field, Fold, Form, Radios, useTry } from '../ui.tsx'
import type { Wrong } from '../ui.tsx'

export const FILES = ['manifest', 'signature', 'archive'] as const

export function useEngine() {
  const [engine, setEngine] = useState<S['EngineDoc'] | null>()
  const load = () => request<S['EngineDoc']>('GET', '/engine').then(setEngine, () => setEngine(null))
  useEffect(() => void load(), [])
  return { engine, load }
}

export function EngineFacts({ engine }: { engine: S['EngineDoc'] }) {
  const facts: [string, ReactNode][] = [
    ['Version', engine.version],
    ['Publisher', engine.publisher],
    ['Size', engine.size ? `${Math.round(engine.size / 1e6)} MB` : null],
    ['SHA-256', engine.sha256 && <span className="mono">{engine.sha256}</span>],
    ['Signature', 'Checked against the ForestVPN key that ships inside wgrest'],
    // The text comes with the file; before that it is read at its publisher.
    ['Licence', !engine.licence && <a href="https://fvpn.net/legal/fv/" rel="noreferrer" target="_blank">Read it at ForestVPN</a>],
    ['Address', engine.url && <span className="mono">{engine.url}</span>],
    ['Contacts', engine.contacts.join(', ')],
  ]
  return (
    <>
      <dl className="facts">
        {facts.map(
          ([term, value]) =>
            value && (
              <div key={term}>
                <dt>{term}</dt>
                <dd>{value}</dd>
              </div>
            ),
        )}
      </dl>
      {engine.licence && (
        <Fold title="Licence">
          <pre className="code" tabIndex={0}>
            {engine.licence}
          </pre>
        </Fold>
      )}
    </>
  )
}

/** Download and check, or a file from this computer. The buttons stand below the facts. */
export function Program({ engine, done, live, later }: { engine: S['EngineDoc']; done: () => void; live: S['Live']; later?: () => void }) {
  const t = useTry()
  const job = live.job
  const busy = job && !job.failed ? (job.kind === 'download' && job.done < job.total ? `Downloading, ${Math.round(job.done / 1e6)} of ${Math.round(job.total / 1e6)} MB` : 'Checking the signature') : undefined
  useEffect(() => {
    if (!job) done()
  }, [!job])
  const upload = (data: FormData) =>
    t.run(async () => {
      for (const name of FILES) {
        const file = data.get(name) as File
        if (!file?.size) throw { code: 'file', field: name, text: `Choose the ${name} file.` } satisfies Wrong
        await act('PUT', `/engine/file?name=${name}`, file)
      }
      done()
    })
  return (
    <div className="stack">
      {job?.failed && <Err>{sentence(job.failed.code, job.failed.values as Values)}</Err>}
      {t.wrong && !t.wrong.field && <Err>{t.wrong.text}</Err>}
      <Fold title="Use a file from this computer">
        <Form wrong={t.wrong} submit={(data) => void upload(data)}>
          <Field label="Manifest" name="manifest" type="file" />
          <Field label="Signature" name="signature" type="file" />
          <Field label="Archive" name="archive" type="file" />
          <Button type="submit" busy={t.busy && 'Checking the signature'}>
            Install these files
          </Button>
        </Form>
      </Fold>
      <div className="acts">
        {engine.downloads && (
          <Button kind="main" busy={busy || (t.busy && 'Downloading…')} onClick={() => void t.run(() => act('POST', '/engine/install')).then((ok) => ok && done())}>
            Download and verify
          </Button>
        )}
        {later && <Button onClick={later}>Not now</Button>}
      </div>
    </div>
  )
}

/** Link by a code, or by an account number over HTTPS only. */
export function Account({ live }: { live: S['Live'] }) {
  const t = useTry()
  const pair = live.pair
  useEffect(() => {
    if (!live.forestvpn?.linked && !pair) void t.run(() => act('POST', '/exits/forestvpn/pair'))
  }, [])
  if (live.forestvpn?.linked) return <p role="status">Linked</p>
  return (
    <div className="stack">
      <p>Anyone who takes over this server can act for your ForestVPN account.</p>
      {t.wrong && <Err>{t.wrong.text}</Err>}
      {pair && (
        <>
          <p>
            <a href={pair.open} rel="noreferrer" target="_blank">
              Open ForestVPN
            </a>{' '}
            <span className="mono">{pair.open}</span>
          </p>
          <p>Enter this code at ForestVPN:</p>
          <Copy value={pair.code} said="Copy the code" big />
          <p role="status">Waiting for you to confirm</p>
        </>
      )}
      {pair && pair.until * 1000 < Date.now() && <Button onClick={() => void t.run(() => act('POST', '/exits/forestvpn/pair'))}>New code</Button>}
      <p className="note">
        No account yet?{' '}
        <a href="https://fvpn.net/?utm_source=wgrest" rel="noreferrer" target="_blank">
          Make a free account at ForestVPN
        </a>
        . This link tells ForestVPN you came from wgrest.
      </p>
      {location.protocol === 'https:' ? (
        <Fold title="Use an account number instead">
          <NumberForm />
        </Fold>
      ) : (
        <p className="note">An account number needs HTTPS. Use the code instead.</p>
      )}
    </div>
  )
}

function NumberForm() {
  const t = useTry()
  return (
    <Form wrong={t.wrong} submit={(data) => void t.run(() => act('POST', '/exits/forestvpn/link', { account: String(data.get('account')) }))}>
      <Field label="Account number" name="account" type="password" autoComplete="off" />
      <Button type="submit" busy={t.busy && 'Linking…'}>
        Link
      </Button>
    </Form>
  )
}

/** Devices the switch cuts for a moment. */
const onForest = (state: S['StateDoc']) => state.devices.filter((d) => d.exit === 'forestvpn').length
export const pause15 = (state: S['StateDoc']) => {
  const n = onForest(state)
  return n ? `${count(n, 'device')} on the ForestVPN exit ${n === 1 ? 'has' : 'have'} no internet for about 15 seconds.` : ''
}

/** "Use this server from the ForestVPN app": the steps already done are left out. */
export function AppSheet({ state, live, close }: { state: S['StateDoc']; live: S['Live']; close: () => void }) {
  const { engine, load } = useEngine()
  const t = useTry()
  const [spend, setSpend] = useState(false)
  const step = engine && !engine.installed ? 'program' : !live.forestvpn?.linked ? 'account' : 'on'
  const host = state.apps.host_name
  const free = live.forestvpn?.tier !== 'premium' && !state.exits.some((e) => e.id === 'forestvpn')
  const turnOn = () =>
    void t.run(async () => {
      try {
        await act('POST', '/exits/forestvpn/apps', { spend_connection: spend })
      } catch (error) {
        if ((error as Wrong).code === 'free_connection_cost') setSpend(true)
        if ((error as Wrong).code === 'engine_missing') void load()
        throw error
      }
      toast('Turned on')
      close()
    })
  return (
    <Dialog sheet title="Use this server from the ForestVPN app" close={close}>
      {engine === undefined ? (
        <div className="skel" aria-busy="true" />
      ) : engine === null ? (
        <Err>Could not load the program. Nothing was changed.</Err>
      ) : step === 'program' ? (
        <>
          <p>The program is made by ForestVPN. It runs as root on this server.</p>
          <EngineFacts engine={engine} />
          <Program engine={engine} live={live} done={load} later={close} />
        </>
      ) : step === 'account' ? (
        <>
          <p>Your account can be a free one. This server becomes 1 of its 10 devices, the same one as for the ForestVPN exit.</p>
          <Account live={live} />
          <div className="acts">
            <Button onClick={close}>Not now</Button>
          </div>
        </>
      ) : (
        <>
          <h3>What changes</h3>
          <ul className="bul">
            <li>Every device on your account sees {host} in the app under Locations, “Yours”.</li>
            <li>It leaves from {state.server.leaves_from} and also reaches this server's local network. People you share with do not.</li>
            <li>Your WireGuard devices keep working.</li>
            <li>If the app finds no direct way, ForestVPN's relay carries the traffic. That is slower, on a free account about 4 Mbit/s in our test, and it counts toward your account's monthly data.</li>
            {free && <li>The program keeps a connection of its own. That uses this server's 5 free connections a day, not those of your devices.</li>}
            {pause15(state) && <li>{pause15(state)}</li>}
          </ul>
          {t.wrong && <Err>{t.wrong.text}</Err>}
          <div className="acts">
            <Button kind="main" busy={t.busy && 'Turning on…'} onClick={turnOn}>
              {spend ? 'Go on' : 'Turn on'}
            </Button>
            <Button onClick={close}>Not now</Button>
          </div>
        </>
      )}
    </Dialog>
  )
}

export const BLOCK: [string, string, string] = ['block', 'Block', 'No internet until the exit is back. Nothing leaks.']
export const directOption = (leaves: string): [string, string, string] => ['direct', "Use this server's address", `Internet goes on, from ${leaves}. Anybody who can cut the exit's line can cause this.`]

export function DevicePicks({ state, chosen = [] }: { state: S['StateDoc']; chosen?: string[] }) {
  return (
    <fieldset>
      <legend>Which devices?</legend>
      {state.devices.map((d) => (
        <Check key={d.id} name="devices" value={d.id} label={d.name} defaultChecked={chosen.includes(d.id)} />
      ))}
    </fieldset>
  )
}

/** Turning on the ForestVPN exit: the facts and the program first, then devices and what happens. */
export function ExitSheet({ state, live, tier, close }: { state: S['StateDoc']; live: S['Live']; tier: 'free' | 'premium'; close: () => void }) {
  const { engine, load } = useEngine()
  const t = useTry()
  const [when, setWhen] = useState('block')
  const [spend, setSpend] = useState(false)
  const ready = engine?.installed && (tier === 'free' || live.forestvpn?.linked)
  const submit = (data: FormData) =>
    void t.run(async () => {
      try {
        await act('POST', '/exits/forestvpn', { location: 'smart', when_down: when, devices: data.getAll('devices'), spend_connection: spend })
      } catch (error) {
        if ((error as Wrong).code === 'free_connection_cost') setSpend(true)
        throw error
      }
      toast('Turned on')
      close()
    })
  const title = `Turn on ForestVPN ${tier === 'free' ? 'Free' : 'Premium'}`
  return (
    <Dialog sheet title={title} close={close}>
      {!engine ? (
        engine === null ? <Err>Could not load the program. Nothing was changed.</Err> : <div className="skel" aria-busy="true" />
      ) : !engine.installed ? (
        <>
          <p>The program is made by ForestVPN. It runs as root on this server.</p>
          <p>{tier === 'free' ? FREE : PREMIUM}</p>
          <p>Whoever runs this exit sees this server's address and where the traffic goes.</p>
          <EngineFacts engine={engine} />
          <Program engine={engine} live={live} done={load} later={close} />
        </>
      ) : !ready ? (
        <>
          <Account live={live} />
          <div className="acts">
            <Button onClick={close}>Not now</Button>
          </div>
        </>
      ) : (
        <Form wrong={t.wrong} submit={submit}>
          <p role="status">Downloaded and verified</p>
          <DevicePicks state={state} />
          <Radios legend="When it stops" name="when" value={when} onChange={setWhen} options={[BLOCK, directOption(state.server.leaves_from ?? '')]} />
          <p className="note">Traffic uses this server's line twice.</p>
          <div className="acts">
            <Button type="submit" kind="main" busy={t.busy && 'Turning on…'}>
              {spend ? 'Go on' : 'Turn on'}
            </Button>
            <Button onClick={close}>Not now</Button>
          </div>
        </Form>
      )}
    </Dialog>
  )
}

export const FREE = 'A try-out, not a daily exit. One server counts as one device: 5 connections a day, 1 hour or 2 GiB each, 5 GiB a day, for everybody on it together. About 5 hours a day, and idle time counts. 5 locations. No account.'
export const PREMIUM = 'Always on, no data limit, 45 locations. This server uses 1 of your 10 devices. For you and your household.'
