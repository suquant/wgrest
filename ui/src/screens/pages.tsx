// The sub-pages of Settings.

import { useState } from 'react'
import { clock, count, day, list } from '../lib/derive.ts'
import type { S } from '../lib/derive.ts'
import { session } from '../lib/http.ts'
import { act, toast } from '../store.ts'
import { Ask, Button, Copy, Field, Form, Radios, State, save, useTry } from '../ui.tsx'
import type { Wrong } from '../ui.tsx'
import { Back, Head, HostOff, Read, Table, useRead } from './common.tsx'
import type { Props } from './common.tsx'
import { EngineFacts, Program, useEngine } from './forestvpn.tsx'

export function Admins({ state }: Props) {
  const [add, setAdd] = useState(false)
  const [made, setMade] = useState<{ name: string; link: string }>()
  const [remove, setRemove] = useState<string>()
  const log = useRead<S['LogEntry'][]>('/log', state.revision)
  const me = session.name()
  return (
    <>
      <Back to="/settings">Settings</Back>
      <Head title="Admins">
        <Button kind="main" icon="plus" onClick={() => setAdd(true)}>
          Add admin
        </Button>
      </Head>
      <div className="gap" />
      {made && (
        <div className="stack">
          <p>Send this link to {made.name}. It works once, for 24 hours.</p>
          <Copy value={`${location.origin}/welcome#${made.link}`} label="Copy link" />
        </div>
      )}
      <Table caption="Admins" heads={['Name', 'Last action', 'Two-step codes', '']}>
        {state.admins.map((a) => {
          const last = log.data?.find((e) => e.admin === a.name)
          return (
            <tr role="row" key={a.name}>
              <th role="rowheader" scope="row">
                <span className="name">
                  <bdi>{a.name}</bdi> {a.name === me && <span className="pill">You</span>}
                </span>
              </th>
              <td role="cell">{a.invited ? 'Has not used the link' : last ? `${entry(last, state)}, ${day(last.at)}` : '–'}</td>
              <td role="cell" className="full">
                <State s={{ glyph: a.two_step ? 'ok' : 'off', word: a.two_step ? 'Two-step on' : 'Two-step off', more: '' }} />
              </td>
              <td role="cell" className="act">
                <Button aria-label={`Remove ${a.name}`} onClick={() => setRemove(a.name)}>
                  Remove
                </Button>
              </td>
            </tr>
          )
        })}
      </Table>
      <p className="note under">{state.admins.length === 1 ? 'Only you can log in. A second admin helps when you are away.' : 'Every admin may do everything.'}</p>
      {add && (
        <Ask
          title="Add admin"
          yes="Add admin"
          busy="Adding…"
          close={() => setAdd(false)}
          submit={async (data) => {
            const answer = await act('POST', '/admins', { name: String(data.get('name')).trim() })
            setMade((answer as { admin: { name: string; link: string } }).admin)
          }}
        >
          <Field label="Name" name="name" />
        </Ask>
      )}
      {remove &&
        (state.admins.length === 1 ? (
          <Ask title="You are the only admin" yes="Close" no="Cancel" close={() => setRemove(undefined)} submit={async () => {}}>
            <p>Add another admin first.</p>
          </Ask>
        ) : (
          <Ask title={`Remove ${remove}?`} yes="Remove" no="Keep admin" danger close={() => setRemove(undefined)} submit={() => act('DELETE', `/admins/${encodeURIComponent(remove)}`)}>
            <p>Their open login ends at once.</p>
          </Ask>
        ))}
    </>
  )
}

const ACTIONS: Record<S['LogAction'], string> = {
  device_added: 'added',
  device_edited: 'edited',
  device_paused: 'paused',
  device_resumed: 'resumed',
  device_removed: 'removed',
  device_replaced: 'replaced',
  link_used: 'used a setup link for',
  link_changed: 'changed the setup link of',
  device_ended: 'ended',
  network_changed: 'changed a network',
  file_decided: 'decided about a changed file',
  exit_changed: 'changed an exit',
  settings_changed: 'changed the settings',
  login_changed: 'changed a login',
  admin_changed: 'changed the admins',
  token_changed: 'changed the tokens',
  restored: 'restored a backup',
  backed_up: 'saved a backup',
  engine_changed: 'changed an engine',
  upgraded: 'upgraded the server',
}

function entry(e: S['LogEntry'], state: S['StateDoc']) {
  const device = e.device ? (state.devices.find((d) => d.id === e.device)?.name ?? 'a removed device') : (e.subject ?? '')
  const text = `${ACTIONS[e.action]} ${device}`.trim()
  return text.charAt(0).toUpperCase() + text.slice(1)
}

export function Log({ state }: Props) {
  const read = useRead<S['LogEntry'][]>('/log', state.revision)
  return (
    <>
      <Back to="/settings">Settings</Back>
      <Head title="Change log" under="Who changed what. Kept 90 days, at most 1,000 lines. No addresses." />
      <div className="gap" />
      <Read read={read} what="the change log">
        {() =>
          read.data!.length === 0 ? (
            <p>Nothing changed yet.</p>
          ) : (
            <Table caption="Changes, newest first" heads={['Time', 'Admin', 'Action']}>
              {read.data!.map((e, i) => (
                <tr role="row" key={i}>
                  <th role="rowheader" scope="row">
                    {day(e.at)} {clock(e.at)}
                  </th>
                  <td role="cell">
                    <bdi>{e.admin}</bdi>
                  </td>
                  <td role="cell" className="full">
                    {entry(e, state)}
                  </td>
                </tr>
              ))}
            </Table>
          )
        }
      </Read>
    </>
  )
}

export function Backup({ state, live }: Props) {
  const out = useTry()
  const back = useTry()
  const [file, setFile] = useState<{ text: string; passphrase: string }>()
  const [done, setDone] = useState<{ devices: number; address?: string | null; left_out: string[] }>()
  const linked = !!live.forestvpn?.linked
  return (
    <>
      <Back to="/settings">Settings</Back>
      <Head title="Backup" under="One file is enough to move everything to another server." />
      <section className="part stack">
        <h2>Save</h2>
        <p className="dim">Holds names, keys, admins and exit files.{linked && ' Not the ForestVPN link.'}</p>
        <Form
          wrong={out.wrong}
          submit={(data) =>
            void out.run(async () => {
              const passphrase = String(data.get('passphrase'))
              if (passphrase.length < 12) throw { code: 'password_short', field: 'passphrase', text: 'Use at least 12 characters.' } satisfies Wrong
              const text = await act<string>('POST', '/backup', { passphrase })
              save(`backup-${new Date().toLocaleDateString('sv')}.bak`, text)
              toast('Backup saved')
            })
          }
        >
          <Field label="Passphrase" name="passphrase" type="password" autoComplete="off" hint="Without it nobody can open the file, you included." />
          <Button type="submit" kind="main" icon="file" busy={out.busy && 'Saving…'}>
            Save a backup
          </Button>
        </Form>
      </section>
      <section className="part stack">
        <h2>Restore</h2>
        <Form
          wrong={back.wrong}
          submit={(data) =>
            void back.run(async () => {
              const chosen = data.get('file') as globalThis.File
              if (!chosen?.size) throw { code: 'file', field: 'file', text: 'Choose a file.' } satisfies Wrong
              setFile({ text: await chosen.text(), passphrase: String(data.get('passphrase')) })
            })
          }
        >
          <Field label="Backup file" name="file" type="file" />
          <Field label="Passphrase of that file" name="passphrase" type="password" autoComplete="off" />
          <Button type="submit">Restore</Button>
        </Form>
        {done && (
          <div className="stack" role="status">
            <p>
              Restored. {count(done.devices, 'device')}.{' '}
              {/^[\d.:a-f]+$/.test(done.address ?? '') ? 'They need the new address.' : `They connect as soon as ${done.address} points to this server, ${state.server.leaves_from}.`}
              {linked && ' Link ForestVPN again.'}
            </p>
            {done.left_out.length > 0 && (
              <p>
                These commands were left out: {list(done.left_out)}. <code className="mono">wgrest restore</code> on the command line keeps them.
              </p>
            )}
          </div>
        )}
      </section>
      {file && (
        <Ask
          title="Restore this file?"
          yes="Restore"
          no="Keep what is here"
          danger
          busy="Restoring…"
          close={() => setFile(undefined)}
          submit={async () => {
            const answer = await act('POST', '/restore', { passphrase: file.passphrase, file: file.text })
            setDone((answer as { restored: { devices: number; address?: string; left_out: string[] } }).restored)
          }}
        >
          <p>It replaces the {count(state.devices.length, 'device')} on this server.</p>
        </Ask>
      )}
    </>
  )
}

const HOW_MEASURED =
  "How it was measured: ForestVPN's own test, fvpnq at both ends, two Linux virtual machines on one computer, 20 runs, without the post-quantum key. Processor time: version 0.24.0, December 2026. Between two real servers the line is often the limit, not the engine."

export function Engines({ state, live }: Props) {
  const { engine, load } = useEngine()
  const [remove, setRemove] = useState(false)
  if (state.server.host.exits_and_engines_off) return <HostOff />
  const using = state.networks.filter((n) => n.engine === 'fvpnq')
  const names = list(using.map((n) => n.title ?? n.name))
  return (
    <>
      <Back to="/settings">Settings</Back>
      <Head title="Engines" />
      <p className="intro">Your networks run on WireGuard, built into this server's kernel. fvpnq is a second engine, for links between Linux machines.</p>
      <section className="panel stack" aria-labelledby="fq">
        <h2 id="fq">
          fvpnq
        </h2>
        <h3>What it is good for</h3>
        <ul className="bul">
          <li>
            <b>More data for less processor time.</b> Between two Linux machines that both run fvpnq it moved 10.5 Gbit/s with 2 processors and 11.3 with 4. WireGuard in the kernel moved 4.7 and 3.9. For the same amount of data it needed less than half the processor time.
          </li>
          <li>
            <b>Against recording.</b> Between the same two ends a post-quantum key protects against somebody who stores the traffic today to decrypt it later.
          </li>
          <li>
            <b>A different look.</b> Obfuscation changes how the traffic looks. We have not proven that it passes any given national filter.
          </li>
          <li>
            <b>No WireGuard module.</b> It runs where the module cannot be installed. First try to install it:{' '}
            <a className="tap" href="#/check">
              see Check.
            </a>
          </li>
        </ul>
        <p className="note">{HOW_MEASURED}</p>
        <h3>What it costs</h3>
        <p>Made by ForestVPN. It runs as root on this server. wgrest works without it.</p>
        <p>Changing a live device can stop it for about 16 seconds.</p>
        <p>About 5.5 MB of memory in our test.</p>
        <h3>Facts</h3>
        {engine === undefined ? (
          <div className="skel" aria-busy="true" />
        ) : engine === null ? (
          <p>Could not load the engine. Nothing was changed.</p>
        ) : (
          <>
            <EngineFacts engine={engine} />
            {!engine.available ? (
              <State s={{ glyph: 'off', word: 'not available for this machine yet', more: '' }} />
            ) : engine.installed ? (
              <>
                <State s={{ glyph: 'ok', word: 'Installed', more: `, version ${engine.installed}` }} />
                <h3>Update</h3>
                <p>Download it again to get the newest version. Devices that use it can be offline for about 16 seconds. If the new one does not run, wgrest goes back to this one.</p>
                <Program engine={engine} live={live} done={load} />
                <Button onClick={() => setRemove(true)}>Remove</Button>
              </>
            ) : (
              <Program engine={engine} live={live} done={load} />
            )}
          </>
        )}
      </section>
      {remove && (
        <Ask
          title="Remove fvpnq?"
          yes="Remove"
          no="Keep it"
          danger
          close={() => setRemove(false)}
          submit={async () => {
            await act('DELETE', '/engine')
            load()
          }}
        >
          <p>
            {using.length > 0 && `${names} goes back to the built-in WireGuard. `}Devices keep their settings.
          </p>
        </Ask>
      )}
    </>
  )
}

const KINDS = { all: 'Everything', metrics: 'Metrics only' }

export function Tokens({ state }: Props) {
  const [add, setAdd] = useState(false)
  const [made, setMade] = useState<{ name: string; token: string }>()
  const [remove, setRemove] = useState<string>()
  const [kind, setKind] = useState('all')
  return (
    <>
      <Back to="/settings">Settings</Back>
      <Head title="Tokens" under="For programs that talk to this server.">
        <Button kind="main" icon="plus" onClick={() => setAdd(true)}>
          Make a token
        </Button>
      </Head>
      <div className="gap" />
      {made && (
        <div className="stack">
          <p>Copy it now. It is shown once.</p>
          <Copy value={made.token} said="Copy token" />
        </div>
      )}
      {state.tokens.length === 0 ? (
        <div className="empty">
          <h2>No tokens</h2>
          <p>Programs cannot log in.</p>
        </div>
      ) : (
        <Table caption="Tokens" heads={['Name', 'Kind', 'Made on', '']}>
          {state.tokens.map((t) => (
            <tr role="row" key={t.name}>
              <th role="rowheader" scope="row">
                <bdi>{t.name}</bdi>
              </th>
              <td role="cell">{KINDS[t.kind]}</td>
              <td role="cell">{day(t.made)}</td>
              <td role="cell" className="act">
                <Button aria-label={`Remove ${t.name}`} onClick={() => setRemove(t.name)}>
                  Remove
                </Button>
              </td>
            </tr>
          ))}
        </Table>
      )}
      <div className="gap" />
      <p>
        <a className="tap" href="https://github.com/suquant/wgrest/tree/master/docs/monitoring" rel="noreferrer">
          Grafana file and alert rules
        </a>
      </p>
      <p>
        <a className="tap" href="https://github.com/suquant/wgrest/blob/master/api/openapi.json" rel="noreferrer">
          Description of the API
        </a>
      </p>
      {add && (
        <Ask
          title="Make a token"
          yes="Make a token"
          busy="Making…"
          close={() => setAdd(false)}
          submit={async (data) => {
            const answer = await act('POST', '/tokens', { name: String(data.get('name')).trim(), kind })
            setMade((answer as { token: { name: string; token: string } }).token)
          }}
        >
          <Field label="Name" name="name" />
          <Radios legend="Kind" name="kind" value={kind} onChange={setKind} options={[['all', 'Everything'], ['metrics', 'Metrics only']]} />
        </Ask>
      )}
      {remove && (
        <Ask title={`Remove ${remove}?`} yes="Remove" no="Keep token" danger close={() => setRemove(undefined)} submit={() => act('DELETE', `/tokens/${encodeURIComponent(remove)}`)}>
          <p>Programs that use it cannot log in any more.</p>
        </Ask>
      )}
    </>
  )
}

const DATA = [
  ['Server private key, device public keys, shared keys, tunnel addresses, access, DNS', 'Disk, root only', 'Until removed'],
  ['Device name, person, note, end date', 'Disk, root only', 'Until removed. All but the name optional; a generated name is one click'],
  ['Admin names, password hashes, two-step secrets, token hashes', 'Disk, root only', 'Until removed'],
  ['Change log: time, admin, action, device id', 'Disk, root only', '90 days, at most 1,000 lines. After removal the line reads “a removed device”'],
  ['Open setup links: hash of the link, device, end time', 'Disk, root only', 'Until used or 24 h'],
  ['Exit files; the ForestVPN device identity if the exit or the app switch is on', 'Disk, root only', 'Until both are removed'],
  ['How many app devices use this server now', 'Memory only', 'Now'],
  ['Traffic history, last-seen times, current source addresses', 'Memory only', '24 h or until restart; a source address only while the device is connected'],
]

export function Data({ state }: Props) {
  // A hidden ForestVPN is named only while something of it may be stored.
  const hidden = state.server.hide_forestvpn && !state.apps.on && !state.exits.some((e) => e.id === 'forestvpn')
  const rows = hidden ? DATA.map(([what, ...rest]) => [what!.startsWith('Exit files') ? 'Exit files' : what!, ...rest]) : DATA
  return (
    <>
      <Back to="/settings">Settings</Back>
      <Head title="What this server stores" under={<>The same table as <span className="mono">wgrest about-data</span>.</>} />
      <div className="gap" />
      <Table caption="What is stored, where and how long" heads={['What', 'Where', 'How long']} kind="rows data">
        {rows.map(([what, where, long]) => (
          <tr role="row" key={what}>
            <th role="rowheader" scope="row">
              {what}
            </th>
            <td role="cell" className="full">
              {where}
            </td>
            <td role="cell" className="full">
              {long}
            </td>
          </tr>
        ))}
      </Table>
      <section className="part stack">
      <p>Never stored or logged: device private keys, source addresses, sites visited, DNS questions, addresses of visitors to this page, anything about who reads a setup link, names or addresses of app devices.</p>
      <p>A seized disk shows that this was a VPN server, the names you typed, public keys, end dates, 90 days of admin actions and the server key. It does not show who connected, from where, when, or what they opened.</p>
      <p>The hosting company can watch the server's traffic, a single server is not anonymity, and other programs' logs are not ours.</p>
      </section>
    </>
  )
}

