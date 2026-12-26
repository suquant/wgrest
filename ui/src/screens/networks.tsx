// What runs, and a file found on the server.

import { useState } from 'react'
import { clock, count, list, sentence } from '../lib/derive.ts'
import type { S } from '../lib/derive.ts'
import { act, quick, toast } from '../store.ts'
import { go } from '../router.ts'
import { Ask, Button, Check, Fact, Field, Form, Radios, State, useTry } from '../ui.tsx'
import { Back, Head, Read, Table, useRead } from './common.tsx'
import type { Props } from './common.tsx'

const engineName = (e: string) => (e === 'fvpnq' ? 'fvpnq' : 'WireGuard')

export function Networks({ state }: Props) {
  const [add, setAdd] = useState(false)
  const files = useRead<S['FoundDoc'][]>('/files', state.revision)
  const found = files.data?.filter((f) => !f.ours) ?? []
  return (
    <>
      <Back to="/settings">Settings</Back>
      <Head title="Networks" under={count(state.networks.length, 'network')}>
        <Button kind="main" icon="plus" onClick={() => setAdd(true)}>
          Add network
        </Button>
      </Head>
      {state.networks.length > 0 && (
        <Table caption="Networks" heads={['Name', 'State', 'Port', 'Range', 'Engine', 'Devices']} kind="t4">
          {state.networks.map((n) => (
            <tr role="row" key={n.name}>
              <th role="rowheader" scope="row">
                <a href={`#/settings/networks/view?id=${n.name}`}>{n.title ?? n.name}</a>
              </th>
              <td role="cell" className="full">
                <State s={{ glyph: n.stopped ? 'off' : 'ok', word: n.stopped ? 'Off' : 'On', more: '' }} />
              </td>
              <td role="cell">UDP {n.port}</td>
              <td role="cell">
                <span className="mono">{n.address4}</span>
              </td>
              <td role="cell">{engineName(n.engine)}</td>
              <td role="cell">{count(state.devices.filter((d) => d.network === n.name).length, 'device')}</td>
            </tr>
          ))}
        </Table>
      )}
      <div className="gap" />
      {found.map((f) => (
        <p key={f.file}>
          Found on this server: <span className="mono">{f.file}.conf</span>{' '}
          <a className="tap" href={`#/settings/networks/view?file=${f.file}`}>
            Look at it
          </a>
        </p>
      ))}
      {add && <AddNetwork close={() => setAdd(false)} />}
    </>
  )
}

export function AddNetwork({ close }: { close: () => void }) {
  return (
    <Ask
      title="Add network"
      yes="Add network"
      busy="Saving…"
      close={close}
      submit={(data) => {
        const text = (key: string) => String(data.get(key)).trim()
        return act('POST', '/networks', { title: text('title') || undefined, port: Number(text('port')) || undefined, range: text('range') || undefined })
      }}
    >
      <Field label="Name" name="title" />
      <Field label="Port" name="port" mono inputMode="numeric" />
      <Field label="Range" name="range" mono />
    </Ask>
  )
}

export function Network(props: Props) {
  const file = props.route.q.get('file')
  return file ? <File {...props} file={file} /> : <One {...props} />
}

function One({ state, live, route }: Props) {
  const [open, setOpen] = useState<'engine' | 'range' | 'stop' | null>(null)
  const n = state.networks.find((x) => x.name === route.q.get('id'))
  const [engine, setEngine] = useState<string>(n?.engine ?? 'wireguard')
  if (!n) return <p>This network does not exist any more.</p>
  const devices = state.devices.filter((d) => d.network === n.name)
  const change = live.changed.find((c) => c.file === n.name)
  const offer = !state.server.host.exits_and_engines_off && (!state.server.hide_forestvpn || n.engine === 'fvpnq')
  const save_ = (body: object) => act('PATCH', `/networks/${n.name}`, body, n.etag)
  return (
    <>
      <Back to="/settings/networks">Networks</Back>
      <div className="head">
        <div>
          <h1>{n.title ?? n.name}</h1>
          <State s={n.stopped ? { glyph: 'off', word: 'Off', more: '' } : { glyph: 'ok', word: 'On', more: '' }} />
        </div>
        {n.stopped ? (
          <Button kind="main" onClick={() => quick(act('POST', `/networks/${n.name}/start`), 'Started')}>
            Start
          </Button>
        ) : (
          <Button onClick={() => setOpen('stop')}>Stop</Button>
        )}
      </div>
      {change && (
        <a className="tap" href={`#/settings/networks/view?file=${change.file}`}>
          Changed outside wgrest
        </a>
      )}
      <dl className="t5 facts">
        <Fact term="File name">
          <span className="mono">{n.name}.conf</span>
        </Fact>
        <Fact term="Port">
          <span className="mono">{n.port}</span>, UDP
        </Fact>
        <Fact term="Range" change={() => setOpen('range')}>
          <span className="mono">{n.address4}</span>
        </Fact>
        <Fact term="Engine" change={offer ? () => setOpen('engine') : undefined}>
          {engineName(n.engine)}
        </Fact>
        <Fact term="Devices">{count(devices.length, 'device')}</Fact>
      </dl>
      {open === 'range' && (
        <Ask title="Change range" yes="Save" busy="Saving…" close={() => setOpen(null)} submit={(d) => save_({ range: String(d.get('range')).trim() })}>
          <p>The devices have to scan a new code after this.</p>
          <Field label="Range" name="range" mono defaultValue={n.address4} />
        </Ask>
      )}
      {open === 'engine' && (
        <Ask title="Change engine" yes="Save" busy="Saving…" close={() => setOpen(null)} submit={() => save_({ engine })}>
          <Radios legend="Engine" name="engine" value={engine} onChange={setEngine} options={[['wireguard', 'WireGuard'], ['fvpnq', 'fvpnq, by ForestVPN']]} />
          <p>Devices can lose their connection for about 16 seconds. They keep their settings and need no new code.</p>
        </Ask>
      )}
      {open === 'stop' && (
        <Ask title={`Stop ${n.title ?? n.name}?`} yes="Stop" no="Keep it on" danger close={() => setOpen(null)} submit={() => act('POST', `/networks/${n.name}/stop`)}>
          <p>{count(devices.length, 'device loses', 'devices lose')} their connection.</p>
        </Ask>
      )}
    </>
  )
}

const EDITS: Record<S['EditKind'], string> = {
  device_added: 'added',
  device_removed: 'removed',
  device_changed: 'changed',
  network_changed: 'network changed',
  exit_changed: 'exit changed',
  settings_changed: 'settings changed',
}
const edits = (all: S['Edit'][]) =>
  list(
    Object.entries(all.reduce<Record<string, number>>((n, e) => ((n[e.kind] = (n[e.kind] ?? 0) + 1), n), {})).map(([kind, n]) =>
      kind.startsWith('device') ? `${count(n, 'device')} ${EDITS[kind as S['EditKind']]}` : EDITS[kind as S['EditKind']],
    ),
  )

function File({ state, live, file }: Props & { file: string }) {
  const changed = live.changed.find((c) => c.file === file)
  // The server shows a file only while it differs from what it knows: one that was never
  // taken over, or one that was edited. Of our own unchanged file there is nothing to ask.
  const differs = !!changed || !state.networks.some((n) => n.name === file)
  const read = useRead<S['FoundDoc']>(differs ? `/files/${file}` : null, changed?.at)
  const t = useTry()
  const broken = read.data?.broken
  return (
    <div className="sheet-col stack">
      <Back to="/settings/networks">Networks</Back>
      <h1 className="mono">{file}.conf</h1>
      {!differs && <p>Nothing in this file has been changed.</p>}
      {differs && <Read read={read} what={`${file}.conf`}>
        {() => {
          const found = read.data!
          const seen = found.seen ?? ''
          const decide = (what: 'apply' | 'undo') => () => void t.run(() => act('POST', `/files/${file}/${what}`, { seen }).then(() => toast(what === 'apply' ? 'Applied' : 'Undone')))
          return (
            <>
              {!broken && <p>{count(found.devices.length + found.unnamed, 'device')}{found.unnamed > 0 && `, ${found.unnamed} without a name`}</p>}
              {broken && <p className="err">{sentence(broken.code, { line: broken.line, file: `${file}.conf` })}</p>}
              {changed ? (
                <>
                  <p>
                    {file}.conf was changed outside wgrest at {clock(changed.at)}: {edits(changed.edits)}.
                  </p>
                  <div className="acts">
                    {!broken && (
                      <Button kind="main" busy={t.busy && 'Saving…'} onClick={decide('apply')}>
                        Apply
                      </Button>
                    )}
                    <Button onClick={decide('undo')}>Undo</Button>
                  </div>
                </>
              ) : (
                !broken && <p>Nothing in this file has been changed.</p>
              )}
              {t.wrong && <p className="err">{t.wrong.text}</p>}
              {!found.ours && !broken && (
                <Form
                  wrong={t.wrong}
                  submit={(data) =>
                    void t.run(async () => {
                      if (data.getAll('command').length < found.commands.length) throw { text: 'Tick each command: wgrest will not run it.' }
                      await act('POST', `/files/${file}/adopt`, { seen_commands: data.getAll('command') })
                      go('/devices')
                    })
                  }
                >
                  {found.commands.length > 0 && (
                    <>
                      <h2>This file runs its own commands</h2>
                      <p>wgrest keeps these lines but never runs them. It opens the port and gives your devices the internet itself. If one does something else, set that up outside wgrest. Tick each to go on.</p>
                      <fieldset>
                        <legend className="sr">Commands in the file</legend>
                        {found.commands.map((c) => (
                          <Check key={c} name="command" value={c} label={<span className="mono">{c}</span>} />
                        ))}
                      </fieldset>
                    </>
                  )}
                  <Button type="submit" kind="main" busy={t.busy && 'Saving…'}>
                    Look after this network
                  </Button>
                </Form>
              )}
              {broken ? null : found.devices.length + found.unnamed === 0 ? (
                <p>No devices in this file.</p>
              ) : (
                <ul className="devs">
                  {found.devices.map((d, i) => (
                    <li key={i}>
                      <bdi>{d}</bdi>
                    </li>
                  ))}
                </ul>
              )}
            </>
          )
        }}
      </Read>}
    </div>
  )
}
