// "Which step is broken?"

import { useState } from 'react'
import type { ReactNode } from 'react'
import { ago, appWords, checkWords, count, fileName, firewallCommands, ipv6On } from '../lib/derive.ts'
import type { CheckContext, S, Values } from '../lib/derive.ts'
import { request } from '../lib/http.ts'
import { act, quick, toast } from '../store.ts'
import { Banner, Button, Copy, Icon, save, useTry } from '../ui.tsx'
import { Head, Link, appPossible, name } from './common.tsx'
import { moveAll } from './exits.tsx'
import type { Props } from './common.tsx'

const SERVER_STEPS = ['engine', 'port', 'forwarding', 'other_firewalls', 'nat']
const FIXES: Record<string, [S['FixStep'], string]> = {
  engine_stopped: ['engine', 'Start it'],
  forwarding_off: ['forwarding', 'Turn on forwarding'],
  dropped_by: ['other_firewalls', 'Add the rules'],
  nat_missing: ['nat', 'Put it back now'],
}

export const context = (state: S['StateDoc'], one: boolean): CheckContext => {
  const dns = state.server.dns
  return {
    port: state.networks[0]?.port ?? 51820,
    leaves: state.server.leaves_from ?? state.server.address ?? '',
    lan: state.server.lan_address ?? '',
    resolver: dns === 'server' ? 'This server' : dns.address,
    openwrt: state.server.openwrt,
    container: state.server.container,
    ipv6: ipv6On(state.server),
    one,
  }
}

/** Run by a press only: the check sends packets. */
export function Check({ state, live, now, route }: Props) {
  const t = useTry()
  const device = state.devices.find((d) => d.id === route.q.get('device'))
  const check = live.check
  const run = () => void t.run(() => act('POST', '/check', { device: device?.id }))
  const c = context(state, !!device)
  const steps = (check?.steps ?? []).filter((s) => s.step !== 'apps' || state.apps.on)
  // Only a server step cuts the line: what comes after it is one dashed stop.
  const cut = steps.findIndex((s) => s.result === 'broken' && SERVER_STEPS.includes(s.step))
  const reached = cut < 0 ? steps : steps.slice(0, cut + 1)
  // The exits are one step on the page, however many there are.
  const after = new Set(steps.slice(reached.length).map((s) => s.step).filter((s) => !reached.some((r) => r.step === s))).size
  const exits = reached.filter((s) => s.step === 'exit')
  const first = reached.find((s) => s.result === 'broken')
  const exitLabel = (s: S['CheckStep']) => (s.exit && s.exit !== 'direct' ? { ...s, exit: name(state, live, s.exit) } : s)
  const running = check?.running || t.busy
  const l = device && live.devices[device.id]
  // One filled button: the first broken step's way out, or Run check when it has none.
  const firstCode = first && 'code' in first ? first.code : undefined
  const hasWay =
    !!firstCode &&
    ((!!FIXES[firstCode] && !(c.container && (firstCode === 'forwarding_off' || firstCode === 'dropped_by'))) ||
      ['port_taken', 'address_clash', 'dns_no_answer', 'exit_no_answer'].includes(firstCode) ||
      (firstCode === 'no_packets' && !!state.server.host.firewall_help))

  const glyph = (s: S['CheckStep']) =>
    s.result === 'fine' ? 'ok' : s.result === 'broken' ? 'bad' : s.result === 'warn' ? 'warn' : 'off'

  const item = (step: S['CheckStep'], branch = false): ReactNode => {
    const s = exitLabel(step)
    const g = glyph(s)
    const code = 'code' in s ? s.code : undefined
    let words = checkWords(s, c)
    if (step.step === 'apps' && live.apps) {
      const app = appWords(live.apps)
      words =
        live.apps.state === 'on'
          ? { title: words.title, text: `${live.apps.using === 0 ? 'Nobody uses' : count(live.apps.using, 'device uses', 'devices use')} it now.` }
          : { title: app.head, text: app.text }
    }
    // A container cannot change its host's forwarding or firewall.
    const host = c.container && (code === 'forwarding_off' || code === 'dropped_by')
    const fix = code && !host ? FIXES[code] : undefined
    const main = step === first
    const kind = main ? 'main' : ''
    const values = ('values' in s ? s.values : undefined) as Values | undefined
    const network = state.networks[0]?.name ?? 'wg0'
    const line = appPossible(state) && step.step === 'port' && (code === 'no_packets' || code === 'no_public_address')
    return (
      <li key={`${s.step}${s.exit ?? ''}`} className={branch ? 'branch' : undefined} data-s={g} data-cut={!branch && cut >= 0 && step === reached[cut] ? true : undefined}>
        {s.result === 'running' ? <span className="spin" /> : <Icon id={g === 'off' ? 'off' : g} />}
        <h3>{words.title}</h3>
        {words.text && <p>{words.text}</p>}
        {code === 'module_missing' && !c.container && values?.command && <Copy value={String(values.command)} />}
        {code === 'module_missing' && !c.container && !state.server.hide_forestvpn && !state.server.host.exits_and_engines_off && (
          <p>
            Cannot install it?{' '}
            <a className="tap" href="#/settings/engines">
              See Engines.
            </a>
          </p>
        )}
        {host && <p>Run this on the host:</p>}
        {code === 'forwarding_off' && c.container && (
          <>
            <Copy
              value={
                (c.ipv6
                  ? `printf 'net.ipv6.conf.${values?.uplink ?? 'eth0'}.accept_ra=2\\nnet.ipv4.ip_forward=1\\nnet.ipv6.conf.all.forwarding=1\\n'`
                  : "printf 'net.ipv4.ip_forward=1\\n'") + ' | sudo tee /etc/sysctl.d/99-wgrest.conf && sudo sysctl --system'
              }
            />
          </>
        )}
        {code === 'dropped_by' && (
          <Copy value={firewallCommands(values?.name, network, values?.uplink ?? 'eth0', c.port)} />
        )}
        <div className="acts">
          {fix && (
            <Button
              kind={kind}
              onClick={() =>
                quick(act('POST', '/check/fix', { step: fix[0] }).then(() => act('POST', '/check', { device: device?.id })))
              }
            >
              {fix[1]}
            </Button>
          )}
          {code === 'large_packets_lost' && values?.bytes !== undefined && (
            <Button kind={kind} onClick={() => quick(act('POST', '/check/fix', { step: 'mtu' }))}>
              Set MTU to {values.bytes}
            </Button>
          )}
          {code === 'no_packets' && state.server.host.firewall_help && (
            <a className={`btn ${kind}`} href={state.server.host.firewall_help} rel="noreferrer">
              Firewall help
            </a>
          )}
          {code === 'port_taken' && (
            <Link to="/settings?change=port" kind={kind}>
              Change port
            </Link>
          )}
          {code === 'address_clash' && (
            <Link to="/settings/networks" kind={kind}>
              Change range
            </Link>
          )}
          {code === 'dns_no_answer' && (
            <Link to="/settings?change=dns" kind={kind}>
              Choose another DNS
            </Link>
          )}
          {code === 'exit_no_answer' && (
            <Link to={`/exits/view?id=${step.exit}&change=move`} kind={kind}>
              Choose another exit
            </Link>
          )}
          {code === 'free_used_up' && (
            <>
              <Button onClick={() => quick(moveAll(state, 'forestvpn', 'direct'), 'Moved to Direct')}>Use Direct</Button>
              <Link to="/exits/view?id=forestvpn&change=move">Choose another exit</Link>
              <Button onClick={() => toast('Waiting. The devices stay blocked until then.')}>Wait</Button>
            </>
          )}
        </div>
        {line &&
          (state.apps.on ? (
            <p className="note">
              This server is ready for the ForestVPN app, which needs no open port. <a className="tap" href="#/devices/add?with=app">Show the steps</a>
            </p>
          ) : (
            <p className="note">
              {code === 'no_packets' ? 'If you cannot open the port, the ForestVPN app reaches this server without one, with a free account.' : 'The ForestVPN app can too, and to this same server, with a free account.'}{' '}
              <a className="tap" href="#/devices/add?with=app">
                Use the ForestVPN app
              </a>
            </p>
          ))}
      </li>
    )
  }

  return (
    <div className="sheet-col">
      <Head
        title="Check"
        under={
          <span role="status">
            {running ? 'Checking…' : first ? checkWords(exitLabel(first), c).title : check ? `${check.passive ? 'Seen without a test, ' : 'Tested '}${ago(now - check.at)} ago` : ''}
          </span>
        }
      >
        <Button kind={hasWay ? '' : 'main'} busy={running && 'Checking…'} onClick={run}>
          Run check
        </Button>
      </Head>
      <div className="t3">
        <p className="note">
          Follows the traffic step by step. Sends one DNS question to <span className="mono">{c.resolver}</span> and test packets through each exit.
        </p>
        {!running && check && !check.passive && !first && steps.every((s) => s.result !== 'warn') && (
          <Banner title="Everything on this server works">
            <p>If one device still has no internet, open that device and check it there.</p>
          </Banner>
        )}
      </div>
      {t.wrong && <p className="err">{t.wrong.text}</p>}
      <h2 className="sr">Steps</h2>
      <ol className="path t5" aria-label="Steps of the traffic">
        {device && (
          <li data-s={l?.state === 'online' ? 'ok' : 'off'}>
            <Icon id={l?.state === 'online' ? 'ok' : 'seen'} />
            <h3>
              {l?.state === 'online' && l.handshake
                ? `${device.name} reaches this server, ${ago(now - l.handshake)} ago`
                : `Nothing from ${device.name}${l?.handshake ? ` for ${ago(now - l.handshake)}` : ' yet'}. The server cannot see why. Check its switch and its internet.`}
            </h3>
          </li>
        )}
        {reached.map((s) => {
          if (s.step === 'device') return null
          if (s.step !== 'exit') return item(s)
          if (s !== exits[0]) return null
          const worst = exits.some((e) => e.result === 'broken') ? 'bad' : 'ok'
          return (
            <li className="fork" data-s={worst} key="exits">
              <Icon id={worst} />
              <h3>Exits</h3>
              <ul>{exits.map((e) => item(e, true))}</ul>
            </li>
          )
        })}
        {after > 0 && (
          <li data-s="off">
            <Icon id="off" />
            <h3>
              {after} more {after === 1 ? 'step' : 'steps'}, not reached
            </h3>
          </li>
        )}
      </ol>
      <section className="part">
        <h2>Report for support</h2>
        <p className="dim">Contains no keys, names or addresses.</p>
        <div className="acts t3">
          <Button icon="file" onClick={() => quick(request<string>('GET', '/check/report').then((report) => save(fileName('report', 'txt'), report)))}>
            Save report
          </Button>
        </div>
      </section>
    </div>
  )
}
