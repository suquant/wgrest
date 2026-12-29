// "How is this server set up?"

import { useState } from 'react'
import { ago, certificate, count, ipv6On, list, range } from '../lib/derive.ts'
import type { S } from '../lib/derive.ts'
import { session } from '../lib/http.ts'
import { secret } from '../lib/keys.ts'
import { act, logOut, quick, toast } from '../store.ts'
import { Ask, Banner, Copy, Fact, Field, Print, Qr, Radios } from '../ui.tsx'
import type { Option, Wrong } from '../ui.tsx'
import { Head } from './common.tsx'
import type { Props } from './common.tsx'

type Change = 'address' | 'port' | 'reachable' | 'certificate' | 'ipv6' | 'dns' | 'password' | 'twostep' | 'notices' | 'hide'

const setTheme = (value: string) => {
  if (value === 'system') localStorage.removeItem('theme')
  else localStorage.setItem('theme', value)
  dispatchEvent(new Event('theme'))
}

export function Settings({ state, live, now, route }: Props) {
  const asked = route.q.get('change')
  const [open, setOpen] = useState<Change | undefined>(asked === 'port' || asked === 'dns' || asked === 'address' ? asked : undefined)
  const [theme, chooseTheme] = useState(localStorage.getItem('theme') ?? 'system')
  const s = state.server
  const network = state.networks[0]
  const me = session.name()
  const change = (what: Change) => () => setOpen(what)
  const open_ = (to: string) => (
    <a className="do" href={`#/settings/${to}`} aria-label={`Open ${to}`}>
      Open
    </a>
  )
  const patch = (body: object) => act('PATCH', '/settings', body, s.etag)
  const two = state.admins.find((a) => a.name === me)?.two_step
  const named = certificate(s.certificate)
  // Behind a proxy the browser never sees this server's certificate.
  const behind = typeof s.certificate === 'object' && 'proxy' in s.certificate
  const up = live.upgrade
  return (
    <>
      <Head title="Settings" />
      {s.newer_version && (
        <Banner s="warn" title={`Version ${s.newer_version} fixes a security problem.`}>
          <p>
            Run <code className="mono">wgrest upgrade</code> on the server. Devices stay connected.
          </p>
        </Banner>
      )}
      {up && <Banner title={up.kept ? `Upgraded to ${up.to} at ${new Date(up.at * 1000).toTimeString().slice(0, 5)}. Devices stayed connected.` : `${up.to} did not start. ${up.from} is back and devices are connected.`} />}
      <section className="part">
        <h2>Server</h2>
        <dl className="facts">
          <Fact term="Address" change={change('address')}>
            <span className="mono">{s.address ?? 'Not set'}</span>
          </Fact>
          {network && (
            <Fact term="Port" change={change('port')}>
              <span className="mono">{network.port}</span>, UDP
            </Fact>
          )}
          <Fact term="Reachable from" change={change('reachable')}>
            {s.reachable === 'vpn' ? 'Only through the VPN' : 'Anywhere'}
          </Fact>
          {!s.openwrt && (
            <Fact term="Certificate" change={change('certificate')}>
              {named ?? 'Self-made. Your browser warns because this server made its own certificate.'}
              {s.served && !behind && (
                <>
                  {' '}
                  Fingerprint: <Print>{s.served.fingerprint}</Print>
                </>
              )}
            </Fact>
          )}
          <Fact term="IPv6" change={s.no_ipv6 ? undefined : change('ipv6')}>
            {ipv6On(s) ? 'On' : `${s.no_ipv6 ? "Not available: this machine's kernel has no IPv6" : 'Off'}. Devices use IPv4 only. Their own IPv6 does not go beside the VPN.`}
          </Fact>
          <Fact term="DNS for new devices" change={change('dns')}>
            <span className="mono">{s.dns === 'server' ? 'This server' : s.dns.address}</span>
          </Fact>
          <Fact term="Networks" act={open_('networks')}>
            {state.networks.length === 1 ? `One network, ${network?.title ?? network?.name}` : count(state.networks.length, 'network')}
          </Fact>
        </dl>
      </section>
      <section className="part">
        <h2>Logins</h2>
        <dl className="facts">
          <Fact term="Your password" change={change('password')}>
            Set
          </Fact>
          <Fact term="Two-step codes" change={change('twostep')}>
            {two ? 'On' : 'Off'}
          </Fact>
          <Fact term="Admins" act={open_('admins')}>
            {list(state.admins.map((a) => a.name))}
          </Fact>
          <Fact term="Tokens" act={open_('tokens')}>
            {count(state.tokens.length, 'token')}
          </Fact>
          <Fact
            term="Log out"
            act={
              <button className="do" type="button" onClick={() => quick(act('POST', '/logout').finally(() => logOut('asked')))}>
                Log out
              </button>
            }
          >
            Signed in as <bdi>{me}</bdi>
          </Fact>
        </dl>
      </section>
      <section className="part">
        <h2>Upkeep</h2>
        <dl className="facts">
          <Fact term="Version">
            {s.version}, installed {ago(now - s.installed)} ago
          </Fact>
          <Fact term="Security notices" change={change('notices')}>
            {s.security_notice ? 'On. Asks GitHub once a day' : 'Off. When on, asks GitHub once a day'}
          </Fact>
          <Fact term="Backup" act={open_('backup')}>
            One file to move everything
          </Fact>
          <Fact term="Change log" act={open_('log')}>
            Who changed what
          </Fact>
        </dl>
      </section>
      <section className="part">
        <h2>More</h2>
        <dl className="facts">
          {!s.hide_forestvpn && !s.host.exits_and_engines_off && (
            <Fact term="Engines" act={open_('engines')}>
              The programs that run a network
            </Fact>
          )}
          {s.hide_forestvpn ? (
            <Fact term="ForestVPN" label="Show again" change={() => quick(patch({ hide_forestvpn: false }))}>
              ForestVPN is hidden
            </Fact>
          ) : (
            <Fact term="Hide ForestVPN" label="Hide" change={change('hide')}>
              Takes its offers away
            </Fact>
          )}
          <Fact term="What this server stores" act={open_('data')}>
            What a stranger would find
          </Fact>
          <div>
            <dt id="theme">Theme</dt>
            <dd>
              <span className="themes" role="radiogroup" aria-labelledby="theme">
                {['system', 'light', 'dark'].map((v) => (
                  <label className="pick" key={v}>
                    <input type="radio" name="theme" value={v} checked={v === theme} onChange={() => (chooseTheme(v), setTheme(v))} />
                    <span>{v.charAt(0).toUpperCase() + v.slice(1)}</span>
                  </label>
                ))}
              </span>
            </dd>
          </div>
        </dl>
      </section>
      {open && <Edit what={open} state={state} two={!!two} close={() => setOpen(undefined)} patch={patch} />}
    </>
  )
}

function Edit({ what, state, two, close, patch }: { what: Change; state: S['StateDoc']; two: boolean; close: () => void; patch: (body: object) => Promise<unknown> }) {
  const s = state.server
  // None on a server whose WireGuard is still to be taken over; only the port needs one.
  const network = state.networks[0]
  const [choice, setChoice] = useState<string>(what === 'reachable' ? s.reachable : what === 'ipv6' ? (s.ipv6 ? 'on' : 'off') : what === 'notices' ? (s.security_notice ? 'on' : 'off') : what === 'dns' && s.dns === 'server' ? 'server' : 'address')
  const [fresh] = useState(secret)
  const proxy = typeof s.certificate === 'object' && 'proxy' in s.certificate ? s.certificate.proxy : undefined
  const [way, setWay] = useState(proxy ? 'proxy' : 'trusted')
  const affected = state.devices.filter((d) => d.status !== 'ended').length
  const text = (data: FormData, key: string) => String(data.get(key) ?? '').trim()
  const base = { close, yes: 'Save', busy: 'Saving…' }
  const moved = (
    <p>
      {count(affected, 'device uses', 'devices use')} <span className="mono">{s.address}</span>. After this each needs one line changed in the WireGuard app, no new code.
    </p>
  )
  switch (what) {
    case 'address':
      return (
        <Ask {...base} title="Address" yes="Change address" submit={(d) => patch({ address: text(d, 'address') })}>
          {moved}
          <Field label="Address" name="address" mono defaultValue={s.address ?? ''} />
        </Ask>
      )
    case 'port':
      return !network ? null : (
        <Ask {...base} title="Port" yes="Change port" submit={(d) => act('PATCH', `/networks/${network.name}`, { port: Number(text(d, 'port')) }, network.etag)}>
          {moved}
          <Field label="Port" name="port" mono inputMode="numeric" defaultValue={network.port} />
        </Ask>
      )
    case 'reachable':
      return (
        <Ask {...base} title="Reachable from" submit={() => patch({ reachable: choice })}>
          <Radios legend="Reachable from" name="reachable" value={choice} onChange={setChoice} options={[['anywhere', 'Anywhere'], ['vpn', 'Only through the VPN']]} />
          {choice === 'vpn' && (
            <p>
              The page answers no one else. If the VPN breaks, use the command line. The certificate becomes the server's own again.
              {s.served && (
                <>
                  {' '}
                  Fingerprint: <Print>{s.served.fingerprint}</Print>
                </>
              )}
            </p>
          )}
        </Ask>
      )
    case 'certificate':
      return (
        <Ask {...base} title="Certificate" {...(way === 'trusted' && { yes: 'Get certificate', busy: 'Asking…' })} submit={(d) => {
          const name = text(d, 'name')
          if (way === 'own') return patch({ certificate: 'own' })
          if (way === 'trusted') return act('POST', '/certificate', /^[\d.]+$|:/.test(name) ? { address: name } : { name })
          const from = range(text(d, 'from'))
          if (!from) return Promise.reject({ code: 'range_invalid', field: 'from', text: 'Type the IP address of the proxy, not its name or a whole network.' })
          return patch({ certificate: { proxy: { name, from } } })
        }}>
          <Radios legend="What your browser sees" name="way" value={way} onChange={setWay} options={[
            ['trusted', "A trusted one from Let's Encrypt", 'The name or address then appears in a public certificate log.'],
            ['proxy', 'That of a proxy', 'For Caddy, Traefik or nginx in another container or on another machine.'],
            ...(s.certificate === 'own' ? [] : [['own', "The server's own", 'Your browser warns because this server makes it itself.'] as Option]),
          ]} />
          {way === 'trusted' && <Field key="trusted" label="Name or address" name="name" mono defaultValue={s.address ?? ''} />}
          {way === 'proxy' && (
            <>
              <Field key="proxy" label="Name of the page at the proxy" name="name" mono placeholder="dash.example.net" defaultValue={proxy?.name ?? ''} />
              <Field label="IP address of the proxy" name="from" mono placeholder="172.20.0.5" defaultValue={proxy?.from ?? ''} hint="Whatever connects from there is believed about who is visiting." />
            </>
          )}
        </Ask>
      )
    case 'ipv6':
    case 'notices': {
      const title = what === 'ipv6' ? 'IPv6' : 'Security notices'
      return (
        <Ask {...base} title={title} submit={() => patch(what === 'ipv6' ? { ipv6: choice === 'on' } : { security_notice: choice === 'on' })}>
          <Radios legend={title} name={what} value={choice} onChange={setChoice} options={[['on', 'On'], ['off', 'Off']]} />
          <p>{what === 'ipv6' ? "When it is off, devices use IPv4 only. Their own IPv6 does not go beside the VPN. Takes effect with their next code." : 'When on, asks GitHub once a day.'}</p>
        </Ask>
      )
    }
    case 'dns':
      return (
        <Ask {...base} title="DNS for new devices" submit={(d) => patch({ dns: choice === 'server' ? 'server' : { address: text(d, 'dns') } })}>
          <Radios legend="DNS for new devices" name="kind" value={choice} onChange={setChoice} options={[['server', "This server's own"], ['address', 'An address']]} />
          {choice === 'address' && <Field label="DNS address" name="dns" mono defaultValue={s.dns === 'server' ? '' : s.dns.address} />}
        </Ask>
      )
    case 'password':
      return (
        <Ask {...base} title="Your password" submit={async (d) => {
          const next = String(d.get('new'))
          if (next.length < 12) throw { code: 'password_short', field: 'new', text: 'Use at least 12 characters.' } satisfies Wrong
          await act('PUT', '/password', { current: String(d.get('current')), new: next })
          toast('Saved')
        }}>
          <Field label="Current password" name="current" type="password" autoComplete="current-password" />
          <Field label="New password" name="new" type="password" autoComplete="new-password" />
          <p>Other open logins of yours end now.</p>
        </Ask>
      )
    case 'twostep':
      return two ? (
        <Ask {...base} title="Turn off two-step codes" yes="Turn off" busy="Turning off…" submit={(d) => act('DELETE', '/two-step', { code: text(d, 'code') })}>
          <Field label="Code from your app" name="code" inputMode="numeric" autoComplete="one-time-code" />
        </Ask>
      ) : (
        <Ask {...base} title="Two-step codes" yes="Turn on" busy="Checking…" submit={(d) => act('PUT', '/two-step', { secret: fresh, code: text(d, 'code') })}>
          <TwoStep secret={fresh} name={session.name()} />
        </Ask>
      )
    case 'hide':
      return (
        <Ask {...base} title="Hide ForestVPN?" yes="Hide" busy="Hiding…" submit={() => patch({ hide_forestvpn: true })}>
          <p>Its rows on Exits, the question in Add device, the line beside a fault and the page Engines go away. What is on stays until you turn it off.</p>
        </Ask>
      )
  }
}

export function TwoStep({ secret, name }: { secret: string; name: string }) {
  return (
    <>
      <p className="dim">Scan this with your code app, or type the key into it.</p>
      <Qr small text={`otpauth://totp/${encodeURIComponent(name || 'login')}?secret=${secret}`} label="Code to scan with your code app" />
      <Copy value={secret} said="Copy the key" />
      <Field label="Code from your app" name="code" inputMode="numeric" autoComplete="one-time-code" />
    </>
  )
}

