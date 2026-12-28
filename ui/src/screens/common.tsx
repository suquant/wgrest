// What more than one screen of the app uses.

import { useCallback, useContext, useEffect, useState } from 'react'
import type { ReactNode } from 'react'
import { clock, count, exitName, homeOnly, sentence, sorted } from '../lib/derive.ts'
import type { S } from '../lib/derive.ts'
import { request } from '../lib/http.ts'
import { Banner, Button, Frozen, Icon } from '../ui.tsx'
import type { Route } from '../router.ts'

export type Props = { state: S['StateDoc']; live: S['Live']; now: number; route: Route }

export const Head = ({ title, under, children }: { title: ReactNode; under?: ReactNode; children?: ReactNode }) => (
  <div className="head">
    <div>
      <h1>{title}</h1>
      {under && <p>{under}</p>}
    </div>
    {children}
  </div>
)

export const Back = ({ to, children }: { to: string; children: ReactNode }) => (
  <a className="back" href={`#${to}`}>
    {children}
  </a>
)

export const Link = ({ to, kind = '', icon, children, label }: { to: string; kind?: string; icon?: string; children: ReactNode; label?: string }) => {
  const frozen = useContext(Frozen)
  return (
    <a className={`btn ${kind}`} href={frozen ? undefined : `#${to}`} aria-disabled={frozen || undefined} aria-label={label}>
      {icon && <Icon id={icon} />}
      {children}
    </a>
  )
}

export const HomeOnly = ({ address }: { address?: string | null }) =>
  homeOnly(address) && (
    <p className="note">
      Devices look for this server at <span className="mono">{address}</span>, which works only in its own network, such as at home. For use elsewhere, first set its public name or address.{' '}
      <a className="tap" href="#/settings?change=address">
        Set the address
      </a>
    </p>
  )

/** In place of "Add device" while there is no network for one. */
export const NoNetwork = () => (
  <>
    <Back to="/devices">All devices</Back>
    <div className="narrow stack">
      <h1>Add device</h1>
      <p>{sentence('no_network')}</p>
      <Link to="/settings/networks" kind="main">
        Add network
      </Link>
    </div>
  </>
)

export const Gone = ({ exit }: { exit?: boolean }) => (
  <div className="empty">
    <h2>{exit ? 'This exit does not exist any more.' : 'This device does not exist any more. Somebody may have removed it.'}</h2>
    <a className="btn" href={exit ? '#/exits' : '#/devices'}>
      {exit ? 'All exits' : 'All devices'}
    </a>
  </div>
)

/** The banner of an exit that does not answer: for all its devices, or for the one of this page. */
export function ExitDown({ state, live, exit, one, children }: { state: S['StateDoc']; live: S['Live']; exit: string; one?: boolean; children: ReactNode }) {
  const down = live.exits[exit]
  const since = down?.state === 'no_answer' ? down.since : undefined
  const devices = state.devices.filter((d) => d.exit === exit && live.devices[d.id]?.state === 'no_internet').length
  return (
    <Banner s="bad" title={`Exit ${name(state, live, exit)} does not answer`} acts={children}>
      <p>
        {one ? `Since ${since ? clock(since) : '–'}. ` : `${count(devices, 'device has', 'devices have')} no internet since ${since ? clock(since) : '–'}. `}
        Block is on, so nothing of {one ? 'it' : 'theirs'} leaves from this server's address.
      </p>
    </Banner>
  )
}

export const HostOff = () => <Banner title="Turned off by your provider.">Exits and engines are not available on this server.</Banner>

export const name = (state: S['StateDoc'], live: S['Live'], exit: string) => exitName(exit, state.exits, live.forestvpn?.tier)

/** Devices with what the server says about each, in the order of the list. */
export const rows = (state: S['StateDoc'], live: S['Live']) =>
  sorted(state.devices.map((device) => ({ device, live: live.devices[device.id], name: device.name, person: device.person, state: live.devices[device.id]?.state ?? '' })))

/** The ForestVPN app can reach this server, and the page may say so. */
export const appPossible = (state: S['StateDoc']) => state.apps.possible && !state.server.hide_forestvpn && !state.server.host.exits_and_engines_off


/** A read that says when it failed; a failed read is never an empty list. No path, no read. */
export function useRead<T>(path: string | null, again?: unknown) {
  const [data, setData] = useState<T>()
  const [failed, setFailed] = useState(false)
  const load = useCallback(() => {
    setFailed(false)
    if (path === null) return
    request<T>('GET', path).then(setData, () => setFailed(true))
  }, [path])
  useEffect(load, [load, again])
  return { data, failed, load }
}

export const Read = ({ read, what, children }: { read: { data: unknown; failed: boolean; load: () => void }; what: string; children: () => ReactNode }) =>
  read.failed ? (
    <div className="empty">
      <p>Could not load {what}. Nothing was changed.</p>
      <Button onClick={read.load}>Try again</Button>
    </div>
  ) : read.data === undefined ? (
    <div className="skel" aria-busy="true" />
  ) : (
    <>{children()}</>
  )

export const Table = ({ caption, heads, children, kind = 'rows' }: { caption: string; heads: string[]; children: ReactNode; kind?: string }) => (
  <table className={`list ${kind}`} role="table">
    <caption className="sr">{caption}</caption>
    <thead role="rowgroup">
      <tr role="row">
        {heads.map((h) => (
          <th role="columnheader" scope="col" key={h}>
            {h || <span className="sr">Actions</span>}
          </th>
        ))}
      </tr>
    </thead>
    <tbody role="rowgroup">{children}</tbody>
  </table>
)
