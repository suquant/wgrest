// "How do I get online?" Seen by a relative: three steps, one button.

import { useEffect, useState } from 'react'
import { Solo, ask, useCode } from '../door.tsx'
import { fill, newKey } from '../lib/keys.ts'
import { Button, Fold, Qr, save, useTry } from '../ui.tsx'
import type { Wrong } from '../ui.tsx'

const APPLE = 'https://apps.apple.com/app/wireguard/id1441195209'
const GOOGLE = 'https://play.google.com/store/apps/details?id=com.wireguard.android'

const slug = (name: string) => `${name.normalize('NFKD').replace(/\p{M}/gu, '').toLowerCase().replace(/[^\p{L}\p{N}]+/gu, '-').replace(/^-+|-+$/g, '') || 'device'}.conf`

function ends(until: number) {
  const at = new Date(until * 1000)
  const time = `${String(at.getHours()).padStart(2, '0')}:${String(at.getMinutes()).padStart(2, '0')}`
  return `${at.toDateString() === new Date().toDateString() ? 'today' : 'tomorrow'} at ${time}`
}

export default function Setup() {
  const code = useCode()
  const open = useTry()
  const use = useTry()
  const [link, setLink] = useState<{ kind: string; name?: string | null; until: number }>()
  const [made, setMade] = useState<{ file: string; watch: string; as: 'file' | 'code' }>()
  const [state, setState] = useState<'waiting' | 'online' | 'no_internet'>('waiting')
  const [late, setLate] = useState(false)
  const [wide, setWide] = useState(false)
  const load = () => void open.run(async () => setLink(await ask('/links/open', { code })))
  useEffect(() => {
    if (code === undefined) return
    setWide(matchMedia('(min-width: 720px) and (pointer: fine)').matches)
    load()
  }, [code])
  useEffect(() => {
    if (!made) return
    const slow = setTimeout(() => setLate(true), 60000)
    const poll = setInterval(() => {
      ask<typeof state>('/links/watch', { watch: made.watch }).then(setState, () => {})
    }, 3000)
    return () => (clearTimeout(slow), clearInterval(poll))
  }, [made])

  // Only the server's own "gone" says the link is dead; anything else may pass.
  if (open.wrong && open.wrong.code !== 'link_gone')
    return (
      <Solo title="Set up a device">
        <p role="alert">{open.wrong.code === 'offline' ? 'No connection. Check your internet, then try again.' : open.wrong.text}</p>
        <Button kind="main" onClick={load}>
          Try again
        </Button>
      </Solo>
    )
  if (open.wrong || use.wrong?.code === 'link_gone' || (link && link.kind !== 'device'))
    return (
      <Solo title="This link does not work any more">
        <h1>This link does not work any more</h1>
        <p>Ask the person who sent it for a new one.</p>
      </Solo>
    )
  if (!link)
    return (
      <Solo title="Set up a device">
        <p role="status">Opening your link.</p>
      </Solo>
    )

  const name = link.name ?? 'your device'
  const conf = slug(name)
  // Uses the link up, so only a press does it. The key is made here; its public half is sent.
  const make = (as: 'file' | 'code') =>
    void use.run(async () => {
      const key = await newKey().catch(() => {
        throw { code: 'old', text: 'This browser is too old to make your settings safely. Open the link in another browser.' } satisfies Wrong
      })
      const answer = await ask<{ file: { file: string }; watch: string }>('/links/use', { code, public_key: key.public })
      const file = fill(answer.file.file, key.private)
      setMade({ file, watch: answer.watch, as })
      if (as === 'file') save(conf, file)
    })
  const main = wide ? 'code' : 'file'
  const way = made?.as ?? main
  const button = (as: 'file' | 'code', kind: string) => (
    <Button kind={kind} icon={as === 'file' ? 'file' : undefined} busy={use.busy && 'Making your settings…'} onClick={() => make(as)}>
      {as === 'file' ? 'Save my settings' : 'Show the code'}
    </Button>
  )
  return (
    <Solo title="Set up a device">
      <h1>
        Set up “<bdi>{name}</bdi>”
      </h1>
      <p className="dim">Three steps, about two minutes. This link works once and ends {ends(link.until)}.</p>
      {made && (
        <p role="status">
          {state === 'online'
            ? `${name} is connected. You can close this page.`
            : state === 'no_internet'
              ? 'The phone is connected, but there is no internet yet. The person who sent you this link can see why.'
              : late
                ? 'Nothing has arrived yet. Is the switch in the WireGuard app on?'
                : ''}
        </p>
      )}
      <ol className="steps">
        <li>
          <b>Get the WireGuard app</b>
          <span>
            It is free in the{' '}
            <a className="store" href={APPLE} rel="noreferrer">
              App Store
            </a>{' '}
            and on{' '}
            <a className="store" href={GOOGLE} rel="noreferrer">
              Google Play
            </a>
            . Come back here after that.
          </span>
        </li>
        <li>
          <b>{way === 'code' ? 'Scan your code' : 'Save your settings'}</b>
          {way === 'code' && <span>In the WireGuard app on your phone, tap the plus sign, then “Create from QR code” (iPhone) or “Scan from QR code” (Android).</span>}
          {use.wrong && <span role="alert">{use.wrong.text}</span>}
          {!made && button(main, 'main')}
          {!made && <span className="t3">Your settings are made here, in this browser.</span>}
          {made && way === 'file' && (
            <>
              <span role="status">
                Saved as <span className="mono">{conf}</span>.
              </span>
              <Button icon="file" onClick={() => save(conf, made.file)}>
                Save it again
              </Button>
            </>
          )}
          {way === 'file' && (
            <span className="t3">
              In the WireGuard app tap the plus sign, then “Create from file or archive” (iPhone) or “Import from file or archive” (Android). Choose <span className="mono">{conf}</span>.
            </span>
          )}
          {made && way === 'code' && <Qr text={made.file} label={`QR code with the setup of ${name}`} />}
        </li>
        <li>
          <b>Switch it on</b>
          <span>The phone asks once to allow a VPN. Allow it.</span>
        </li>
      </ol>
      {!made && (
        <Fold title={main === 'file' ? 'Scan a code instead' : 'Save a file instead'}>
          <p>{main === 'file' ? 'For when this page is open on another screen.' : 'For when this page is open on the device itself.'}</p>
          {button(main === 'file' ? 'code' : 'file', '')}
        </Fold>
      )}
    </Solo>
  )
}
