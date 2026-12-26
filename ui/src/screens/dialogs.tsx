// What can be done to a device from the list and from its own page.

import { useRef, useState } from 'react'
import { newKey, fill } from '../lib/keys.ts'
import type { S } from '../lib/derive.ts'
import { act, quick, toast } from '../store.ts'
import { go } from '../router.ts'
import { Ask, Field, Radios } from '../ui.tsx'

export type Where = 'this' | 'next' | 'else'
export const whereOptions: [string, string][] = [
  ['this', 'This is the device'],
  ['next', 'Next to me'],
  ['else', 'Somewhere else'],
]
export const narrowTouch = () => matchMedia('(max-width: 719px) and (pointer: coarse)').matches

/** A device just written, with what the server showed only once. Held in memory only. */
export type Made = { device: S['DeviceDoc']; where: Where; file?: string; link?: string; replaced?: boolean }
export const handed: { made?: Made } = {}

/** Writes a device with a key made here, or with a setup link and no key at all. */
export async function write(path: string, body: object, where: Where): Promise<Made> {
  const key = where === 'else' ? undefined : await newKey()
  const answer = await act('POST', path, { ...body, ...(key ? { public_key: key.public } : { link: true }) })
  const written = (answer as { device: { device: S['DeviceDoc']; file?: string | null; link?: string | null } }).device
  return {
    device: written.device,
    where,
    file: key && written.file ? fill(written.file, key.private) : undefined,
    link: written.link ?? undefined,
  }
}

/** With `done` the new key is handed to the caller, who stays on the page; `close` is then only for "no". */
export function Replace({ device, close, done }: { device: S['DeviceDoc']; close: () => void; done?: (made: Made) => void }) {
  const wrote = useRef(false)
  const [where, setWhere] = useState<Where>(narrowTouch() ? 'this' : 'next')
  return (
    <Ask
      title={`Replace ${device.name}?`}
      yes="Replace"
      no="Keep the old key"
      danger
      busy="Replacing…"
      close={() => {
        if (!wrote.current) close()
      }}
      submit={async () => {
        const made = { ...(await write(`/devices/${device.id}/replace`, {}, where)), replaced: true }
        if (done) {
          wrote.current = true
          return done(made)
        }
        handed.made = made
        go(`/devices/add?replace=${device.id}`)
      }}
    >
      <p>The old key stops working now. Name, address and settings stay.</p>
      <Radios legend="Where is the device?" name="where" options={whereOptions} value={where} onChange={(v) => setWhere(v as Where)} />
    </Ask>
  )
}

export function Remove({ device, close, then }: { device: S['DeviceDoc']; close: () => void; then?: () => void }) {
  return (
    <Ask
      title={`Remove ${device.name}?`}
      yes="Remove"
      no="Keep device"
      danger
      busy="Removing…"
      close={close}
      submit={async () => {
        await act('DELETE', `/devices/${device.id}`)
        toast(`${device.name} removed`)
        then?.()
        // The button that opened this is gone with the row: the heading of the list takes the focus.
        setTimeout(() => {
          const heading = document.querySelector<HTMLElement>('main h1')
          if (!heading) return
          heading.tabIndex = -1
          heading.focus()
        }, 50)
      }}
    >
      <p>Its key stops working at once and its settings are deleted. Older backups still contain it. To stop it for a while, use Pause.</p>
    </Ask>
  )
}

export function Rename({ device, close }: { device: S['DeviceDoc']; close: () => void }) {
  return (
    <Ask title={`Rename ${device.name}`} yes="Save" busy="Saving…" close={close} submit={(data) => act('PATCH', `/devices/${device.id}`, { name: String(data.get('name')).trim() }, device.etag)}>
      <Field label="Device name" name="name" defaultValue={device.name} />
    </Ask>
  )
}

export const pause = (device: S['DeviceDoc']) =>
  device.status === 'paused'
    ? quick(act('POST', `/devices/${device.id}/resume`), `${device.name} resumed`)
    : quick(act('POST', `/devices/${device.id}/pause`), `${device.name} paused`)
