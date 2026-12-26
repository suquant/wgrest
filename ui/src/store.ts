// One store: what the server has (`state`), what moves (`live`), and whether we still hear it.

import { useSyncExternalStore } from 'react'
import { Refused, Unsure, events, request, session } from './lib/http.ts'
import { clock, sentence } from './lib/derive.ts'
import type { S, Values } from './lib/derive.ts'
import type { Wrong } from './ui.tsx'

export type Snap = {
  state?: S['StateDoc']
  live?: S['Live']
  /** When `live` arrived, by this browser's clock. */
  at: number
  /** Since when the stream is lost; the last data stays. */
  lost: number | null
  away: boolean
  failed: boolean
  toast: string
  unsure: string
  /** Why the last button with no form was refused. */
  refused: string
  again: null | { go: () => void; stop: () => void }
}

let snap: Snap = { at: 0, lost: null, away: false, failed: false, toast: '', unsure: '', refused: '', again: null }
const listeners = new Set<() => void>()
export function set(next: Partial<Snap>) {
  snap = { ...snap, ...next }
  listeners.forEach((l) => l())
}
export const useStore = () => useSyncExternalStore((l) => (listeners.add(l), () => listeners.delete(l)), () => snap, () => snap)

let timer: ReturnType<typeof setTimeout>
export function toast(text: string) {
  clearTimeout(timer)
  set({ toast: text })
  timer = setTimeout(() => set({ toast: '' }), 6000)
}

export function logOut(why: 'ended' | 'asked' = 'ended') {
  session.clear()
  if (why !== 'asked') sessionStorage.setItem('why', why)
  location.assign(`/login/${why === 'asked' ? '' : location.hash}`)
}

export async function refresh() {
  try {
    const state = await request<S['StateDoc']>('GET', '/state')
    set({ state, failed: false, away: false })
  } catch (error) {
    if (error instanceof Refused && error.status === 401) return logOut()
    set({ failed: true, away: error instanceof Refused && error.status === 503 })
  }
}

function take(live: S['Live']) {
  const back = snap.lost !== null
  const stale = live.revision !== snap.state?.revision
  set({ live, at: Date.now() / 1000, lost: null, away: false })
  if (back) toast('Connected again')
  if (stale) void refresh()
}

let stream: AbortController | undefined
/** Listens until the page goes; a broken stream is opened again. */
export function connect(): () => void {
  let done = false
  const loop = async () => {
    await refresh()
    while (!done) {
      const mine = (stream = new AbortController())
      // The server says something at least every 20 s. A dead connection may never say it broke.
      let quiet: ReturnType<typeof setTimeout>
      const heard = () => {
        clearTimeout(quiet)
        quiet = setTimeout(() => mine.abort(), 45_000)
      }
      heard()
      try {
        await events('/events', mine.signal, (live) => take(live as S['Live']), heard)
      } catch (error) {
        if (error instanceof Refused && error.status === 401) return logOut()
        set({ away: error instanceof Refused && error.status === 503 })
      }
      clearTimeout(quiet!)
      if (done) return
      set({ lost: snap.lost ?? Date.now() / 1000 })
      await new Promise((r) => setTimeout(r, 2000))
    }
  }
  void loop()
  return () => {
    done = true
    stream?.abort()
  }
}

export const reconnect = () => stream?.abort()

const wrong = (error: Refused): Wrong => {
  const { code, field, values } = error.problem
  const text = sentence(code, (values ?? {}) as Values)
  // The plain sentence carries the time, so it can be found in the server's log.
  return { code, field, text: text === sentence('bad_request') ? `${text} (${clock(Date.now() / 1000)})` : text }
}

/** The name of what a write was about, to say where to look. */
function subject(path: string, body: unknown): string {
  const [, kind, id = ''] = path.split(/[/?]/)
  const state = snap.state
  const found =
    kind === 'devices' ? state?.devices.find((d) => d.id === id)?.name
    : kind === 'exits' ? state?.exits.find((e) => e.id === id)?.name
    : kind === 'networks' ? state?.networks.find((n) => n.name === id)?.title
    : kind === 'people' ? decodeURIComponent(id)
    : undefined
  return found || (body as { name?: string } | undefined)?.name || 'what you changed'
}

/** A write or a read the person asked for. Throws a `Wrong` that a form can show. */
export async function act<T = S['Written']>(method: string, path: string, body?: unknown, etag?: string): Promise<T> {
  try {
    const answer = await request<T>(method, path, body, etag)
    // A login changes nothing here, and until its session is kept there is none to ask with.
    if (method !== 'GET' && path !== '/login') await refresh()
    return answer
  } catch (error) {
    if (error instanceof Unsure) {
      set({ unsure: subject(path, body) })
      throw { code: 'unsure', text: 'Not sure this was saved. The connection broke on the way.' } satisfies Wrong
    }
    if (!(error instanceof Refused)) throw { code: 'offline', text: 'The server does not answer. Try again.' } satisfies Wrong
    if (error.problem.code === 'login_needed') logOut()
    if (error.problem.code === 'password_again') {
      await new Promise<void>((go, stop) => set({ again: { go, stop: () => stop(wrong(error)) } }))
      return act<T>(method, path, body, etag)
    }
    if (error.problem.code === 'changed_meanwhile') await refresh()
    throw wrong(error)
  }
}

/** For a button with no form: a refusal is told in a banner. */
export async function quick(work: Promise<unknown>, done?: string) {
  set({ refused: '' })
  try {
    await work
    if (done) toast(done)
  } catch (error) {
    // A write without an answer has its own banner.
    const { code, text } = error as Wrong
    if (code !== 'unsure') set({ refused: text })
  }
}
