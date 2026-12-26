// The pages of the app stand after the hash, so a reload needs one file.

import { useEffect, useState } from 'react'

export type Route = { path: string; q: URLSearchParams }

export function parse(hash: string): Route {
  const [path = '', query = ''] = hash.replace(/^#/, '').split('?')
  return { path: path === '' || path === '/' ? '/devices' : path.replace(/\/$/, ''), q: new URLSearchParams(query) }
}

export const go = (to: string) => {
  location.hash = to
}
/** Filters change the address without a step in the history. */
export const swap = (to: string) => {
  history.replaceState(null, '', `#${to}`)
  dispatchEvent(new HashChangeEvent('hashchange'))
}

/** While set, leaving the page asks first; `ask` gets where the person wanted to go. */
export const guard: { ask: null | ((to: string) => void) } = { ask: null }

export function useRoute(): Route {
  const [hash, setHash] = useState(location.hash)
  useEffect(() => {
    let here = location.hash
    const moved = () => {
      const to = location.hash
      if (guard.ask && to !== here) {
        // Pushed, not replaced: after Back the entry under it stays, and Back asks again.
        history.pushState(null, '', here || '#/devices')
        guard.ask(to)
        return
      }
      const page = to.split('?')[0] !== here.split('?')[0]
      here = to
      setHash(to)
      // A new page takes the focus, unless one of its fields already has it.
      if (page)
        requestAnimationFrame(() => {
          const main = document.getElementById('main')
          if (!main?.contains(document.activeElement) || document.activeElement === main) main?.focus()
        })
    }
    addEventListener('hashchange', moved)
    return () => removeEventListener('hashchange', moved)
  }, [])
  return parse(hash)
}
