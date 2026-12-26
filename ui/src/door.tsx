// What the three pages before login share. No file of them may name the product.

import { useEffect, useState } from 'react'
import type { ReactNode } from 'react'
import { Refused, Unsure, request } from './lib/http.ts'
import type { Wrong } from './ui.tsx'

const WORDS: Record<string, [field: string, text: string]> = {
  login_wrong: ['password', 'Name or password is wrong.'],
  code_wrong: ['code', 'This code is wrong or too old. Try the next one.'],
  code_needed: ['code', 'Enter the code from your app.'],
  password_short: ['password', 'Use at least 12 characters.'],
  name_taken: ['name', 'This name is taken.'],
  key_invalid: ['', 'This key cannot be used. Make a new code.'],
}

/** A request from a page without a login; throws what a form can show. */
export async function ask<T>(path: string, body: object): Promise<T> {
  try {
    return await request<T>('POST', path, body)
  } catch (error) {
    if (error instanceof Unsure || !(error instanceof Refused)) throw { code: 'offline', text: 'The server does not answer. Check the address, or try again.' } satisfies Wrong
    const { code, values } = error.problem
    if (code === 'slow_down') throw { code, text: `Too many tries. Wait ${String((values as { retry_in?: number })?.retry_in ?? 30)} seconds.`, wait: (values as { retry_in?: number })?.retry_in ?? 30 }
    const [field, text] = WORDS[code] ?? ['', 'That did not work. Nothing was changed.']
    throw { code, field, text } satisfies Wrong
  }
}

/** The code of a link stands after `#`, so it reaches no log and no preview. */
export function useCode(): string | undefined {
  const [code, setCode] = useState<string>()
  useEffect(() => {
    const read = () => setCode(location.hash.slice(1))
    read()
    addEventListener('hashchange', read)
    return () => removeEventListener('hashchange', read)
  }, [])
  return code
}

export function Solo({ title, children }: { title: string; children?: ReactNode }) {
  useEffect(() => {
    document.title = title
  }, [title])
  return (
    <main id="main" tabIndex={-1}>
      <div className="wrap">
        <div className="solo narrow stack">{children}</div>
      </div>
    </main>
  )
}
