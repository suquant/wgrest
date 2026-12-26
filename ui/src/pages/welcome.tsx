// "Which password?" The first login, and a new password after a lost one.

import { useEffect, useState } from 'react'
import { Solo, ask, useCode } from '../door.tsx'
import { session } from '../lib/http.ts'
import { secret } from '../lib/keys.ts'
import { Button, Copy, Field, Form, Icon, Qr, useTry } from '../ui.tsx'
import type { Wrong } from '../ui.tsx'

export default function Welcome() {
  const code = useCode()
  const open = useTry()
  const t = useTry()
  const [link, setLink] = useState<{ kind: string; name?: string | null }>()
  const [two, setTwo] = useState(false)
  const [key, setKey] = useState('')
  const load = () => void open.run(async () => setLink(await ask('/links/open', { code })))
  useEffect(() => {
    if (code === undefined) return
    setKey(secret())
    load()
  }, [code])

  // Only the server's own "gone" says the link is dead; anything else may pass.
  if (open.wrong && open.wrong.code !== 'link_gone')
    return (
      <Solo title="Log in">
        <p role="alert">{open.wrong.text}</p>
        <Button kind="main" onClick={load}>
          Try again
        </Button>
      </Solo>
    )
  if (open.wrong || t.wrong?.code === 'link_gone' || link?.kind === 'device')
    return (
      <Solo title="This link does not work">
        <h1>This link does not work</h1>
        <p>It was used, cancelled or is older than 24 hours. Make a new one on the server's command line.</p>
      </Solo>
    )
  if (!link) return <Solo title="Log in">{<p role="status">Opening your link.</p>}</Solo>

  const again = link.kind === 'password'
  const submit = (data: FormData) =>
    void t.run(async () => {
      const name = String(data.get('name')).trim()
      const password = String(data.get('password'))
      const typed = String(data.get('code') ?? '').trim()
      if (!name) throw { code: 'name_empty', field: 'name', text: 'Type your name.' } satisfies Wrong
      if (password.length < 12) throw { code: 'password_short', field: 'password', text: 'Use at least 12 characters.' } satisfies Wrong
      if (two && !typed) throw { code: 'code_needed', field: 'code', text: 'Type the code from your app, or close this part.' } satisfies Wrong
      const answer = await ask<{ session: string }>('/links/welcome', { code, name, password, two_step: two ? { secret: key, code: typed } : undefined })
      session.set(answer.session, name)
      location.assign('/#/devices')
    })
  const title = again ? 'Choose a new password' : 'Choose your password'
  return (
    <Solo title="Log in">
      <h1>{title}</h1>
      <p className="dim">{again ? 'Other open logins of this name end now.' : 'This link works once. After this you log in with a name and this password.'}</p>
      <Form wrong={t.wrong} submit={submit}>
        <Field label="Your name" name="name" autoComplete="username" defaultValue={link.name ?? ''} />
        <Field label="Password" name="password" type="password" autoComplete="new-password" hint="At least 12 characters. A few words are fine." />
        <details className="fold" onToggle={(e) => setTwo(e.currentTarget.open)}>
          <summary>
            Add two-step codes
            <Icon id="down" />
          </summary>
          {two && (
            <div className="stack">
              <p className="dim">Scan this with your code app, or type the key into it.</p>
              <Qr small text={`otpauth://totp/login?secret=${key}`} label="Code to scan with your code app" />
              <Copy value={key} said="Copy the key" />
              <Field label="Code from your app" name="code" inputMode="numeric" autoComplete="one-time-code" />
            </div>
          )}
        </details>
        <Button type="submit" kind="main" busy={t.busy && 'Saving…'}>
          Save and log in
        </Button>
      </Form>
    </Solo>
  )
}
