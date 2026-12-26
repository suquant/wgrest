// "Who are you?"

import Head from 'next/head'
import { useEffect, useState } from 'react'
import { Solo, ask } from '../door.tsx'
import { session } from '../lib/http.ts'
import { Button, Field, Form, useTry } from '../ui.tsx'
import type { Wrong } from '../ui.tsx'

export default function Login() {
  const t = useTry()
  const [two, setTwo] = useState<{ name: string; password: string }>()
  const [wait, setWait] = useState(0)
  const [why, setWhy] = useState('')
  useEffect(() => {
    setWhy(sessionStorage.getItem('why') ?? '')
  }, [])
  useEffect(() => {
    if (!wait) return
    const timer = setTimeout(() => setWait(wait - 1), 1000)
    return () => clearTimeout(timer)
  }, [wait])

  const submit = (data: FormData) =>
    void t.run(async () => {
      const name = two?.name ?? String(data.get('name')).trim()
      const password = two?.password ?? String(data.get('password'))
      try {
        const answer = await ask<{ session?: string; choose?: string }>('/login', { name, password, code: two ? String(data.get('code')).trim() : undefined })
        if (answer.choose) return location.assign(`/welcome/#${answer.choose}`)
        session.set(answer.session!, name)
        sessionStorage.removeItem('why')
        location.assign(`/${location.hash || '#/devices'}`)
      } catch (error) {
        const known = error as Wrong & { wait?: number }
        if (known.code === 'code_needed' && !two) return setTwo({ name, password })
        if (known.wait) setWait(known.wait)
        throw error
      }
    })

  const offline = t.wrong?.code === 'offline'
  return (
    <Solo title="Log in">
      <Head>
        <title>Log in</title>
      </Head>
      <h1>{two ? 'Enter your code' : 'Log in'}</h1>
      {why && !two && <p role="status">You were logged out. Log in to go on.</p>}
      <Form key={two ? 'code' : 'name'} wrong={wait ? { ...t.wrong!, text: `Too many tries. Wait ${wait} seconds.` } : t.wrong?.code === 'slow_down' ? undefined : t.wrong} submit={submit}>
        {two ? (
          <Field label="Code from your app" name="code" inputMode="numeric" autoComplete="one-time-code" autoFocus />
        ) : (
          <>
            <Field label="Name" name="name" autoComplete="username" />
            <Field label="Password" name="password" type="password" autoComplete="current-password" />
          </>
        )}
        <Button type="submit" kind="main" disabled={wait > 0} busy={t.busy && (two ? 'Checking…' : 'Logging in…')}>
          {offline ? 'Try again' : 'Log in'}
        </Button>
      </Form>
      <p className="note">
        {two
          ? "Lost your phone? Another admin can remove and add you, or a new setup link can be made on the server's command line."
          : "Lost your password? A new setup link can be made on the server's command line."}
      </p>
    </Solo>
  )
}
