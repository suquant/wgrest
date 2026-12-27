// The few parts every screen is made of. Nothing here may name the product: the pages before
// login use it too.

import { Fragment, createContext, useContext, useEffect, useId, useRef, useState } from 'react'
import type { ComponentProps, ReactNode } from 'react'
import type { StateWords } from './lib/derive.ts'
import { qr } from './lib/keys.ts'

export const Icon = ({ id }: { id: string }) => (
  <svg className="icon" aria-hidden="true">
    <use href={`#${id}`} />
  </svg>
)

export const State = ({ s, children }: { s: StateWords; children?: ReactNode }) => (
  <div className="state" data-s={s.glyph === 'ok' || s.glyph === 'bad' || s.glyph === 'warn' ? s.glyph : 'off'}>
    <Icon id={s.glyph} />
    <span>
      <span className="word">{s.word}</span>
      {s.more && <span className="more">{s.more}</span>}
      {children}
    </span>
  </div>
)

/** True while the page has lost the server: every action is off. */
export const Frozen = createContext(false)

type ButtonProps = ComponentProps<'button'> & { busy?: string | false; icon?: string; kind?: string }
export function Button({ busy, icon, kind = '', children, disabled, onClick, type = 'button', ...rest }: ButtonProps) {
  const frozen = useContext(Frozen)
  return (
    <button {...rest} type={type} className={`btn ${kind}`} aria-busy={busy ? true : undefined} disabled={disabled || frozen} onClick={busy ? (e) => e.preventDefault() : onClick}>
      {icon && !busy && <Icon id={icon} />}
      {busy || children}
    </button>
  )
}

export type Wrong = { field?: string | null; code: string; text: string }

export const Err = ({ id, children }: { id?: string; children: ReactNode }) => (
  <p className="err" id={id} role="alert">
    <Icon id="bad" />
    <span>{children}</span>
  </p>
)

/** What a form's last try was refused with. */
export const FormError = createContext<{ wrong?: Wrong; shown: Set<string> }>({ shown: new Set() })

/** One try at a time; a refusal is kept beside the form. The thrown value is a `Wrong`. */
export function useTry() {
  const [busy, setBusy] = useState(false)
  const [wrong, setWrong] = useState<Wrong>()
  const run = async (work: () => Promise<unknown>) => {
    setBusy(true)
    setWrong(undefined)
    try {
      await work()
      return true
    } catch (error) {
      const known = error as Partial<Wrong>
      if (known.text) setWrong(known as Wrong)
      else if (known.text === undefined) console.error(error)
      return false
    } finally {
      setBusy(false)
    }
  }
  return { busy, wrong, run, clear: () => setWrong(undefined) }
}

export function Form({ submit, children, className = 'stack', ...rest }: Omit<ComponentProps<'form'>, 'onSubmit'> & { submit: (data: FormData) => void; wrong?: Wrong }) {
  const { wrong, ...form } = rest
  const shown = new Set<string>()
  const ref = useRef<HTMLFormElement>(null)
  useEffect(() => {
    if (wrong) ref.current?.querySelector<HTMLElement>('[aria-invalid="true"]')?.focus()
  }, [wrong])
  return (
    <form
      {...form}
      ref={ref}
      className={className}
      noValidate
      onSubmit={(event) => {
        event.preventDefault()
        submit(new FormData(event.currentTarget))
      }}
    >
      <FormError.Provider value={{ wrong, shown }}>
        {children}
        <Rest />
      </FormError.Provider>
    </form>
  )
}

/** The refusal that no field of the form showed. */
function Rest() {
  const { wrong, shown } = useContext(FormError)
  if (!wrong || shown.has(wrong.field ?? '')) return null
  const way = WAYS[wrong.code]
  return (
    <>
      <Err>{wrong.text}</Err>
      {way && (
        <a className="tap" href={way[0]}>
          {way[1]}
        </a>
      )}
    </>
  )
}

const WAYS: Record<string, [string, string]> = {
  changed_on_disk: ['#/settings/networks', 'Look at it'],
  no_network: ['#/settings/networks', 'Add network'],
  address_needed: ['#/settings?change=address', 'Set the address'],
  link_needed: ['#/exits?app', 'Link an account'],
  engine_missing: ['#/settings/engines', 'Download and verify'],
}

type FieldProps = ComponentProps<'input'> & { label: string; name: string; hint?: ReactNode; mono?: boolean; area?: boolean }
export function Field({ label, name, hint, mono, area, type = 'text', ...rest }: FieldProps) {
  const id = useId()
  const [show, setShow] = useState(false)
  const { wrong, shown } = useContext(FormError)
  const bad = wrong?.field === name ? wrong : undefined
  if (bad) shown.add(name)
  const secret = type === 'password'
  const plain = !secret && type !== 'file' && type !== 'date'
  const props = {
    ...rest,
    id,
    name,
    className: `input${mono ? ' mono' : ''}`,
    'aria-invalid': bad ? true : undefined,
    'aria-describedby': bad ? `${id}e` : hint ? `${id}h` : undefined,
    ...(plain ? { autoCapitalize: 'none', autoCorrect: 'off', spellCheck: false } : {}),
  }
  const input = area ? <textarea {...(props as ComponentProps<'textarea'>)} rows={6} /> : <input {...props} type={secret && show ? 'text' : type} />
  return (
    <div className="field">
      <label htmlFor={id}>{label}</label>
      {secret ? (
        <div className="reveal">
          {input}
          <button className="btn" type="button" aria-pressed={show} aria-label={`Show: ${label}`} onClick={() => setShow(!show)}>
            Show
          </button>
        </div>
      ) : (
        input
      )}
      {bad ? <Err id={`${id}e`}>{bad.text}</Err> : hint && <p className="hint" id={`${id}h`}>{hint}</p>}
    </div>
  )
}

export type Option = [value: string, label: ReactNode, about?: ReactNode]
export function Radios({ legend, name, options, value, onChange }: { legend: ReactNode; name: string; options: Option[]; value: string; onChange: (value: string) => void }) {
  return (
    <fieldset>
      <legend>{legend}</legend>
      {options.map(([v, label, about]) => (
        <label className="pick" key={v}>
          <input type="radio" name={name} value={v} checked={v === value} onChange={() => onChange(v)} />
          <span>
            <b>{label}</b>
            {about && <span>{about}</span>}
          </span>
        </label>
      ))}
    </fieldset>
  )
}

export const Check = ({ name, label, about, ...rest }: ComponentProps<'input'> & { label: ReactNode; about?: ReactNode }) => (
  <label className="pick">
    <input type="checkbox" name={name} {...rest} />
    <span>
      <b>{label}</b>
      {about && <span>{about}</span>}
    </span>
  </label>
)

/** A native dialog, open as long as it is on the page. Escape asks `close`. */
export function Dialog({ title, close, sheet, children }: { title: ReactNode; close: () => void; sheet?: boolean; children: ReactNode }) {
  const ref = useRef<HTMLDialogElement>(null)
  const id = useId()
  const typed = useRef(false)
  const [discard, setDiscard] = useState(false)
  useEffect(() => {
    if (discard) ref.current?.querySelector<HTMLElement>('[data-keep]')?.focus()
  }, [discard])
  useEffect(() => {
    const dialog = ref.current!
    const back = document.activeElement as HTMLElement | null
    dialog.showModal()
    const first = sheet
      ? dialog.querySelector<HTMLElement>('h2')
      : (dialog.querySelector<HTMLElement>('[data-first="safe"]') ?? dialog.querySelector<HTMLElement>('input:checked, input, textarea, select, [data-first]'))
    first?.focus()
    return () => {
      dialog.close()
      back?.focus()
    }
  }, [sheet])
  return (
    <dialog
      ref={ref}
      className={sheet ? 'sheet' : 'dialog'}
      aria-labelledby={id}
      onInput={(e) => {
        if ((e.target as HTMLInputElement).type !== 'radio' && (e.target as HTMLInputElement).type !== 'checkbox') typed.current = true
      }}
      onCancel={(e) => {
        e.preventDefault()
        if (typed.current && !discard) setDiscard(true)
        else close()
      }}
    >
      <div className="stack">
        <h2 id={id} tabIndex={-1}>
          {title}
        </h2>
        {discard && (
          <div className="stack" role="alert">
            <p>Discard what you typed?</p>
            <div className="acts">
              <button className="btn" type="button" data-keep onClick={() => setDiscard(false)}>
                Keep editing
              </button>
              <button className="btn stop-it" type="button" onClick={close}>
                Discard
              </button>
            </div>
          </div>
        )}
        {children}
      </div>
    </dialog>
  )
}

/** One question or one form. With `danger` the safe button comes first and has the focus. */
export function Ask({ title, children, yes, no = 'Cancel', busy, danger, sheet, submit, close }: {
  title: ReactNode
  children?: ReactNode
  yes: string
  no?: string
  busy?: string
  danger?: boolean
  sheet?: boolean
  submit: (data: FormData) => Promise<unknown>
  close: () => void
}) {
  const t = useTry()
  const main = (
    <Button type="submit" kind={danger ? 'stop-it' : 'main'} busy={t.busy && (busy ?? `${yes}…`)}>
      {yes}
    </Button>
  )
  const other = (
    <button className="btn" type="button" data-first={danger ? 'safe' : ''} onClick={close}>
      {no}
    </button>
  )
  return (
    <Dialog title={title} close={close} sheet={sheet}>
      {/* Another choice has other fields: a refusal of the last one is not about them. */}
      <Form wrong={t.wrong} onChange={(e) => (e.target as Partial<HTMLInputElement>).type === 'radio' && t.clear()} submit={(data) => void t.run(async () => {
        await submit(data)
        close()
      })}>
        {children}
        <div className="acts">
          {danger ? other : main}
          {danger ? main : other}
        </div>
      </Form>
    </Dialog>
  )
}

export function Copy({ value, label = 'Copy', said, big }: { value: string; label?: string; said?: string; big?: boolean }) {
  const [done, setDone] = useState(false)
  const ref = useRef<HTMLSpanElement>(null)
  const copy = async () => {
    // Plain HTTP has no clipboard: the value is selected and copied the old way.
    try {
      await navigator.clipboard.writeText(value)
    } catch {
      getSelection()?.selectAllChildren(ref.current!)
      document.execCommand('copy')
    }
    setDone(true)
    setTimeout(() => setDone(false), 3000)
  }
  return (
    <div className={`copy${big ? ' code-big' : ''}`}>
      <span className="mono" ref={ref}>
        {value}
      </span>
      <button className="btn" type="button" aria-label={said ?? label} onClick={copy}>
        <Icon id="copy" />
        {done ? 'Copied' : label}
      </button>
    </div>
  )
}

export function Qr({ text, label, small }: { text: string; label: string; small?: boolean }) {
  const { size, path } = qr(text)
  return (
    <div className={`qr${small ? ' small' : ''}`}>
      <svg viewBox={`-1 -1 ${size + 2} ${size + 2}`} role="img" shapeRendering="crispEdges" aria-label={label}>
        <path d={path} />
      </svg>
    </div>
  )
}

export const Fold = ({ title, children, onOpen }: { title: string; children: ReactNode; onOpen?: () => void }) => (
  <details className="fold" onToggle={(e) => e.currentTarget.open && onOpen?.()}>
    <summary>
      {title}
      <Icon id="down" />
    </summary>
    <div className="stack">{children}</div>
  </details>
)

export function Banner({ s, title, children, acts }: { s?: 'bad' | 'warn'; title?: string; children?: ReactNode; acts?: ReactNode }) {
  return (
    <section className="banner" data-s={s} role={s === 'bad' ? 'alert' : undefined}>
      <Icon id={s ?? 'info'} />
      <div>
        {title && <h2>{title}</h2>}
        {children}
      </div>
      {acts && <div className="acts">{acts}</div>}
    </section>
  )
}

/** One line of a list of facts: term, sentence, and the button that changes it. */
export const Fact = ({ term, children, act, change, label = 'Change' }: { term: string; children: ReactNode; act?: ReactNode; change?: () => void; label?: string }) => {
  const frozen = useContext(Frozen)
  return (
    <div>
      <dt>{term}</dt>
      <dd>{children}</dd>
      {(change || act) && (
        <dd>
          {act ?? (
            <button className="do" type="button" disabled={frozen} aria-label={term.toLowerCase().startsWith(label.toLowerCase()) ? term : `${label} ${term.toLowerCase()}`} onClick={change}>
              {label}
            </button>
          )}
        </dd>
      )}
    </div>
  )
}

/** A certificate's fingerprint: a line breaks after a colon and never inside a pair. */
export const Print = ({ children }: { children: string }) => (
  <span className="mono print">
    {children.split(':').map((pair, i) => (
      <Fragment key={i}>
        {i > 0 && (
          <>
            :<wbr />
          </>
        )}
        {pair}
      </Fragment>
    ))}
  </span>
)

export const Nil = () => (
  <>
    <span aria-hidden="true">–</span>
    <span className="sr">None</span>
  </>
)

/** Saves a text as a file of this name. */
export function save(name: string, text: string | Blob) {
  const url = URL.createObjectURL(typeof text === 'string' ? new Blob([text], { type: 'application/octet-stream' }) : text)
  const link = Object.assign(document.createElement('a'), { href: url, download: name })
  link.click()
  setTimeout(() => URL.revokeObjectURL(url), 1000)
}
