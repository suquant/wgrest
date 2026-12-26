// The page speaks to the server here and nowhere else.

import type { components } from './api.d.ts'

type Problem = components['schemas']['Problem']

/** The server said no, with a code. */
export class Refused extends Error {
  problem: Problem
  status: number
  constructor(problem: Problem, status: number) {
    super(problem.code)
    this.problem = problem
    this.status = status
  }
}

/** A write whose answer never came: it may or may not have happened. */
export class Unsure extends Error {}

export const session = {
  get: () => localStorage.getItem('session'),
  name: () => localStorage.getItem('name') ?? '',
  set(value: string, name: string) {
    localStorage.setItem('session', value)
    localStorage.setItem('name', name)
  },
  clear: () => localStorage.removeItem('session'),
}

export async function send(method: string, path: string, body?: unknown, etag?: string, signal?: AbortSignal): Promise<Response> {
  const headers: Record<string, string> = {}
  const token = session.get()
  if (token) headers.Authorization = `Bearer ${token}`
  if (etag) headers['If-Match'] = etag
  // Every write carries JSON, also when there is nothing to say.
  // A file goes as its bytes.
  const file = body instanceof Blob
  if (method !== 'GET') headers['Content-Type'] = file ? 'application/octet-stream' : 'application/json'
  let response: Response
  try {
    response = await fetch(`/api/v1${path}`, { method, headers, signal, body: method === 'GET' ? undefined : file ? body : JSON.stringify(body ?? {}) })
  } catch (error) {
    if (method === 'GET') throw error
    throw new Unsure()
  }
  if (response.ok) return response
  // A password typed again ends this session for a new one, also for what was on its way.
  const now = session.get()
  if (response.status === 401 && token && now && now !== token) return send(method, path, body, etag, signal)
  const problem = (await response.json().catch(() => null)) as Problem | null
  throw new Refused(problem?.code ? problem : { code: response.status === 503 ? 'keeper_away' : 'bad_request' }, response.status)
}

export async function request<T>(method: string, path: string, body?: unknown, etag?: string): Promise<T> {
  const response = await send(method, path, body, etag)
  if (response.status === 204) return undefined as T
  const type = response.headers.get('content-type') ?? ''
  return (type.includes('json') ? response.json() : response.text()) as Promise<T>
}

/** Whole documents from a server-sent stream, one call each, until it ends. */
export async function events(path: string, signal: AbortSignal, each: (document: unknown) => void, heard: () => void): Promise<void> {
  const reader = (await send('GET', path, undefined, undefined, signal)).body!.getReader()
  const decoder = new TextDecoder()
  let buffer = ''
  for (;;) {
    const { done, value } = await reader.read()
    if (done) return
    heard()
    buffer += decoder.decode(value, { stream: true })
    const blocks = buffer.split(/\r?\n\r?\n/)
    buffer = blocks.pop() ?? ''
    for (const block of blocks) {
      const data = block.split(/\r?\n/).filter((line) => line.startsWith('data:')).map((line) => line.slice(5)).join('\n')
      if (data) each(JSON.parse(data))
    }
  }
}
