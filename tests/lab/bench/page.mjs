// The first page as a new browser loads it: every request until 3 s of silence (20 s at most).
// A request that fails is an error: its bytes would be missing from the sum. Prints "<requests> <bytes on the wire, headers and bodies>"; the addresses go to stderr.
const url = process.argv[2]
const devtools = 'http://127.0.0.1:9222'
let tab
for (let i = 0; !tab; i++) {
  try {
    tab = await (await fetch(`${devtools}/json/new?about:blank`, { method: 'PUT' })).json()
  } catch (error) {
    if (i > 100) throw error
    await new Promise((r) => setTimeout(r, 100))
  }
}
const ws = new WebSocket(tab.webSocketDebuggerUrl)
await new Promise((done, fail) => { ws.onopen = done; ws.onerror = fail })
let requests = 0, bytes = 0, last = Date.now(), status = 0, at = '', id = 0
const failed = []
const open = new Set()
ws.onmessage = ({ data }) => {
  const { method, params: p } = JSON.parse(data)
  if (!method?.startsWith('Network.')) return
  last = Date.now()
  if (method === 'Network.requestWillBeSent') {
    if (/^(data|blob):/.test(p.request.url)) return
    requests++
    bytes += p.redirectResponse?.encodedDataLength ?? 0
    open.add(p.requestId)
    console.error(p.request.url)
  } else if (method === 'Network.responseReceived') {
    if (p.type === 'Document') [status, at] = [p.response.status, new URL(p.response.url).pathname]
  } else if (method === 'Network.loadingFinished') {
    if (open.delete(p.requestId)) bytes += p.encodedDataLength
  } else if (method === 'Network.loadingFailed') {
    if (open.delete(p.requestId) && !p.canceled) failed.push(`${p.type} ${p.errorText}`)
  }
}
const send = (method, params) => ws.send(JSON.stringify({ id: ++id, method, params }))
send('Network.enable')
send('Network.setCacheDisabled', { cacheDisabled: true })
async function load(address) {
  send('Page.navigate', { url: address })
  const start = Date.now()
  last = start
  while (Date.now() - start < 20000 && (Date.now() - last < 3000 || open.size || !requests))
    await new Promise((r) => setTimeout(r, 100))
}
// A tab that leaves about:blank gets a new renderer, and events of its first moment are lost.
// So the tab visits the site once, and the count starts with the renderer in place.
await load(new URL('/favicon.ico', url).href)
requests = bytes = status = 0
failed.length = 0
open.clear()
console.error('--')
await load(url)
if (status !== 200) throw new Error(`the page answered ${status} at ${at}`)
if (failed.length) throw new Error(`the page did not load whole: ${failed.join(', ')}`)
console.log(requests, bytes)
ws.close()
