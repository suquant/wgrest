// demo-out/ under /wgrest/, as GitHub Pages serves it: files and nothing else.
import { readFileSync } from 'node:fs'
import { createServer } from 'node:http'
import { extname, join, normalize } from 'node:path'

const out = join(import.meta.dirname, '../../demo-out')
const TYPES: Record<string, string> = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript', '.css': 'text/css', '.svg': 'image/svg+xml', '.json': 'application/json' }

createServer((req, res) => {
  const path = normalize(decodeURIComponent(new URL(req.url ?? '/', 'http://x').pathname))
  try {
    if (!path.startsWith('/wgrest/')) throw new Error('outside')
    // A folder is its index.html, as on Pages.
    const asked = path.slice('/wgrest/'.length)
    const name = !asked || asked.endsWith('/') ? `${asked}index.html` : asked
    const bytes = readFileSync(join(out, name))
    res.writeHead(200, { 'Content-Type': TYPES[extname(name)] ?? 'application/octet-stream' })
    res.end(bytes)
  } catch {
    res.writeHead(404).end()
  }
}).listen(Number(process.env.DEMO_PORT ?? 8797), '127.0.0.1')
