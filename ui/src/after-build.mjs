// Runs after `next build`, in ui/. Puts the icons into every page once, and writes
// `out/public.json`: the files a stranger may load, whose names are known only now. They are the
// pages before login, what those load, and the lazy pieces; every other file needs the login.
import { readFileSync, readdirSync, writeFileSync } from 'node:fs'
import { join, relative } from 'node:path'

const out = process.argv[2] ?? 'out'
const files = readdirSync(out, { recursive: true, withFileTypes: true })
  .filter((entry) => entry.isFile())
  .map((entry) => relative(out, join(entry.parentPath, entry.name)))
  .sort()

const symbols = readFileSync('src/icons.svg', 'utf8').match(/<symbol[\s\S]*<\/symbol>/)[0].replace(/<!--[\s\S]*?-->\s*/g, '')
const named = new Map()
for (const page of files.filter((name) => name.endsWith('.html'))) {
  const html = readFileSync(`${out}/${page}`, 'utf8')
  writeFileSync(`${out}/${page}`, html.replace('<body>', `<body><svg hidden="">${symbols}</svg>`))
  named.set(page, [...html.matchAll(/(?:src|href)="\/([^"#?]+)"/g)].map((m) => m[1]).filter((name) => files.includes(name)))
}

const door = ['login/index.html', 'welcome/index.html', 'setup/index.html']
const linked = new Set([...named.values()].flat())
const open = new Set(door.flatMap((page) => [page, ...named.get(page)]))
for (const name of files) {
  const lazy = name.startsWith('_next/static/') && name.endsWith('.js') && !linked.has(name)
  if (lazy) open.add(name)
}
writeFileSync(`${out}/public.json`, `${JSON.stringify([...open].sort())}\n`)
