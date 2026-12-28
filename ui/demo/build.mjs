// The demo: the page of ui/src, built for https://suquant.github.io/wgrest/ into demo-out/, with
// demo/main.ts in front of it. Run in ui/. Nothing here touches out/, which goes into the program.
import { execFileSync } from 'node:child_process'
import { mkdirSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs'
import { stripTypeScriptTypes } from 'node:module'
import { dirname, join } from 'node:path'

const OUT = 'demo-out'
const BASE = '/wgrest'
// The page's own policy, and no connection at all. `frame-ancestors` cannot stand in a meta tag.
const POLICY = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'none'; form-action 'self'; base-uri 'none'"
const HEAD = [
  `<meta http-equiv="Content-Security-Policy" content="${POLICY}"/>`,
  '<meta name="robots" content="noindex"/>',
  '<meta name="referrer" content="no-referrer"/>',
  `<link rel="stylesheet" href="${BASE}/_demo/demo/demo.css"/>`,
  `<script type="module" src="${BASE}/_demo/demo/main.js"></script>`,
].join('')

rmSync(OUT, { recursive: true, force: true })
const env = { ...process.env, WGREST_DEMO: BASE, NEXT_TELEMETRY_DISABLED: '1' }
execFileSync('npx', ['next', 'build', '--webpack'], { stdio: 'inherit', env })
execFileSync('node', ['src/after-build.mjs', OUT], { stdio: 'inherit' })
// Of the pages before login only the one of a setup link is here ("What Nina sees"), and no
// program reads the list of public files.
for (const name of ['login', 'welcome', 'public.json']) rmSync(join(OUT, name), { recursive: true })

const put = (name, text) => {
  const to = join(OUT, '_demo', name)
  mkdirSync(dirname(to), { recursive: true })
  writeFileSync(to, text)
}
for (const name of ['demo/main.ts', 'demo/server.ts', 'tests/fake-world.ts', 'tests/previews/demo.ts']) {
  const source = readFileSync(name, 'utf8').replace(/from '[^']*state\.json' with \{ type: 'json' \}/, "from './state.ts'")
  put(name.replace(/ts$/, 'js'), stripTypeScriptTypes(source).replace(/(from '\.[^']*)\.ts'/g, "$1.js'"))
}
// The sample server of the tests, in the version that this page belongs to.
const start = JSON.parse(readFileSync('../tests/doubles/state.json', 'utf8'))
start.state.server.version = /^version = "(.+)"/m.exec(readFileSync('../Cargo.toml', 'utf8'))[1]
put('demo/state.js', `export default ${JSON.stringify(start)}`)
put('demo/demo.css', readFileSync('demo/demo.css', 'utf8'))

for (const name of readdirSync(OUT, { recursive: true }).filter((file) => file.endsWith('.html'))) {
  const page = join(OUT, name)
  const html = readFileSync(page, 'utf8')
    // These two are written by hand in _document.tsx, so Next does not move them under the base.
    .replace(/(src|href)="\/(theme\.js|mark\.svg)"/g, `$1="${BASE}/$2"`)
    .replace('<head>', `<head>${HEAD}`)
  if (!html.includes(POLICY)) throw new Error(`${page}: no policy`)
  writeFileSync(page, html)
}
