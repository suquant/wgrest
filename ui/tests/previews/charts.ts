// Draws the charts and the exit picture of the README as SVG, from the tables in docs/.
//   node --experimental-strip-types ui/tests/previews/charts.ts [--draft|--check]
// A cell that is not measured stops it; `--draft` draws that cell as an empty outline. `--check`
// writes nothing and fails if docs/img or README.md differs from the tables.

import { existsSync, readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'

const ROOT = process.env.CHARTS_ROOT ?? join(import.meta.dirname, '../../..')
const flag = process.argv[2] ?? ''
const read = (file: string) => readFileSync(join(ROOT, file), 'utf8')
function stop(why: string): never {
  console.error(`charts: ${why}`)
  process.exit(1)
}
if (!['', '--draft', '--check'].includes(flag)) stop(`unknown argument ${flag}`)

// --- the tables

/** The rows of the first table after `from` whose first heading cell is `head`, by first cell. */
function table(file: string, text: string, head: string, column: string) {
  const lines = text.split('\n').map((l) => l.trim())
  const cells = (l: string) => l.slice(1, -1).split('|').map((c) => c.trim())
  const at = lines.findIndex((l) => l.startsWith('|') && cells(l)[0] === head && cells(l).includes(column))
  if (at < 0) stop(`${file}: no table with the column "${column}"`)
  const names = cells(lines[at]!)
  const rows = new Map<string, Map<string, string>>()
  for (let i = at + 2; lines[i]?.startsWith('|'); i++) {
    const row = cells(lines[i]!)
    rows.set(row[0]!, new Map(names.map((n, k) => [n, row[k] ?? ''])))
  }
  return (row: string, col: string) => rows.get(row)?.get(col) || stop(`${file}: no cell for row "${row}", column "${col}"`)
}

const bench = read('docs/benchmarks.md')
const PROGRAMS = ['wgrest', 'wg-easy', 'WGDashboard', 'wg-portal', 'wireguard-ui']
const found = (pattern: RegExp, what: string) => pattern.exec(bench) ?? stop(`docs/benchmarks.md: no ${what}`)
const date = new Date(found(/^- Date: (\d{4}-\d\d-\d\d)$/m, 'line "Date"')[1]!)
  .toLocaleDateString('en-GB', { day: 'numeric', month: 'long', year: 'numeric', timeZone: 'UTC' })
const settings = found(/^- Settings: (\d+) runs of each, (\d+) devices, (\d+) s at rest/m, 'line "Settings"')
const [runs, devices, rest] = [settings[1]!, settings[2]!, settings[3]!]
const versions = table('docs/benchmarks.md', bench, 'Program', 'Version')
const version = (p: string) => /v?(\d+\.\d+\.\d+)/.exec(versions(p, 'Version'))?.[1] ?? stop(`docs/benchmarks.md: no version of ${p}`)
const results = table('docs/benchmarks.md', bench, '', 'wgrest')
const unfinished = bench.includes('they are not final')

/** `value` is the solid part and `beside` the part of a second container; `text` is from the cell,
 *  `figure` and `note` are what stands in bold and in small words at the end of the bar. */
type Bar = { name: string; sub: string; ours: boolean; value: number | null; beside: number; text: string; figure: string; note: string; alt: string; range?: [number, number]; group?: string }
const waiting: string[] = []

const N = String.raw`([\d.]+)`
const RANGE = String.raw`(?: \([^)]*\))?`
const ROWS = {
  image: { row: 'Image, compressed', unit: 'MB', form: `^${N} MB(?:, plus ${N} MB beside it)?$` },
  download: { row: 'Program download, compressed', unit: 'MB', form: `^${N} MB$` },
  memory: { row: `Memory at rest, ${devices} devices`, unit: 'MB', form: `^${N} MB${RANGE}(?:; ${N} MB${RANGE} without the container beside it)?$` },
  cpu: { row: `Processor time at rest, in ${rest} s`, unit: 's', form: `^${N} s${RANGE}$` },
  start: { row: 'From start to the first answer at `/`', unit: 's', form: `^${N} s${RANGE}$` },
  page: { row: 'First page, bytes', unit: 'kB', form: `^${N} kB${RANGE}$` },
}
type Key = keyof typeof ROWS

/** The measured and unmeasured bars of one row, best first, the unmeasured last. */
function bars(key: Key): Bar[] {
  const { row, unit, form } = ROWS[key]
  const list: Bar[] = []
  for (const program of PROGRAMS) {
    const cell = results(row, program)
    if (cell === 'none released') continue
    const ours = program === 'wgrest'
    const bar: Bar = { name: program, sub: version(program), ours, value: null, beside: 0, text: 'not measured yet', figure: '', note: '', alt: `${program} not measured yet` }
    if (/^(waits|failed)\b/.test(cell)) {
      waiting.push(`row "${row}", ${program}: ${cell}`)
      list.push(bar)
      continue
    }
    const m = new RegExp(form).exec(cell) ?? stop(`docs/benchmarks.md: row "${row}", ${program}: not a figure in the expected form: ${cell}`)
    let [value, beside, text, alt] = [Number(m[1]), 0, `${m[1]} ${unit}`, `${program} ${m[1]}`]
    const notes: string[] = []
    if (m[2] !== undefined && key === 'image') {
      ;[beside, text, alt] = [Number(m[2]), `${m[1]} ${unit}, + ${m[2]} beside it`, `${program} ${m[1]}, plus ${m[2]} beside it`]
      notes.push(`+ ${m[2]} beside it`)
    } else if (m[2] !== undefined) {
      // Memory: the cell has the sum first, then the program alone.
      ;[value, beside, text] = [Number(m[2]), Number(m[1]) - Number(m[2]), `${m[1]} ${unit}, ${m[2]} alone`]
      notes.push(`${m[2]} alone`)
    }
    if (ours && unfinished && (key === 'image' || key === 'download')) bar.sub += ', not final'
    if (bar.sub.endsWith('not final')) alt += ' (not final)'
    // The first brackets of a cell are the lowest and highest run of what the whole bar shows.
    const runsApart = /^[\d.]+ \w+ \(([\d.]+) to ([\d.]+)\)/.exec(cell)
    if (runsApart) {
      const said = ` (${runsApart[1]} to ${runsApart[2]})`
      text = text.replace(`${m[1]} ${unit}`, `$&${said}`)
      alt += said
      bar.range = [Number(runsApart[1]), Number(runsApart[2])]
      notes.push(`${notes.length ? 'runs ' : ''}${runsApart[1]} to ${runsApart[2]}`)
    }
    list.push({ ...bar, value, beside, text, figure: `${m[1]} ${unit}`, note: notes.join(', '), alt })
  }
  // By the program's own figure: what stands beside it can be left out.
  const total = (b: Bar) => b.value ?? Infinity
  return list.sort((a, b) => total(a) - total(b))
}

// A card is 410 wide, shown as it is on a desktop. Every bar starts at X0 and no text ends past END.
const [X0, END, TOP, STEP, BAR] = [126, 390, 72, 42, 18]

type Chart = { file: string; title: string; unit: string; head: string[]; bars: Bar[]; foot: string[] }
const chart = (file: string, key: Key, title: string, unit: string, foot: string[]): Chart => {
  const list = bars(key)
  if (list.some((b) => b.beside)) foot.push('Outline: the WireGuard container of its linuxserver example.', 'With WireGuard on the host it runs without it.')
  if (list.some((b) => lined(list, b))) foot.push('Line and small figures: lowest to highest run.')
  else if (list.some((b) => b.range)) foot.push('Small figures: lowest to highest run.')
  return { file, title, unit, head: [], bars: list, foot }
}

const forest = table('docs/forestvpn.md', read('docs/forestvpn.md'), 'Processors', 'fvpnq')
const gbit = (cpu: string, name: string) => {
  const cell = forest(cpu, name)
  return /^([\d.]+) Gbit\/s$/.exec(cell)?.[1] ?? stop(`docs/forestvpn.md: ${cpu} processors, ${name}: not "<figure> Gbit/s": ${cell}`)
}
const CPUS = ['2', '4']
// The title of the fvpnq chart is its result, so it is computed and cannot outlive the table.
const times = CPUS.map((cpu) => Number(gbit(cpu, 'fvpnq')) / Number(gbit(cpu, 'WireGuard in the kernel'))).sort((a, b) => a - b)
const [least, most] = [times[0]!.toFixed(1), times.at(-1)!.toFixed(1)]
if (!(Number(least) > 1)) stop('docs/forestvpn.md: fvpnq did not move more data, so the title of its chart would not be true')
const fvpnq: Chart = {
  file: 'chart-fvpnq',
  title: `fvpnq moved ${least === most ? least : `${least} to ${most}`} times as much data`,
  unit: 'Gbit/s between two Linux machines, bigger is better',
  head: ["ForestVPN's own test, December 2026: fvpnq at both ends, two", 'virtual machines on one computer, 10 runs, no post-quantum key.'],
  bars: CPUS.flatMap((cpu) =>
    ['fvpnq', 'WireGuard in the kernel'].map((name) => {
      const figure = gbit(cpu, name)
      const [short, sub] = name === 'fvpnq' ? [name, ''] : ['WireGuard', 'in the kernel']
      const group = `${cpu} processors`
      return { name: short, sub, group, ours: name === 'fvpnq', value: Number(figure), beside: 0, text: `${figure} Gbit/s`, figure: `${figure} Gbit/s`, note: '', alt: `${name}, ${group} ${figure}` }
    }),
  ),
  foot: [],
}

const CHARTS: Chart[] = [
  chart('chart-memory', 'memory', 'Memory at rest', 'MB, smaller is better', [`${devices} devices, ${rest} s at rest, median of ${runs} runs, one machine.`]),
  chart('chart-image', 'image', 'Container image to download', 'MB compressed, smaller is better', [`linux/amd64, all layers. ${date}.`]),
  chart('chart-start', 'start', 'From start to the first answer', 'seconds, smaller is better', [`Image already on the machine, no data yet, median of ${runs} runs.`]),
  chart('chart-page', 'page', 'Weight of the first page', 'kB over the network, smaller is better', [`Headless Chrome, empty cache, median of ${runs} runs.`]),
  fvpnq,
]

// --- the README sentence: where another program does better

const SAYS = {
  memory: 'uses less memory at rest',
  image: 'has a smaller container image',
  start: 'answers sooner after a start',
  page: 'has a lighter first page',
  download: 'is a smaller download',
  cpu: 'uses less processor time at rest',
}
const better: string[] = []
for (const key of Object.keys(SAYS) as (keyof typeof SAYS)[]) {
  const list = bars(key)
  const ours = list.find((b) => b.ours)
  const best = list[0]!
  if (ours?.value != null && !best.ours && best.value! < ours.value) {
    // The lowest and highest run stand in the table.
    const [theirs, mine] = [best.text, ours.text].map((t) => t.replace(/ \([\d.]+ to [\d.]+\)/g, ''))
    better.push(`${best.name} ${SAYS[key]}: ${theirs}${theirs!.includes(',') ? ',' : ''} against ${mine} for wgrest.`)
  }
}

const unmeasured = [...new Set(waiting)]
if (unfinished) unmeasured.push('docs/benchmarks.md says of wgrest\'s own sizes that "they are not final"')
if (unmeasured.length && flag === '') stop(`not measured yet (--draft draws it as such):\n  ${unmeasured.join('\n  ')}`)
const sentence = unmeasured.length ? 'The empty bars are not measured yet.' : better.length ? `wgrest does not come first in everything. ${better.join(' ')}` : ''

// --- drawing

const THEMES = {
  light: { fg: '#15181b', dim: '#454c53', label: '#5a626a', edge: '#7a838b', rule: '#d2d8dc', accent: '#175e8e', on: '#ffffff', bad: '#b81e36', card: '#f6f8fa', other: '#818b95' },
  dark: { fg: '#eceef0', dim: '#a9afb6', label: '#9198a0', edge: '#6b737c', rule: '#2d3238', accent: '#7fbee8', on: '#0b1116', bad: '#f27587', card: '#161b22', other: '#747e89' },
}
type Colors = (typeof THEMES)['light']
const FONT = "system-ui,-apple-system,'Segoe UI',Roboto,'Noto Sans',Helvetica,Arial,sans-serif"
const esc = (s: string) => s.replaceAll('&', '&amp;').replaceAll('<', '&lt;')
const num = (n: number) => String(Math.round(n * 100) / 100)

// A card is 410 wide, shown as it is on a desktop. Every bar starts at X0 and no text ends past END.
/** Pixels per unit: the longest bar with its words still ends inside the card. The widths of a
 *  character are those of the widest font here, at 14 px bold and 12 px. */
function scale(list: Bar[]) {
  return Math.min(
    ...list
      .filter((b) => b.value !== null)
      .map((b) => (END - X0 - 8 - Math.max(8.6 * b.figure.length, 6.4 * b.note.length)) / Math.max(b.value! + b.beside, b.range?.[1] ?? 0)),
  )
}

/** A shorter range line is only a blot at the end of its bar; its figures say it. */
function lined(list: Bar[], { range }: Bar) {
  return range !== undefined && scale(list) * (range[1] - range[0]) >= 8
}

/** How high a card is that holds all of its words. */
const need = ({ head, bars: list, foot }: Chart) =>
  TOP + 17 * head.length + 26 * new Set(list.flatMap((b) => b.group ?? [])).size + STEP * list.length + (foot.length ? 17 * foot.length + 18 : 0) + 4

/** A card with bars from zero on one linear scale; `lines` is the room that the foot has. */
function draw({ title, unit, head, bars: list, foot }: Chart, c: Colors, height: number, lines: number) {
  const per = scale(list)
  const text = (x: number, y: number, size: number, fill: string, s: string, more = '') => `<text x="${num(x)}" y="${y}" font-size="${size}" fill="${fill}"${more}>${esc(s)}</text>`
  const bold = ' font-weight="600"'
  const out = [
    `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 410 ${height}" width="410" height="${height}" font-family="${FONT}">`,
    `<title>${esc(title)}</title>`,
    `<rect x="4.5" y="4.5" width="401" height="${height - 9}" rx="10" fill="${c.card}" stroke="${c.rule}"/>`,
    text(20, 34, 16, c.fg, title, bold),
    text(20, 54, 13, c.label, unit),
    ...head.map((line, i) => text(20, 72 + 17 * i, 12, c.label, line)),
  ]
  let top = TOP + 17 * head.length
  list.forEach((bar, i) => {
    if (bar.group && bar.group !== list[i - 1]?.group) {
      out.push(text(20, top + 10, 13, c.fg, bar.group, bold))
      top += 26
    }
    const y = top
    top += STEP
    const paint = bar.ours ? c.accent : c.other
    out.push(text(20, bar.sub ? y + 7 : y + 14, 14, c.fg, bar.name, bar.ours ? ' font-weight="700"' : ''))
    if (bar.sub) out.push(text(20, y + 22, 12, c.label, bar.sub))
    if (bar.value === null) {
      out.push(`<rect x="${X0 + 0.75}" y="${y + 0.75}" width="16.5" height="${BAR - 1.5}" rx="4" fill="none" stroke="${paint}" stroke-width="1.5" stroke-dasharray="4 3"/>`)
      out.push(text(X0 + 26, y + 13, 12, c.label, 'not measured yet'))
      return
    }
    const solid = per * bar.value
    const beside = per * bar.beside
    out.push(`<path class="bar" d="M${X0} ${y}h${num(solid - 4)}q4 0 4 4v${BAR - 8}q0 4-4 4H${X0}z" fill="${paint}"/>`)
    if (beside) out.push(`<rect x="${num(X0 + solid + 2.75)}" y="${y + 0.75}" width="${num(beside - 2.75)}" height="${BAR - 1.5}" rx="3" fill="none" stroke="${paint}" stroke-width="1.5"/>`)
    let end = solid + beside
    if (lined(list, bar)) {
      const [low, high] = bar.range!.map((v) => num(X0 + per * v)) as [string, string]
      out.push(`<path d="M${low} ${y + 4}v10M${low} ${y + 9}H${high}M${high} ${y + 4}v10" fill="none" stroke="${c.fg}"/>`)
      end = Math.max(end, per * bar.range![1])
    }
    out.push(text(X0 + end + 8, bar.note ? y + 8 : y + 14, 14, c.fg, bar.figure, ' class="fig" font-weight="700"'))
    if (bar.note) out.push(text(X0 + end + 8, y + 22, 12, c.label, bar.note, ' class="note"'))
  })
  // Cards side by side have their rule and their first words at the foot on one line.
  if (foot.length) out.push(`<path d="M20 ${height - 17 * lines - 18}H390" stroke="${c.rule}"/>`)
  foot.forEach((line, i) => out.push(text(20, height - 16 - 17 * (lines - 1 - i), 12, c.label, line)))
  return out.join('\n') + '\n</svg>\n'
}

/** What happens when an exit stops (docs/exits.md, tests/netns/leak.sh): two rows, one difference. */
function leak(c: Colors) {
  const open = (x: number, y: number) =>
    `<circle cx="${x}" cy="${y}" r="8" fill="${c.accent}"/><path d="M${num(x - 3.6)} ${num(y + 0.3)}l2.5 2.5 4.8-5.4" fill="none" stroke="${c.on}" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"/>`
  const stopped = (x: number, y: number) =>
    `<path d="M${num(x - 3.3)} ${y - 8}h6.6l4.7 4.7v6.6l-4.7 4.7h-6.6l-4.7-4.7v-6.6zM${num(x - 2.8)} ${num(y - 2.8)}l5.6 5.6m0-5.6l-5.6 5.6" fill="none" stroke="${c.bad}" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"/>`
  const off = (x: number, y: number) => `<path d="M${x - 5} ${y}h10" stroke="${c.edge}" stroke-width="1.7" stroke-linecap="round"/>`
  const name = (x: number, y: number, s: string) => `<text x="${x}" y="${y}" font-size="14" font-weight="600" fill="${c.fg}">${esc(s)}</text>`
  const say = (x: number, y: number, s: string, color = c.dim) => `<text x="${x}" y="${y}" font-size="13" fill="${color}">${esc(s)}</text>`
  const row = (y: number, title: string, broken: boolean) => {
    const l = y + 28
    const red = broken ? c.bad : c.dim
    return [
      `<text x="0" y="${y}" font-size="16" font-weight="600" fill="${c.fg}">${title}</text>`,
      `<path d="M24 ${l}H144M176 ${l}H262" stroke="${c.accent}" stroke-width="2" fill="none"/>`,
      `<path d="M262 ${l}H280" stroke="${broken ? c.bad : c.accent}" stroke-width="2"${broken ? ' stroke-dasharray="4 4"' : ''}/>`,
      `<path d="M262 ${l + 5}V${l + 42}Q262 ${l + 50} 270 ${l + 50}H280" stroke="${c.edge}" stroke-width="1.5" stroke-dasharray="4 4" fill="none"/>`,
      (broken ? stopped : open)(8, l),
      open(160, l),
      (broken ? stopped : open)(294, l),
      off(294, l + 50),
      name(0, l + 28, 'Martin phone'),
      say(0, l + 46, broken ? 'No internet' : 'Online', red),
      name(152, l + 28, 'Your server'),
      say(152, l + 46, broken ? 'Holds the traffic' : 'Passing traffic'),
      name(312, l + 5, 'Amsterdam'),
      say(312, l + 22, broken ? 'No answer' : 'Open', red),
      name(312, l + 55, "Server's own address"),
      say(312, l + 72, broken ? 'Still not used' : 'Not used by this phone'),
      `<circle class="${broken ? 'b' : 'a'}" cx="24" cy="${l}" r="4" fill="${c.accent}"/>`,
    ]
  }
  // The dot is not there for a reader who asks for less motion, and after ten rounds for nobody.
  const style = `<style>
.a,.b{opacity:0}
@media (prefers-reduced-motion:no-preference){
.a{animation:a 6s linear 10}.b{animation:b 6s linear 10}
@keyframes a{0%{opacity:0;transform:none}3%{opacity:1}40%{opacity:1;transform:translateX(256px)}43%,100%{opacity:0;transform:translateX(256px)}}
@keyframes b{0%{opacity:0;transform:none}3%{opacity:1}19%{opacity:1;transform:translateX(120px)}34%{opacity:1;transform:translateX(120px)}43%,100%{opacity:0;transform:translateX(120px)}}
}</style>`
  return [
    `<svg xmlns="http://www.w3.org/2000/svg" viewBox="-2 0 484 312" width="484" height="312" font-family="${FONT}">`,
    '<title>What happens when an exit stops</title>',
    style,
    ...row(16, 'The exit works', false),
    `<path d="M0 142H480" stroke="${c.rule}"/>`,
    ...row(174, 'The exit stops', true),
    `<text x="0" y="304" font-size="14" font-weight="600" fill="${c.fg}">Nothing leaves from your server's own address.</text>`,
    '</svg>\n',
  ].join('\n')
}

// --- the files and the README

// The panel charts stand two in a row: each row has one height. The fvpnq chart is alone in its own.
function card(c: Chart, i: number, colors: Colors) {
  const row = CHARTS.slice(i - (i % 2), i - (i % 2) + 2)
  return draw(c, colors, Math.max(...row.map(need)), Math.max(...row.map((r) => r.foot.length)))
}
const files = Object.entries(THEMES).flatMap(([theme, colors]) => [
  ...CHARTS.map((c, i) => [`docs/img/${c.file}-${theme}.svg`, card(c, i, colors)] as const),
  [`docs/img/leak-${theme}.svg`, leak(colors)] as const,
])
const alts = CHARTS.map((c) => `${c.title}${c === fvpnq ? '.' : ' in'} ${c.unit}: ${c.bars.map((b) => b.alt).join(', ')}.`)
const wrong: string[] = []
if (flag === '--check') {
  for (const [file, svg] of files) if (!existsSync(join(ROOT, file)) || read(file) !== svg) wrong.push(`${file} differs from the tables; make it again with just previews`)
} else {
  for (const [file, svg] of files) writeFileSync(join(ROOT, file), svg)
}

// A README that shows the charts says in words what they show.
const readme = read('README.md')
const wanted = [...alts, sentence].filter(Boolean)
if (readme.includes('docs/img/chart-')) for (const text of wanted) if (!readme.includes(text)) wrong.push(`README.md does not contain: ${text}`)
console.log(wanted.join('\n'))
if (wrong.length) stop(`\n  ${wrong.join('\n  ')}`)
console.log(`charts: ${files.length} pictures ${flag === '--check' ? 'agree with the tables' : 'written'}${unmeasured.length ? ' (DRAFT: not all is measured)' : ''}`)
