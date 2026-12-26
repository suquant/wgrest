// The charts say what the tables say: a wrong figure, a missing cell and a bar that does not start
// at zero are red.   node --experimental-strip-types --test ui/tests/previews/charts.test.ts

import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, test } from 'node:test'

const repo = join(import.meta.dirname, '../../..')
const made: string[] = []
after(() => made.forEach((dir) => rmSync(dir, { recursive: true })))

// Figures of the tests' own, in the order of the table's columns: a new benchmark changes no test.
const ROWS: Record<string, string[]> = {
  'Image, compressed': ['9.6 MB', '82.8 MB', '85.6 MB', '27.1 MB', '17.3 MB, plus 40.7 MB beside it'],
  'Memory at rest, 10 devices': ['20.0 MB', '54.7 MB (53.9 to 54.9)', '120.8 MB (120.7 to 121.1)', '11.6 MB (11.2 to 11.8)', '10.4 MB (10.3 to 10.5); 7.9 MB (7.8 to 7.9) without the container beside it'],
  'Processor time at rest, in 300 s': ['1.00 s', '0.18 s (0.17 to 0.20)', '0.45 s (0.43 to 0.52)', '0.12 s (0.11 to 0.13)', '0.00 s (0.00 to 0.01)'],
  'From start to the first answer at `/`': ['1.0 s', '2.1 s (1.8 to 2.5)', '3.7 s (3.6 to 7.9)', '0.7 s', '3.3 s (1.9 to 4.2)'],
  'First page, bytes': ['100.0 kB', '3078.0 kB', '926.7 kB', '2954.3 kB', '1094.4 kB'],
}

/** A copy of the tables with these figures, with every cell of wgrest measured if `measured`. */
function tree(measured = true) {
  const root = mkdtempSync(join(tmpdir(), 'charts-'))
  made.push(root)
  mkdirSync(join(root, 'docs/img'), { recursive: true })
  cpSync(join(repo, 'docs/forestvpn.md'), join(root, 'docs/forestvpn.md'))
  writeFileSync(join(root, 'README.md'), '')
  let bench = readFileSync(join(repo, 'docs/benchmarks.md'), 'utf8')
  for (const [row, [own, ...others]] of Object.entries(ROWS)) {
    const line = bench.split('\n').find((l) => l.startsWith(`| ${row} |`))
    assert(line, `docs/benchmarks.md: no row "${row}"`)
    const cell = measured || row.startsWith('Image') ? own : `waits: ${row}`
    bench = bench.replace(line, () => `| ${[row, cell, ...others].join(' | ')} |`)
  }
  writeFileSync(join(root, 'docs/benchmarks.md'), bench)
  return root
}
const run = (root: string, ...args: string[]) =>
  spawnSync(process.execPath, ['--experimental-strip-types', join(import.meta.dirname, 'charts.ts'), ...args], { env: { ...process.env, CHARTS_ROOT: root }, encoding: 'utf8' })
const edit = (root: string, file: string, from: string | RegExp, to: string) => {
  const text = readFileSync(join(root, file), 'utf8')
  const next = text.replace(from, to)
  assert.notEqual(next, text, `${file}: nothing to replace`)
  writeFileSync(join(root, file), next)
}

test('a figure that is not measured stops the drawing, and --draft says so in the picture', () => {
  const root = tree(false)
  const refused = run(root)
  assert.equal(refused.status, 1)
  assert.match(refused.stderr, /row "Memory at rest, 10 devices", wgrest: waits/)
  assert.equal(run(root, '--draft').status, 0)
  assert.match(readFileSync(join(root, 'docs/img/chart-memory-light.svg'), 'utf8'), /not measured yet/)
  assert.equal(run(root, '--check').status, 0)
})

test('where the runs lie apart, a line and the text say how far', () => {
  const root = tree()
  assert.equal(run(root).status, 0)
  const svg = readFileSync(join(root, 'docs/img/chart-start-light.svg'), 'utf8')
  assert.match(svg, />3\.7 s</)
  assert.match(svg, />3\.6 to 7\.9</)
  // Its range is wide enough to be seen as a line.
  assert.match(svg, /v10M[\d.]+ \d+H[\d.]+M/)
})

test('a wrong figure is red', () => {
  const root = tree()
  assert.equal(run(root).status, 0)
  assert.equal(run(root, '--check').status, 0)
  edit(root, 'docs/benchmarks.md', '54.7 MB', '45.7 MB')
  assert.match(run(root, '--check').stderr, /chart-memory-light\.svg differs/)
})

test('a missing cell is red', () => {
  const root = tree()
  edit(root, 'docs/benchmarks.md', '| 82.8 MB |', '| |')
  const refused = run(root, '--draft')
  assert.equal(refused.status, 1)
  assert.match(refused.stderr, /no cell for row "Image, compressed", column "wg-easy"/)
})

test('every bar starts at zero and is as long as its figure', () => {
  const root = tree()
  assert.equal(run(root).status, 0)
  for (const name of ['memory', 'image', 'start', 'page', 'fvpnq']) {
    const svg = readFileSync(join(root, `docs/img/chart-${name}-light.svg`), 'utf8')
    const bars = [...svg.matchAll(/<path class="bar" d="M(\d+) \d+h([\d.]+)/g)]
    const figures = [...svg.matchAll(/class="fig"[^>]*>([\d.]+) [^<]*<\/text>(?:\n<text[^>]*class="note">([^<]*))?/g)]
    assert.equal(bars.length, figures.length, name)
    const scale = bars.map((bar, i) => {
      assert.equal(bar[1], bars[0]![1], `${name}: the bars do not start on one line`)
      // "10.4 MB" with "7.9 alone": the solid bar is the program alone. The end is rounded by 4.
      const alone = /([\d.]+) alone/.exec(figures[i]![2] ?? '')?.[1]
      return (Number(bar[2]) + 4) / Number(alone ?? figures[i]![1])
    })
    for (const s of scale) assert(Math.abs(s - scale[0]!) / scale[0]! < 0.005, `${name}: not one scale: ${scale}`)
  }
  const heights = ['memory', 'image', 'start', 'page'].map((name) => / height="(\d+)"/.exec(readFileSync(join(root, `docs/img/chart-${name}-light.svg`), 'utf8'))![1])
  assert.deepEqual([heights[1], heights[3]], [heights[0], heights[2]], `two cards of a row are not equally high: ${heights}`)
  edit(root, 'docs/img/chart-image-light.svg', 'class="bar" d="M126', 'class="bar" d="M146')
  assert.match(run(root, '--check').stderr, /chart-image-light\.svg differs/)
})

test('the title of the fvpnq chart says what its table says', () => {
  const root = tree()
  const title = () => /<title>([^<]*)</.exec(readFileSync(join(root, 'docs/img/chart-fvpnq-light.svg'), 'utf8'))![1]
  assert.equal(run(root).status, 0)
  assert.equal(title(), 'fvpnq moved 2.2 to 2.9 times as much data')
  edit(root, 'docs/forestvpn.md', '11.3 Gbit/s', '19.5 Gbit/s')
  assert.equal(run(root).status, 0)
  assert.equal(title(), 'fvpnq moved 2.2 to 5.0 times as much data')
  edit(root, 'docs/forestvpn.md', '10.5 Gbit/s', '4.0 Gbit/s')
  assert.match(run(root).stderr, /would not be true/)
})

test('where another program does better, the README says it in sentences', () => {
  const root = tree()
  const said = run(root).stdout
  assert.match(said, /^wgrest does not come first in everything\. /m)
  assert.match(said, / wireguard-ui uses less memory at rest: 10\.4 MB, 7\.9 alone, against 20\.0 MB for wgrest\./)
  assert.match(said, / wg-portal answers sooner after a start: 0\.7 s against 1\.0 s for wgrest\./)
  assert.match(said, / wireguard-ui uses less processor time at rest: 0\.00 s against 1\.00 s for wgrest\./)
  assert.doesNotMatch(said, /does better in/)
})
