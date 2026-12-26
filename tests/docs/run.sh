#!/usr/bin/env bash
# The docs: relative links and anchors resolve, the route table of rest-api.md and
# api/openapi.json name the same routes, every `wgrest <verb>` is a verb of the shell, and CI runs
# every part of `just check-all`.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."
exec python3 -I - <<'PY'
import json, re, subprocess, sys
from pathlib import Path

files = subprocess.run(['git', 'ls-files', '--cached', '--others', '--exclude-standard', '*.md'],
                       capture_output=True, text=True).stdout.split()
files = [Path(f) for f in files] or [p for p in Path('.').rglob('*.md')
                                     if not {'target', 'node_modules'} & set(p.parts)]
FENCE = re.compile(r'^\s*```.*?^\s*```', re.M | re.S)
bad = []

def anchors(path):
    seen = {}
    out = set()
    for head in re.findall(r'^#{1,6} +(.*)$', FENCE.sub('', path.read_text()), re.M):
        slug = re.sub(r'[^\w\- ]', '', re.sub(r'\[(.*?)\]\(.*?\)', r'\1', head).strip().lower())
        slug = slug.replace(' ', '-')
        n = seen.get(slug, 0)
        seen[slug] = n + 1
        out.add(f'{slug}-{n}' if n else slug)
    return out

for f in files:
    text = FENCE.sub('', f.read_text())
    links = re.findall(r'\]\(([^)\s]+)\)', text) + re.findall(r'(?:src|srcset)="([^"]+)"', text)
    for link in links:
        if re.match(r'[a-z]+:', link):
            continue
        path, _, anchor = link.partition('#')
        target = (f.parent / path) if path else f
        if not target.exists():
            bad.append(f'{f}: no file {link}')
        elif anchor and target.suffix == '.md' and anchor not in anchors(target):
            bad.append(f'{f}: no anchor {link}')

api = json.load(open('api/openapi.json'))['paths']
api = {f'{m.upper()} {p}' for p, v in api.items() for m in v
       if m in ('get', 'post', 'put', 'patch', 'delete')}
table = re.findall(r'^\| (GET|POST|PUT|PATCH|DELETE) \| `([^`]+)` \|',
                   Path('docs/rest-api.md').read_text(), re.M)
table = {f'{m} {p}' for m, p in table}
bad += [f'rest-api.md: route missing: {r}' for r in sorted(api - table)]
bad += [f'rest-api.md: no such route: {r}' for r in sorted(table - api)]

usage = re.search(r'const USAGE: &str = "wgrest <verb>(.*?)`wgrest <verb>',
                  Path('crates/wgrest/src/cli/mod.rs').read_text(), re.S).group(1)
verbs = set(usage.replace('\\n', ' ').split())
for f in files:
    text = f.read_text()
    # Commands: inline code, and lines of code blocks, also after `docker compose ... wgrest`.
    code = [c for block in FENCE.findall(text) for c in block.splitlines()]
    code += re.findall(r'`([^`\n]+)`', FENCE.sub('', text))
    for line in code:
        found = re.match(r'\s*(?:(?:\$ )?|docker compose (?:exec|run --rm) wgrest )wgrest +([a-z][a-z-]*)', line)
        if found and found.group(1) not in verbs:
            bad.append(f'{f}: not a verb: wgrest {found.group(1)}')

parts = re.search(r'^check-all: (.*)$', Path('justfile').read_text(), re.M).group(1).split()
ci = re.findall(r'^ +recipes: (.*)$', Path('.github/workflows/check.yml').read_text(), re.M)
bad += [f'check.yml: in no part: {p}' for p in parts if p not in ' '.join(ci).split()]

print('\n'.join(bad) if bad else f'docs: {len(files)} files, {len(api)} routes: PASS')
sys.exit(1 if bad else 0)
PY
