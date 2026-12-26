# `just check` is the gate. `just check-<package>` is what one package is done by.
# On Linux with root the gate also runs the namespace tests and measures coverage.
# --norc: over ssh bash would read ~/.bashrc, which `-u` does not survive.
set shell := ["bash", "--norc", "-euo", "pipefail", "-c"]

export CARGO_TARGET_DIR := env_var_or_default("CARGO_TARGET_DIR", justfile_directory() / "target")
export NEXT_TELEMETRY_DISABLED := "1"
features := "--locked --features wgrest-core/openapi"
linux_root := if os() + `id -u` == "linux0" { "yes" } else { "" }

# Every part of the gate.
check: fmt clippy deny length openapi ui tests

fmt:
    cargo fmt --all --check
    cargo fmt --manifest-path fuzz/Cargo.toml --check

clippy:
    cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
    cargo check --locked --manifest-path fuzz/Cargo.toml

deny:
    cargo deny check

# At most 500 lines in a file, 800 in a test file.
length:
    cargo run --locked -q -p xtask -- length
    @! grep -nE '\| *grep -[a-zA-Z]*q' tests/netns/*.sh || { echo "behind a pipe it is has (tests/netns/lib.sh), not grep -q"; exit 1; }

# api/openapi.json is what the types say.
openapi:
    cargo run --locked -q -p xtask -- openapi

# The page: types from the API, type check, tests, build, byte budget.
ui:
    cd ui && npm ci --no-audit --no-fund && npm run check
    cargo run --locked -q -p xtask -- budget

# Every package's own command beside the gate: the floors, the HTTP, login and browser tests
# and the fuzzing run nowhere else. For CI and for the joint run.
check-all: check check-skeleton check-state check-tunnels check-network check-exits check-keeper check-web check-ui check-browser check-linux check-openwrt check-engine check-release check-login check-docs check-demo

# On whole machines, and the figures of the README.
matrix *rows: (_need "tests/lab/matrix.sh")
    tests/lab/matrix.sh {{rows}}

bench *programs: (_need "tests/lab/bench.sh")
    tests/lab/bench.sh {{programs}}

# The docs: links, routes, verbs of the shell, and charts that say what the tables say.
check-docs:
    bash tests/docs/run.sh
    node --experimental-strip-types --test ui/tests/previews/charts.test.ts
    node --experimental-strip-types ui/tests/previews/charts.ts --check

# The page with a made-up server inside it, for GitHub Pages, into ui/demo-out.
demo:
    cd ui && npm ci --no-audit --no-fund && node demo/build.mjs

# The demo in a browser: what a visitor does, and no request but for its own files.
check-demo: demo
    cd ui && npx playwright install chromium >/dev/null && npx playwright test -c tests/demo/playwright.config.ts

# Makes the pictures in docs/img again (Linux, Node).
previews *args:
    ui/tests/previews/run.sh {{args}}

# Unit tests; on Linux with root also the namespace tests, all of it under coverage.
tests:
    {{ if linux_root == "yes" { "just cover" } else { "cargo test --workspace " + features + " && echo 'namespace tests and cover skipped: they need Linux and root (just lab check)'" } }}

# Coverage of the unit tests and, with root, of the namespace tests. The gate is in budget.json.
cover:
    just _instrumented $(ls tests/netns/*.sh | grep -v '/lib\.sh$')
    jq -e --slurpfile budget budget.json '.data[0].totals.lines.percent >= $budget[0].coverage_lines' "$CARGO_TARGET_DIR/cov/cov.json" >/dev/null || { echo "fewer lines are covered than budget.json asks"; exit 1; }

# Runs the unit tests and the namespace scripts instrumented and writes cov.json.
_instrumented *scripts:
    #!/usr/bin/env bash
    set -euo pipefail
    export CARGO_TARGET_DIR="$CARGO_TARGET_DIR/cov"
    source <(cargo llvm-cov show-env --sh)
    cargo llvm-cov clean --workspace
    cargo test --workspace {{features}}
    if [ -n "{{linux_root}}" ]; then
        cargo build --locked -p wgrest
        for script in {{scripts}}; do
            echo "== $script"
            WGREST_BIN="$CARGO_TARGET_DIR/debug/wgrest" timeout 900 "$script"
        done
    fi
    left_out='/tests/|tests\.rs'
    cargo llvm-cov report --summary-only --ignore-filename-regex "$left_out"
    cargo llvm-cov report --json --summary-only --ignore-filename-regex "$left_out" \
        --output-path "$CARGO_TARGET_DIR/cov.json"

# The named files have at least this share of their lines covered.
_floor percent netns +files:
    #!/usr/bin/env bash
    set -euo pipefail
    just _instrumented {{netns}}
    report="$CARGO_TARGET_DIR/cov/cov.json"
    for file in {{files}}; do
        jq -r --arg f "/$file" '.data[0].files[] | select(.filename | endswith($f)) | "\($f[1:]): \(.summary.lines.percent | floor)% of lines, floor {{percent}}%"' "$report"
        jq -e --arg f "/$file" '[.data[0].files[] | select(.filename | endswith($f)) | .summary.lines.percent >= {{percent}}] == [true]' "$report" >/dev/null ||
            { echo "$file: below the floor"; exit 1; }
    done

_root:
    [ -n "{{linux_root}}" ] || { echo "needs Linux and root: just lab <recipe>" >&2; exit 1; }

# A package whose tests are not written yet is red, not skipped.
_need +paths:
    for p in {{paths}}; do [ -e "$p" ] || { echo "$p: not written yet" >&2; exit 1; }; done

_netns +names: (_need prepend("tests/netns/", append(".sh", names)))
    for n in {{names}}; do timeout 900 "tests/netns/$n.sh"; done

# Sixty seconds of each fuzz target (nightly Rust and cargo-fuzz).
_fuzz +targets:
    for t in {{targets}}; do timeout 900 cargo +"${WGREST_NIGHTLY:-nightly}" fuzz run "$t" -- -max_total_time=60; done

# 1: the walking skeleton.
check-skeleton: (_netns "skeleton")

# 2: state.
check-state: && (_fuzz "conf" "uci" "bundle")
    cargo test {{features}} -p wgrest-core
    just _floor 95 '' crates/core/src/conf.rs crates/core/src/change.rs

# 3: tunnels.
check-tunnels: _root (_need "tests/netns/engine.sh") && (_fuzz "netlink" "text")
    cargo test {{features}} -p wgrest-core -p wgrest-host
    just _floor 90 tests/netns/engine.sh crates/core/src/diff.rs crates/host/src/converge.rs crates/host/src/netlink.rs

# 4: network.
check-network: _root (_need "tests/netns/route.sh" "tests/netns/leak.sh" "tests/netns/neighbours.sh" "tests/netns/check.sh")
    cargo test {{features}} -p wgrest-core -p wgrest-host
    just _floor 90 'tests/netns/route.sh tests/netns/leak.sh tests/netns/neighbours.sh tests/netns/check.sh' crates/core/src/netplan.rs

# 5: exits and the engine file.
check-exits: (_netns "exits") && (_fuzz "provider" "ctl")
    cargo test {{features}} -p wgrest-host

# 6: keeper.
check-keeper: _root (_need "tests/netns/keeper.sh")
    cargo test {{features}} -p wgrest-host -p wgrest-doubles
    just _floor 95 tests/netns/keeper.sh crates/host/src/store_files.rs

# 7: web. Run it here and with `just lab`.
check-web: (_need "tests/http/run.sh") && (_fuzz "line")
    cargo test {{features}} -p wgrest-web -p wgrest-doubles
    tests/http/run.sh

# 8: the page (80% of the lines in ui/src/lib is part of `npm test`).
check-ui: (_need "ui/tests/e2e/run.sh") ui
    ui/tests/e2e/run.sh

# The page in a browser against the real program, on a real kernel.
check-browser: _root (_need "tests/browser/run.sh")
    tests/browser/run.sh

# 9: Linux. Run it here and with `just lab`. The tests of the doubles build `fake-keeper`.
check-linux: (_need "tests/lab/linux/run.sh")
    cargo test {{features}} -p wgrest -p wgrest-doubles
    {{ if linux_root == "yes" { "tests/lab/linux/run.sh" } else { "echo 'lab tests skipped: they need Linux and root'" } }}

# 10: OpenWrt. Run it here and with `just lab`.
check-openwrt: (_need "tests/lab/openwrt/run.sh")
    cargo test {{features}} -p wgrest-host
    {{ if linux_root == "yes" { "tests/lab/openwrt/run.sh" } else { "echo 'lab tests skipped: they need Linux and root'" } }}

# ForestVPN's engine, fetched from a stand-in. Run it with `just lab`.
check-engine: _root (_need "tests/lab/engine.sh")
    tests/lab/engine.sh

# 11: release, on a Linux host.
check-release: (_need "packaging/release/test.sh")
    packaging/release/test.sh

# 12: login.
check-login: (_need "tests/login/run.sh")
    tests/login/run.sh
    just _floor 95 '' crates/host/src/auth.rs crates/host/src/auth/line.rs crates/host/src/auth/secret.rs

# Copies the tree to the Linux host in WGREST_LAB and runs a recipe there with root. Each
# worktree of each person has a folder and a target folder of its own there, and recipes take
# turns, so that several can share one host.
# WGREST_LAB_SSH is the ssh command to use, when plain `ssh` does not reach it.
lab +recipe:
    #!/usr/bin/env bash
    set -euo pipefail
    [ -n "${WGREST_LAB:-}" ] || { echo "just lab: set WGREST_LAB to a throwaway Linux host that ssh reaches as root or with sudo." >&2; exit 1; }
    ssh=${WGREST_LAB_SSH:-ssh}
    name="$(basename "$PWD")-$(id -un)"
    dir="wgrest-lab/$name"
    git ls-files -z --cached --others --exclude-standard | COPYFILE_DISABLE=1 tar --no-xattrs -czf - --null -T - |
        $ssh "$WGREST_LAB" "rm -rf '$dir' && mkdir -p '$dir' && tar -xzf - -C '$dir'"
    # Without debug information a target folder is a third of the size.
    $ssh "$WGREST_LAB" "cd '$dir'"' && s=; [ "$(id -u)" = 0 ] || s="sudo -E env PATH=$PATH"
        CARGO_PROFILE_DEV_DEBUG=0 CARGO_TARGET_DIR="$HOME/wgrest-target/'"$name"'" flock -o "$HOME/wgrest-lab.lock" $s just {{recipe}}'
