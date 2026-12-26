#!/usr/bin/env bash
# The figures of docs/benchmarks.md: `just lab bench`, or as root `tests/lab/bench.sh`.
# Needs Linux with cgroup v2, docker, curl, the WireGuard module and the network. It takes about
# 110 minutes, prints the report and removes the containers and images it made.
# For a look at one program: BENCH_RUNS=1 BENCH_REST=10 tests/lab/bench.sh wg-easy
# shellcheck source=lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
# shellcheck source=bench/images.sh
source "$ROOT/tests/lab/bench/images.sh"
# shellcheck source=bench/programs.sh
source "$ROOT/tests/lab/bench/programs.sh"

RUNS=${BENCH_RUNS:-3}
REST=${BENCH_REST:-300}
DEVICES=10
if [ $# -gt 0 ]; then PROGRAMS=("$@"); else PROGRAMS=(wg-easy wgdashboard wg-portal wireguard-ui); fi

for tool in docker curl; do command -v "$tool" >/dev/null || fail "needs $tool"; done
[ -f /sys/fs/cgroup/cgroup.controllers ] || fail "needs cgroup v2"
modprobe wireguard
# Their compose files name their containers: one that is here already is not ours to touch.
for name in wg-easy wgdashboard wg-portal wireguard wireguard-ui; do
    ! docker container inspect "$name" >/dev/null 2>&1 || fail "a container named $name is here already"
done

WORK=$(mktemp -d /var/tmp/wgrest-bench.XXXXXX)
P=wgrest-bench-$$
OURS=$P-image
MADE=() # images that were not here before
RESULTS=$WORK/results
: >"$RESULTS"

cleanup() {
    docker ps -aq --filter "label=com.docker.compose.project=$P" | xargs -r docker rm -f -v >/dev/null
    docker ps -aq --filter "name=$P" | xargs -r docker rm -f -v >/dev/null
    docker volume ls -q --filter "label=com.docker.compose.project=$P" | xargs -r docker volume rm >/dev/null
    docker network ls -q --filter "label=com.docker.compose.project=$P" | xargs -r docker network rm >/dev/null
    for image in "${MADE[@]}"; do docker rmi "$image" >/dev/null 2>&1 || true; done
    rm -rf "$WORK"
}
trap cleanup EXIT
exec 3>&2 # progress stays on the screen while a run's own errors go to its file
log() { echo "[$(date -u +%H:%M:%S)] $*" >&3; }

get() { # image
    docker image inspect "$1" >/dev/null 2>&1 && return
    log "pull $1"
    timeout 900 docker pull -q "$1" >/dev/null
    MADE+=("$1")
}

jq_image=ghcr.io/jqlang/jq:1.8.1
if ! command -v jq >/dev/null; then
    get "$jq_image"
    jq() { docker run --rm -i "$jq_image" "$@"; }
fi

# The compressed size of an image: the sum of the layers of its linux/amd64 manifest, as the
# registry holds them. The same question for every image, ours from a registry of our own.
layers() {
    docker manifest inspect --insecure -v "$1" | jq '[.] | flatten
        | map(select(.Descriptor.platform.architecture // "amd64" | . == "amd64"))
        | .[0] | (.OCIManifest // .SchemaV2Manifest).layers | map(.size) | add'
}
note() { echo "$1 $2 $3" >>"$RESULTS"; } # metric program value

# --- wgrest, built as a release builds it, for x86_64 ----------------------------------------
BUILDER=wgrest-release:$(sha256sum "$ROOT/packaging/release/Dockerfile" | cut -c1-12)
if ! docker image inspect "$BUILDER" >/dev/null 2>&1; then
    log "build the release builder"
    timeout 1800 docker build -q -t "$BUILDER" - <"$ROOT/packaging/release/Dockerfile" >/dev/null
    MADE+=("$BUILDER")
fi
log "build wgrest"
mkdir -p "$WORK/src" "$WORK/image"
tar -C "$ROOT" --exclude=./target --exclude=./.git --exclude=./ui/node_modules --exclude=./ui/out \
    --exclude=./ui/.next -cf - . | tar -C "$WORK/src" -xf -
# The flags of xtask/src/release/build.rs for this one target.
timeout 3600 docker run --rm -v "$WORK/src:/wgrest" -w /wgrest -e HOME=/tmp -e CARGO_HOME=/tmp/cargo \
    -e CARGO_TARGET_DIR=/wgrest/target "$BUILDER" bash -euc '
    (cd ui && npm ci --no-audit --no-fund && npm run types && npm run build) >&2
    printf "%s\n" "#!/bin/sh" "n=\$#; i=0" "while [ \$i -lt \$n ]; do a=\$1; shift; i=\$((i+1))" \
        "case \$a in --target=*) ;; *) set -- \"\$@\" \"\$a\" ;; esac; done" \
        "exec zig cc -target x86_64-linux-musl \"\$@\"" >/tmp/cc
    printf "%s\n" "#!/bin/sh" "exec zig ar \"\$@\"" >/tmp/ar
    chmod 755 /tmp/cc /tmp/ar
    export CC_x86_64_unknown_linux_musl=/tmp/cc AR_x86_64_unknown_linux_musl=/tmp/ar
    export CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER=/tmp/cc
    export CFLAGS_x86_64_unknown_linux_musl="-ffile-prefix-map=/wgrest=/wgrest -ffile-prefix-map=/tmp/cargo=/cargo -ffile-prefix-map=/wgrest/target=/target"
    export CARGO_ENCODED_RUSTFLAGS=$(printf "%s\037" --remap-path-prefix=/wgrest=/wgrest \
        --remap-path-prefix=/tmp/cargo=/cargo --remap-path-prefix=/wgrest/target=/target)-Clink-self-contained=no
    cargo build --locked --release -p wgrest --target x86_64-unknown-linux-musl >&2
    cp target/x86_64-unknown-linux-musl/release/wgrest wgrest.bin
'
mv "$WORK/src/wgrest.bin" "$WORK/wgrest.bin"
rm -rf "$WORK/src" # the build tree: the disk is wanted for images
BINARY=$WORK/wgrest.bin
VERSION=$("$BINARY" --version)

# The archive that install.sh unpacks.
top=wgrest-archive
mkdir -p "$WORK/$top/systemd"
cp "$BINARY" "$WORK/$top/wgrest"
cp "$ROOT"/packaging/systemd/* "$WORK/$top/systemd/"
note program wgrest "$(tar --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner --format=gnu \
    --mode=u=rwX,go=rX -cf - -C "$WORK" "$top" | gzip -9 -n | wc -c)"

cp "$ROOT"/packaging/image/* "$WORK/image/"
cp "$BINARY" "$WORK/image/wgrest"
get "$REGISTRY"
log "build the image"
timeout 900 docker build -q -t "$OURS" "$WORK/image" >/dev/null
MADE+=("$OURS")
docker run -d --name "$P-registry" -p 127.0.0.1:5999:5000 "$REGISTRY" >/dev/null
docker tag "$OURS" "127.0.0.1:5999/$P"
MADE+=("127.0.0.1:5999/$P")
wait_for 30 curl -fsS -o /dev/null http://127.0.0.1:5999/v2/
docker push -q "127.0.0.1:5999/$P" >/dev/null
note image wgrest "$(layers "127.0.0.1:5999/$P")"
docker rm -f -v "$P-registry" >/dev/null

# --- the others -------------------------------------------------------------------------------
for image in "$CLI" "$CHROME" "$WG_EASY" "$WGD" "$WGP" "$WGUI" "$LSIO"; do get "$image"; done
by_digest() { echo "${1%%:*}@${1##*@}"; }
note image wg-easy "$(layers "$(by_digest "$WG_EASY")")"
note image wgdashboard "$(layers "$(by_digest "$WGD")")"
note image wg-portal "$(layers "$(by_digest "$WGP")")"
note image wireguard-ui "$(layers "$(by_digest "$WGUI")")"
note beside_image wireguard-ui "$(layers "$(by_digest "$LSIO")")"
curl -fsSL --retry 3 --max-time 300 -o "$WORK/wgp" \
    "https://github.com/h44z/wg-portal/releases/download/$WGP_TAG/wg-portal_linux_amd64"
note program wg-portal "$(gzip -9 -n -c "$WORK/wgp" | wc -c)"
curl -fsSL --retry 3 --max-time 300 -o "$WORK/wgui.tar.gz" \
    "https://github.com/ngoduykhanh/wireguard-ui/releases/download/$WGUI_TAG/wireguard-ui-$WGUI_TAG-linux-amd64.tar.gz"
note program wireguard-ui "$(wc -c <"$WORK/wgui.tar.gz")"

# --- one run of one program -------------------------------------------------------------------
# page PROGRAM ADDRESS [DOCKER RUN OPTIONS]: a new browser in a network of its own, which comes to
# the published port by a name, as a user's browser does, and reaches what else the page names.
NAME=panel.test
HOST=$(docker network inspect bridge -f '{{(index .IPAM.Config 0).Gateway}}')
page() { # program url docker-options...
    # wgrest's certificate is its own: the browser goes on past the warning, as its user does.
    docker run -d --name "$P-chrome" "${@:3}" "$CHROME" --ignore-certificate-errors >/dev/null
    local said
    said=$(timeout 120 docker run --rm --network "container:$P-chrome" -v "$ROOT/tests/lab/bench/page.mjs:/page.mjs:ro" \
        "$BUILDER" node /page.mjs "$2" 2>"$RUN/page.log") ||
        { tail -n 8 "$RUN/page.log" >&2; fail "no first page: $(grep -m1 -o 'Error: .*' "$RUN/page.log" || tail -n 1 "$RUN/page.log")"; }
    docker rm -f -v "$P-chrome" >/dev/null
    log "$1: first page ${said% *} requests, ${said#* } bytes:$(sed '1,/^--$/d' "$RUN/page.log" | tr '\n' ' ' | sed "s#${2%/}# #g")"
    note requests "$1" "${said% *}"
    note bytes "$1" "${said#* }"
}

compose() {
    docker run --rm -v /var/run/docker.sock:/var/run/docker.sock -v "$WORK:$WORK" -w "$RUN" "$CLI" \
        compose -p "$P" -f compose.yml -f override.yml "$@"
}

answers() {
    [ "$(curl -skL -m 2 --resolve "$NAME:${SITE##*:}:127.0.0.1" -o /dev/null -w '%{http_code}' "$SITE/")" = 200 ]
}
now_ms() { echo $(($(date +%s%N) / 1000000)); }

cgroup() { # container id
    local found
    found=$(find /sys/fs/cgroup -type d -name "*$1*" -print -quit)
    [ -n "$found" ] || fail "no cgroup of $1"
    echo "$found"
}
# All memory the kernel charges to the group (processes and the kernel's own for them) but its
# caches: the page cache of files and the reclaimable slab (names and inodes of files read), which
# change from run to run. Shared memory is counted: it is no cache.
memory() {
    awk -v all="$(cat "$1/memory.current")" \
        '$1 == "file" { file = $2 } $1 == "shmem" { shmem = $2 } $1 == "slab_reclaimable" { slab = $2 }
        END { printf "%.0f\n", all - file + shmem - slab }' "$1/memory.stat"
}
anonymous() { awk '$1 == "anon" { print $2 }' "$1/memory.stat"; }
cpu_us() { awk '$1 == "usage_usec" { print $2 }' "$1/cpu.stat"; }
total() { # function, groups...
    local f=$1 sum=0 g
    shift
    for g in "$@"; do sum=$((sum + $("$f" "$g"))); done
    echo "$sum"
}

# The devices are on the kernel's tunnel, whoever put them there.
on_tunnel() { # container
    docker run --rm --network "container:$1" --cap-add NET_ADMIN --entrypoint wg "$OURS" show all dump |
        awk -F'\t' 'NF == 9' | wc -l
}

run_one() { # program
    local program=$1 key=${1//-/_}
    local port_name=${key}_port scheme_name=${key}_scheme main t0 ids groups before
    local port=${!port_name} scheme=${!scheme_name:-http}
    SITE=$scheme://127.0.0.1:$port
    "${key}_files"
    t0=$(now_ms)
    compose up -d >&2
    until answers; do
        [ $(($(now_ms) - t0)) -lt 180000 ] || fail "no login page in 180 s"
        sleep 0.05
    done
    note start_ms "$program" $(($(now_ms) - t0))
    main=$program
    if [ "$program" = wgrest ]; then
        main=$(compose ps -q wgrest)
        wgrest_prepare
    fi
    page "$program" "$scheme://$NAME:$port/" --add-host "$NAME:$HOST"
    "${key}_devices"
    sleep 5
    [ "$(on_tunnel "$main")" = "$DEVICES" ] || fail "$(on_tunnel "$main") of $DEVICES devices are on the tunnel"
    mapfile -t ids < <(docker ps -q --no-trunc --filter "label=com.docker.compose.project=$P")
    groups=()
    for id in "${ids[@]}"; do groups+=("$(cgroup "$id")"); done
    before=$(total cpu_us "${groups[@]}")
    log "$program: at rest for $REST s"
    sleep "$REST"
    note cpu_ms "$program" $((($(total cpu_us "${groups[@]}") - before) / 1000))
    note memory "$program" "$(total memory "${groups[@]}")"
    note anonymous "$program" "$(total anonymous "${groups[@]}")"
    if [ "$program" = wireguard-ui ]; then
        note own_memory "$program" "$(memory "$(cgroup "$(docker inspect -f '{{.Id}}' wireguard-ui)")")"
    fi
    for id in "${ids[@]}"; do
        [ "$(docker inspect -f '{{.State.Running}} {{.RestartCount}}' "$id")" = 'true 0' ] ||
            fail "a container stopped or was restarted during the rest"
    done
    if [ "$program" = wgrest ]; then
        apart "${groups[0]}"
        thousand
    fi
}

# The two processes of wgrest, each by itself: smaps_rollup of every process of its container.
apart() { # cgroup
    local pid role said=''
    for pid in $(cat "$1/cgroup.procs"); do
        role=$(tr '\0' '\n' <"/proc/$pid/cmdline" | sed -n 2p)
        said="$said $role"
        note "pss_$role" wgrest "$(awk '$1 == "Pss:" { print $2 * 1024 }' "/proc/$pid/smaps_rollup")"
        note "anon_$role" wgrest "$(awk '$1 == "Anonymous:" { print $2 * 1024 }' "/proc/$pid/smaps_rollup")"
    done
    [ "$(tr ' ' '\n' <<<"$said" | sort | xargs)" = "keep web" ] || fail "other processes than keeper and web:$said"
}

# A new wgrest with 1,000 devices: one more beside them, then `wgrest up` on a machine that has
# nothing of them yet (a new network of the container) and once more, when all is there.
thousand() {
    local i main body answer times
    compose down -v >&2
    # The container makes its network when it starts for the first time.
    wgrest_files WGREST_RANGE=10.86.0.1/20
    compose up -d >&2
    wait_for 60 answers
    wgrest_prepare
    log "wgrest: add 1,000 devices"
    for i in $(seq 1000); do api POST /api/v1/devices "$(wgrest_body "d$i")" >/dev/null; done
    main=$(compose ps -q wgrest)
    [ "$(on_tunnel "$main")" = 1000 ] || fail "$(on_tunnel "$main") of 1000 devices are on the tunnel"
    # From the request on an open connection to the whole answer; the keeper answers when the
    # kernel has the device and the file is saved.
    for i in 1 2 3 4 5; do
        body=$(wgrest_body "more$i")
        sleep 5 # the keeper has done what the change before woke it to do
        answer=$(api POST /api/v1/devices "$body" -o "$RUN/added.json" -w '%{time_total} %{time_appconnect}')
        note add_us wgrest "$(awk '{ printf "%.0f", ($1 - $2) * 1000000 }' <<<"$answer")"
        api DELETE "/api/v1/devices/$(jq -r .device.device.id "$RUN/added.json")" >/dev/null
    done
    compose stop >&2
    times=$(compose run --rm -T --entrypoint sh wgrest -ec '
        used() { awk "/^usage_usec/ { print \$2 }" /sys/fs/cgroup/cpu.stat; }
        for turn in first again; do
            before=$(used)
            { time -p wgrest up; } 2>/tmp/time || { cat /tmp/time >&2; exit 1; }
            after=$(used)
            echo "$turn $(awk "/^real/ { print \$2 * 1000 }" /tmp/time) $((after - before))"
            [ "$(wg show all dump | awk -F"\t" "NF == 9" | wc -l)" = 1000 ]
        done')
    while read -r turn ms us; do
        note "${turn}_ms" wgrest "$ms"
        note "${turn}_cpu_us" wgrest "$us"
    done <<<"$times"
}

down() {
    docker ps -aq --filter "name=$P" | xargs -r docker rm -f -v >/dev/null
    [ ! -f "$RUN/compose.yml" ] || compose down -v >"$RUN/down.log" 2>&1
}

FAILED=()
for run in $(seq "$RUNS"); do
    for program in wgrest "${PROGRAMS[@]}"; do
        RUN=$WORK/$program-$run
        mkdir -p "$RUN"
        log "run $run of $RUNS: $program"
        set +e
        (
            set -e
            run_one "$program"
        ) 2>"$RUN/err.log"
        status=$?
        set -e
        if [ "$status" != 0 ]; then
            why=$(grep '^FAIL:' "$RUN/err.log" | tail -n 1 || grep -v '^\[' "$RUN/err.log" | tail -n 1 || true)
            FAILED+=("$program, run $run: ${why:-status $status}")
            log "FAILED $program: $why"
            cat "$RUN/err.log" >&2
            compose logs --tail 30 >&2 || true
        fi
        down
    done
done

# --- the report -------------------------------------------------------------------------------
# cell METRIC PROGRAM DIVISOR DECIMALS UNIT: the median and, when they differ, lowest to highest.
cell() {
    awk -v m="$1" -v p="$2" '$1 == m && $2 == p { print $3 }' "$RESULTS" | sort -n |
        awk -v d="$3" -v n="$4" -v unit="$5" '
            { v[NR] = $1 / d }
            END {
                if (!NR) { printf "failed, see below"; exit }
                f = "%." n "f"
                mid = NR % 2 ? v[(NR + 1) / 2] : (v[NR / 2] + v[NR / 2 + 1]) / 2
                printf f "%s", mid, unit
                if (sprintf(f, v[1]) != sprintf(f, v[NR])) printf " (" f " to " f ")", v[1], v[NR]
            }'
}
# row TITLE METRIC DIVISOR DECIMALS UNIT
row() {
    printf '| %s |' "$1"
    for p in wgrest wg-easy wgdashboard wg-portal wireguard-ui; do
        printf ' %s |' "$(cell "$2" "$p" "$3" "$4" "$5")"
    done
    echo
}
sized() { cell "$1" "$2" 1000000 1 ' MB'; }
# A `wgrest up`: the time on the clock and the processor time.
up_cell() {
    printf '%s; processor time %s' "$(cell "${1}_ms" wgrest 1000 2 ' s')" "$(cell "${1}_cpu_us" wgrest 1000000 2 ' s')"
}
apart_cell() {
    printf '%s, of it anonymous %s' "$(sized "pss_$1" wgrest)" "$(sized "anon_$1" wgrest)"
}

report() {
    local cpu memory_total virtual
    cpu=$(awk -F': ' '/^model name/ { print $2; exit }' /proc/cpuinfo)
    memory_total=$(awk '$1 == "MemTotal:" { printf "%.1f", $2 / 1048576 }' /proc/meminfo)
    virtual=$(systemd-detect-virt 2>/dev/null) || virtual=none
    cat <<MD
## Results

- Date: $(date -u +%Y-%m-%d)
- Machine: $cpu, $(nproc) processors, $memory_total GiB of memory, $(awk '$1 == "SwapTotal:" { print $2 }' /proc/meminfo) kB of swap, virtualisation: $virtual
- System: $(. /etc/os-release && echo "$PRETTY_NAME"), Linux $(uname -r), Docker $(docker version --format '{{.Server.Version}}'), cgroup v2
- Settings: $RUNS runs of each, $DEVICES devices, $REST s at rest, default settings of each program. A cell is the median; in brackets the lowest and the highest run, where they differ.

| Program | Version | Image measured |
|---|---|---|
| wgrest | $VERSION, built from this tree; program sha256 \`$(sha256sum "$BINARY" | cut -c1-64)\` | packaging/image/Dockerfile |
| wg-easy | $WG_EASY_TAG | \`$(by_digest "$WG_EASY")\` |
| WGDashboard | $WGD_TAG | \`$(by_digest "$WGD")\` |
| wg-portal | $WGP_TAG | \`$(by_digest "$WGP")\` |
| wireguard-ui | $WGUI_TAG | \`$(by_digest "$WGUI")\` |
| beside wireguard-ui | linuxserver/wireguard | \`$(by_digest "$LSIO")\` |

| | wgrest | wg-easy | WGDashboard | wg-portal | wireguard-ui |
|---|---|---|---|---|---|
MD
    printf '| Image, compressed | %s | %s | %s | %s | %s, plus %s beside it |\n' "$(sized image wgrest)" \
        "$(sized image wg-easy)" "$(sized image wgdashboard)" "$(sized image wg-portal)" \
        "$(sized image wireguard-ui)" "$(sized beside_image wireguard-ui)"
    printf '| Program download, compressed | %s | none released | none released | %s | %s |\n' \
        "$(sized program wgrest)" "$(sized program wg-portal)" "$(sized program wireguard-ui)"
    printf '| Memory at rest, 10 devices | %s | %s | %s | %s | %s; %s without the container beside it |\n' \
        "$(sized memory wgrest)" "$(sized memory wg-easy)" "$(sized memory wgdashboard)" \
        "$(sized memory wg-portal)" "$(sized memory wireguard-ui)" "$(sized own_memory wireguard-ui)"
    row 'of it, anonymous memory of the processes' anonymous 1000000 1 ' MB'
    row "Processor time at rest, in $REST s" cpu_ms 1000 2 ' s'
    row 'From start to the first answer at `/`' start_ms 1000 1 ' s'
    row 'First page, bytes' bytes 1000 1 ' kB'
    row 'First page, requests' requests 1 0 ''
    cat <<MD
| What else runs beside it | no database: WireGuard's own files; HTTPS without a proxy | SQLite file inside; for HTTPS its guide puts a reverse proxy in front | SQLite file inside; no other service | SQLite file inside; no other service | files inside; a second container (linuxserver/wireguard), whose network it shares |

Only wgrest:

| | |
|---|---|
| 1,000 devices from nothing | $(up_cell first) |
| One more device beside 1,000 | $(cell add_us wgrest 1000 0 ' ms') from the request to the answer |
| A run that changes nothing | $(up_cell again) |
| Memory of the keeper and of web, apart | keeper $(apart_cell keep); web $(apart_cell web) |

How each figure is taken:

- Image: the sum of the compressed layers of its linux/amd64 manifest in a registry; wgrest's from a
  registry that the script runs. Program download: wgrest's archive as a release packs it; wg-portal's
  release binary after gzip -9; wireguard-ui's release archive.
- Installed as containers, each by its compose file at its release tag (wg-portal: the one its Docker
  page gives for interfaces inside the container), with the image pinned; wgrest by
  packaging/image/compose.yaml with the image built here. wgrest is set up as its install page says:
  \`wgrest init\` with WGREST_ADDRESS=panel.test, the name its page is opened by, and the first admin
  by the link of \`wgrest setup-link\`. It makes no private keys: each device is added with a public
  key made outside, while the others make the keys themselves. wg-easy's setup is answered
  by its INIT_ variables; WGDashboard keeps its default login and wg0 is switched on; wg-portal gets
  an admin password of its own, which its API demands, an API token and, as its documentation asks,
  as external_url the address it is opened by (a name: with an IP address it does not start);
  wireguard-ui keeps its default login. The devices are added through each program's own API and counted on the kernel's
  tunnel.
- Memory: cgroup v2, all containers of a program together: memory.current less the page cache of
  files (file less shmem in memory.stat) and less slab_reclaimable, the kernel's cache of names and
  inodes. What is left is what the kernel charges to the processes and cannot simply give back, its
  own memory for them included (stacks, page tables, sockets, slab). Docker's own processes are
  counted for nobody. A program's own code, mapped from its file, is page cache and so in no
  program's figure. 1 MB is 1,000,000 bytes.
- Processor time: usage_usec of cpu.stat over the same time at rest, with no request from outside.
  A health check that an image brings runs as shipped and is counted, in memory too (wg-easy:
  \`wg show\` each minute; WGDashboard: \`pgrep\` each 30 s).
- Start: from \`docker compose up -d\`, the image on the machine and no data yet, to the first 200
  from \`/\` (redirects followed), asked every 50 ms. wgrest serves HTTPS as it ships and is asked at
  127.0.0.1, with the certificate that it makes in that time not checked; the others serve plain HTTP.
- First page: headless Chrome, its cache off, in a network of its own, opens \`/\` at the published
  port by the name panel.test and waits for 3 s of silence. Bytes are those of HTTP on the wire,
  headers and bodies; what a page loads from other hosts is in, and a request that fails makes the
  run a failure. wgrest's page comes over HTTPS (HTTP/1.1, its files gzipped), the browser going on
  past the warning about its certificate; the others over plain HTTP. The bytes of TLS itself are
  not in any figure, so wgrest's handshake costs more than its row shows.
- Memory of the keeper and of web: Pss and Anonymous of /proc/PID/smaps_rollup at the end of the
  rest. Pss holds the pages of the program file too, which the memory row leaves out as page cache,
  and nothing of the kernel's own memory: the two do not add up to that row.
- 1,000 devices: a second, new wgrest, with a range of /20 (the default /24 holds 253), the
  devices added through its API one after another. One more: five times, a device added and
  removed again, each time after 5 s of quiet, timed by curl from the request on an open TLS connection to the whole answer, on
  the same machine (no network in between). From nothing: \`wgrest up\` in a new network of the
  container, which has no interface yet, with the 1,000 devices in its files; a run that changes
  nothing: \`wgrest up\` once more right after. Both include starting the program and reading the
  files, which the running keeper does not do again every 30 s. Time on the clock in steps of
  0.01 s; processor time is that of the container's cgroup, the shell that times it included.
- wgrest is built here from this tree, with the flags its release uses for x86_64.

Throughput is not compared and nothing is said about it. Here every one of these panels sets up
the WireGuard of the Linux kernel; the rules that each adds around the tunnel are not measured.
MD
    if grep -q '^restarted wireguard-ui ' "$RESULTS"; then
        printf '\nwireguard-ui: on its first start it refused every session (each request after the login went back\n'
        printf 'to the login page), so its two containers were taken down and up once before the devices\n'
        printf 'were added. Memory and processor time are from after that.\n'
    fi
    if [ ${#FAILED[@]} -gt 0 ]; then
        printf '\nFailures:\n\n'
        printf -- '- %s\n' "${FAILED[@]}"
    fi
}
report >"$WORK/report.md"
cat "$WORK/report.md"
