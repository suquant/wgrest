# What is killed half way and run again, what an older wgrest or a person left, and who else may
# read a secret.
# shellcheck shell=bash

# works MACHINE: installed whole, once, with the page on its own port.
works() {
    within "$1" 'systemctl is-active --quiet wgrest.service wgrest-net.timer &&
        systemctl is-enabled --quiet wgrest.service wgrest-net.service wgrest-net.timer wgrest-rescue.service &&
        [ ! -e /usr/local/lib/wgrest/unfinished ] && id wgrest >/dev/null &&
        [ "$(wgrest network | wc -l)" = 1 ] && curl -ksf -m 5 -o /dev/null https://127.0.0.1/'
}
# nothing_left MACHINE
nothing_left() {
    within "$1" '[ ! -e /usr/local/bin/wgrest ] && [ ! -L /usr/local/bin/wgrest ] && [ ! -e /usr/local/lib/wgrest ] &&
        [ ! -e /var/lib/wgrest ] && ! ls /etc/systemd/system/wgrest* 2>/dev/null && ! id wgrest 2>/dev/null'
}

# --- killed at every step ------------------------------------------------------------------------
# steps.sh PROGRAM...: puts a program of the same name before each; the call of the number in
# /run/kill-at kills who called instead.
cat >"$WORK/steps.sh" <<'SH'
mkdir -p /work/steps
for program in "$@"; do
    cat >"/work/steps/$program" <<STEP
#!/bin/sh
n=\$((\$(cat /run/step) + 1))
echo \$n >/run/step
[ "\$n" != "\$(cat /run/kill-at)" ] || { kill -9 \$PPID; exit 1; }
exec $(command -v "$program") "\$@"
STEP
    chmod 0755 "/work/steps/$program"
done
SH

row_killed_install() {
    boot half
    within half 'bash /work/steps.sh useradd mkdir cp chmod mv ln systemctl sync rm'
    local n=0
    while :; do
        n=$((n + 1))
        within half "echo 0 >/run/step; echo $n >/run/kill-at; RELEASE=good; . /work/serve.sh
            curl -fsSL http://127.0.0.1:8000/install.sh | PATH=/work/steps:\$PATH sh" >"$WORK/said" 2>&1 || true
        [ "$(within half 'cat /run/step')" -ge "$n" ] || break
        # Killed while it cleaned up, it was done.
        paste half sh good >"$WORK/said" || grep -q 'here already' "$WORK/said" ||
            fail "a run after one killed at step $n: $(cat "$WORK/said")"
        works half || fail "after a kill at step $n: $(cat "$WORK/said")"
        within half 'wgrest uninstall --yes </dev/null' >"$WORK/said" 2>&1 && nothing_left half ||
            fail "uninstall after a kill at step $n: $(cat "$WORK/said")"
    done
    works half || fail "no kill: $(cat "$WORK/said")"
    ok "an install killed at any of its $((n - 1)) steps is finished by the next run"
    gone half
}

# --- another apt at work ---------------------------------------------------------------------------
# As at a first boot: two calls find a lock taken, and the install of the package puts nft back.
cat >"$WORK/apt-get.sh" <<'SH'
#!/bin/sh
echo "$*" >>/run/apt-calls
if [ "$(grep -c . /run/apt-calls)" -le 2 ]; then
    echo "E: Could not get lock /var/lib/apt/lists/lock. It is held by process 1 (apt-get)" >&2
    exit 100
fi
case $* in *' install nftables') mv /run/nft /usr/sbin/nft ;; esac
SH

row_apt_is_busy() {
    boot busy
    within busy 'mv "$(command -v nft)" /run/nft; install -m 0755 /work/apt-get.sh /usr/local/bin/apt-get'
    paste busy sh good >"$WORK/said" || fail "an install beside another apt: $(cat "$WORK/said")"
    works busy || fail "an install beside another apt: $(cat "$WORK/said")"
    ok "without nft and with apt's lists locked, the install waits, adds the package and goes on"
    gone busy
}

row_killed_uninstall() {
    boot off
    local n=0
    paste off sh good >"$WORK/said" || fail "install: $(cat "$WORK/said")"
    within off 'bash /work/steps.sh systemctl nft userdel'
    while :; do
        n=$((n + 1))
        within off "echo 0 >/run/step; echo $n >/run/kill-at; PATH=/work/steps:\$PATH wgrest uninstall --now" >"$WORK/said" 2>&1 || true
        [ "$(within off 'cat /run/step')" -ge "$n" ] || break
        within off 'wgrest uninstall --yes </dev/null' >"$WORK/said" 2>&1 && nothing_left off ||
            fail "uninstall after one killed at step $n: $(cat "$WORK/said")"
        paste off sh good >"$WORK/said" && works off || fail "install after that: $(cat "$WORK/said")"
    done
    nothing_left off || fail "no kill: $(cat "$WORK/said")"
    ok "an uninstall killed at any of its $((n - 1)) steps is finished by the next run"
    gone off
}

# --- the power is cut --------------------------------------------------------------------------------
# All processes, the interfaces and /run go at once; what is on the disk stays. Only the kernel's own
# boot is missing, which machine.sh has.
row_comes_back() {
    boot back
    client c-back
    install_on back
    phone c-back back phone
    wait_for 30 loads c-back
    local how
    for how in 'systemctl enable --quiet wgrest' 'systemctl disable --quiet wgrest'; do
        within back "$how; sync"
        docker kill "$TAG-back" >/dev/null
        ! loads c-back || fail "it loads without the server"
        docker start "$TAG-back" >/dev/null
        wait_for 60 loads c-back
        ok "after a power cut the phone loads a page within 60 s ($how)"
    done
    ! within back 'systemctl is-active --quiet wgrest' || fail "the service that was switched off runs"
    gone back
    gone c-back
}

# --- an edit that nobody accepted ------------------------------------------------------------------
row_edited_file() {
    boot edited
    install_on edited
    within edited 'echo "# by hand" >>/etc/wireguard/wg0.conf'
    ! within edited 'wgrest uninstall --yes' >"$WORK/said" 2>&1 && grep -q 'wgrest apply wg0' "$WORK/said" &&
        works edited || fail "uninstall over an edit: $(cat "$WORK/said")"
    within edited 'wgrest apply wg0 && wgrest uninstall --yes' >"$WORK/said" 2>&1 && nothing_left edited ||
        fail "uninstall after apply: $(cat "$WORK/said")"
    ok "uninstall stops at a file with an edit that nobody accepted, which wg-quick would run"
    gone edited
}

# Over sudo, which drops what sshd says of the login; `env -u` stands in for it.
row_login_behind_sudo() {
    boot sudo
    install_on sudo
    ! within sudo "SSH_CONNECTION='$(inside sudo) 50000 $(inside sudo) 22' bash -c 'echo n | env -u SSH_CONNECTION wgrest uninstall'" \
        >"$WORK/said" 2>&1 && grep -q 'This login comes through wg0' "$WORK/said" && works sudo ||
        fail "uninstall with sudo: $(cat "$WORK/said")"
    ok "uninstall sees that the login comes through the tunnel also behind sudo, and asks"
    gone sudo
}

# --- what is there already and is not ours ---------------------------------------------------------
row_a_persons_user() {
    boot person
    within person 'useradd -m -s /bin/bash wgrest && sh /work/disk.sh >/tmp/before'
    ! paste person sh good >"$WORK/said" && grep -q 'a user named wgrest' "$WORK/said" &&
        [ "$(grep -c . "$WORK/said")" = 1 ] && within person 'grep -q "^wgrest:.*:/home/wgrest:/bin/bash" /etc/passwd &&
        [ ! -e /usr/local/lib/wgrest ]' || fail "a person's user: $(cat "$WORK/said")"
    ok "a person named wgrest: one sentence, and web never runs as that person"
    gone person
}

# The package of 2.x: its program, its unit and its settings lie where ours do, the last two as
# files that dpkg keeps until a purge, which also removes the user.
row_older_package() {
    boot older
    within older 'mkdir -p /tmp/deb/DEBIAN /tmp/deb/usr/local/bin /tmp/deb/etc/systemd/system /tmp/deb/etc/wgrest && cd /tmp/deb &&
        printf "Package: wgrest\nVersion: 2.0.0\nArchitecture: all\nMaintainer: x <x@example.org>\nDescription: x\n" >DEBIAN/control &&
        printf "/etc/systemd/system/wgrest.service\n/etc/wgrest/wgrest.conf\n" >DEBIAN/conffiles &&
        printf "#!/bin/sh\n[ \"\$1\" != purge ] || deluser --quiet --system wgrest >/dev/null || true\n" >DEBIAN/postrm && chmod 0755 DEBIAN/postrm &&
        printf "#!/bin/sh\nexec sleep infinity\n" >usr/local/bin/wgrest && chmod 0755 usr/local/bin/wgrest &&
        printf "[Service]\nExecStart=/usr/local/bin/wgrest\n[Install]\nWantedBy=multi-user.target\n" >etc/systemd/system/wgrest.service &&
        printf "listen = \"127.0.0.1:8000\"\n" >etc/wgrest/wgrest.conf &&
        dpkg-deb -b . /tmp/old.deb && dpkg -i /tmp/old.deb && systemctl enable --quiet --now wgrest' >"$WORK/said" 2>&1 ||
        fail "the old package: $(cat "$WORK/said")"
    local state
    for state in installed removed; do
        ! paste older sh good >"$WORK/said" && grep -q 'apt purge wgrest' "$WORK/said" ||
            fail "the old package, $state: $(cat "$WORK/said")"
        [ "$state" = removed ] || within older 'systemctl disable --now --quiet wgrest; dpkg -r wgrest' >/dev/null
    done
    within older 'dpkg -P wgrest' >/dev/null
    paste older sh good >"$WORK/said" && works older || fail "after a purge: $(cat "$WORK/said")"
    ok "the package of an older wgrest is named until it is purged, or a later purge took our files"
    gone older
}

# --- installed, removed and installed again -------------------------------------------------------------
row_again() {
    boot again
    client c-again
    install_on again
    phone c-again again phone
    wait_for 30 loads c-again
    within again 'wgrest uninstall --yes && systemctl enable --now wg-quick@wg0' >"$WORK/said" 2>&1 || fail "uninstall: $(cat "$WORK/said")"
    paste again sh good >"$WORK/said" || fail "install again: $(cat "$WORK/said")"
    wait_for 40 loads c-again
    ok "an install after an uninstall takes the same network, and the phone loads a page"
    within again 'wgrest uninstall --yes' >"$WORK/said" 2>&1 || fail "uninstall again: $(cat "$WORK/said")"
    wait_for 40 pings c-again "$(inside again)"
    ok "and wg-quick@, switched on in between, runs again after the next uninstall"
    gone again
    gone c-again
}

# --- the first link and a preset password ----------------------------------------------------------
row_secrets_at_install() {
    boot quiet
    paste quiet sh good >"$WORK/said" || fail "install: $(cat "$WORK/said")"
    ! grep -q 'welcome#' "$WORK/said" && grep -q 'wgrest setup-link' "$WORK/said" ||
        fail "the first login link is in what cloud-init keeps as its log: $(cat "$WORK/said")"
    ok "without a terminal the installer prints no login link, only how to get one"
    within quiet 'wgrest uninstall --yes' >/dev/null 2>&1
    within quiet 'rm -rf /etc/wgrest; . /work/serve.sh; script -qec "sh /work/install.sh" /dev/null' >"$WORK/said" 2>&1 ||
        fail "install at a terminal: $(cat "$WORK/said")"
    grep -q 'welcome#' "$WORK/said" && grep -q fingerprint "$WORK/said" || fail "at a terminal: $(cat "$WORK/said")"
    ok "at a terminal it ends with the link and the fingerprint"
    gone quiet
}

row_readable_password() {
    boot open
    paste open sh good >"$WORK/said" || fail "install: $(cat "$WORK/said")"
    within open 'umask 022; mkdir -p /etc/wgrest; printf "[Admin]\nPassword = preset-password-of-rosa\n" >/etc/wgrest/setup.conf'
    ! within open 'wgrest init' >"$WORK/said" 2>&1 && grep -q 'chmod 600' "$WORK/said" ||
        fail "a password that all can read is taken: $(cat "$WORK/said")"
    ok "a preset password that others on the server can read is not taken"
    gone open
}

# --- a download without an end ---------------------------------------------------------------------
row_huge_download() {
    cat >"$WORK/endless.py" <<'PY'
import http.server, sys, time
class Endless(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def do_GET(self):
        self.send_response(200)
        if self.path == "/install.sh":
            body = open("/work/install.sh", "rb").read()
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            return self.wfile.write(body)
        self.send_header("Transfer-Encoding", "chunked")
        self.end_headers()
        self.wfile.write(b"1\r\n{\r\n")
        sent = 0
        while self.path != "/" and sent < 256 << 20:
            if len(sys.argv) > 1:
                time.sleep(1)
                continue
            try:
                self.wfile.write(b"10000\r\n" + bytes(65536) + b"\r\n")
            except OSError:
                break
            sent += 65536
            open("/work/sent", "a").write("x")  # one for each 64 kB
        self.wfile.write(b"0\r\n\r\n")
    def log_message(self, *a): pass
http.server.ThreadingHTTPServer(("127.0.0.1", 8000), Endless).serve_forever()
PY
    image oldcurl debian:12
    machine endless
    cp "$WORK/endless.py" "$WORK/m-endless/"
    docker run --rm --name "$TAG-endless" -v "$WORK/m-endless:/work" --cap-add NET_ADMIN "${tun[@]}" --tmpfs /tmp:size=300m "$TAG-oldcurl" bash -c '
        mkdir -p /run/systemd/system; python3 /work/endless.py & sleep 1
        timeout 90 sh /work/install.sh' >"$WORK/said" 2>&1 && fail "installed"
    grep -q 'the download of release.json failed' "$WORK/said" && [ "$(stat -c %s "$WORK/m-endless/sent")" -lt 140 ] ||
        fail "an endless download, $(stat -c %s "$WORK/m-endless/sent") times 64 kB: $(cat "$WORK/said")"
    ok "a download without an end is cut at its limit, also by an old curl"
    docker run --rm --name "$TAG-endless" -v "$WORK/m-endless:/work" --cap-add NET_ADMIN "${tun[@]}" "$TAG-oldcurl" bash -c '
        mkdir -p /run/systemd/system; python3 /work/endless.py silent & sleep 1
        timeout 90 sh /work/install.sh' >"$WORK/said" 2>&1 && fail "installed"
    grep -q 'the download of release.json failed' "$WORK/said" || fail "a silent server: $(cat "$WORK/said")"
    ok "a server that falls silent is given up"
}

# --- upgrades: two at once, one that is killed, one that finds no tar ------------------------------
row_upgrade_without_tar() {
    boot cut1
    install_on cut1
    within cut1 'mkdir /work/notar && printf "#!/bin/sh\nexit 1\n" >/work/notar/tar && chmod 0755 /work/notar/tar'
    ! within cut1 'PATH=/work/notar:$PATH wgrest upgrade --from /work/r301' >"$WORK/said" 2>&1 &&
        within cut1 '[ ! -e /usr/local/lib/wgrest/new ]' || fail "a refused upgrade leaves its files: $(cat "$WORK/said")"
    ok "an upgrade that cannot unpack leaves nothing behind"
    gone cut1
}

row_two_upgrades() {
    boot cut2
    install_on cut2
    # The one on trial is watched while its service is held, so that the second meets it.
    within cut2 'mkdir -p /run/systemd/system/wgrest.service.d &&
        printf "[Service]\nExecStartPre=/bin/sleep 8\n" >/run/systemd/system/wgrest.service.d/slow.conf
        systemctl daemon-reload
        (wgrest upgrade --from /work/r301 >/work/first 2>&1; echo $? >/work/first.code) & sleep 4
        /usr/local/bin/wgrest upgrade --from /work/r301' >"$WORK/said" 2>&1 && fail "two at once: $(cat "$WORK/said")"
    finished() { [ -s "$WORK/m-cut2/first.code" ]; }
    wait_for 120 finished
    [ "$(cat "$WORK/m-cut2/first.code")" = 0 ] && grep -q '3.0.1 runs now' "$WORK/m-cut2/first" &&
        grep -q 'upgrade is running' "$WORK/said" &&
        within cut2 'grep -q "\"seq\": 3000001" /usr/local/lib/wgrest/release.json' ||
        fail "two at once: $(cat "$WORK/m-cut2/first") / $(cat "$WORK/said")"
    ok "a second upgrade beside one that runs is refused, and the first ends well"
    gone cut2
}

row_killed_upgrade() {
    boot cut3
    install_on cut3
    within cut3 'mkdir -p /run/systemd/system/wgrest.service.d &&
        printf "[Service]\nExecStartPre=/bin/sleep 8\n" >/run/systemd/system/wgrest.service.d/slow.conf; systemctl daemon-reload
        wgrest upgrade --from /work/r301 >/dev/null 2>&1 & sleep 5; systemctl kill -s KILL upgrade-wgrest; sleep 1
        [ -e /usr/local/lib/wgrest/bin/prev/wgrest ]' || fail "the trial was not cut"
    ! within cut3 'wgrest upgrade --from /work/r301' >"$WORK/said" 2>&1 && grep -q 'did not finish' "$WORK/said" &&
        [ "$(within cut3 'wgrest --version')" = 'wgrest 3.0.0' ] ||
        fail "after a cut trial: $(cat "$WORK/said")"
    wait_for 60 within cut3 'wgrest network >/dev/null 2>&1'
    within cut3 'wgrest upgrade --from /work/r301' >"$WORK/said" 2>&1 &&
        [ "$(within cut3 'wgrest --version')" = 'wgrest 3.0.1' ] || fail "upgrade after a cut one: $(cat "$WORK/said")"
    ok "an upgrade that was killed on trial goes back, and the next one is taken"
    gone cut3
}

# A keeper that cannot start must not keep a linked server from being cleaned.
row_uninstall_without_keeper() {
    boot dead
    install_on dead
    within dead 'printf premium >/var/lib/wgrest/account; systemctl stop wgrest.service wgrest-net.timer
        flock /run/wgrest/lock sleep 60 >/dev/null 2>&1 & sleep 1; wgrest uninstall --yes </dev/null' >"$WORK/said" 2>&1 &&
        nothing_left dead && grep -q 'remove this server in your ForestVPN account' "$WORK/said" ||
        fail "uninstall without a keeper: $(cat "$WORK/said")"
    ok "uninstall without a keeper that starts goes on, and says that the sign-out is not done"
    gone dead
}

# --- the image, with the lines of README pasted at once ---------------------------------------------
row_pasted_image() {
    docker run -d --name "$TAG-pasted" --cap-add NET_ADMIN --device /dev/net/tun "$TAG-image" >/dev/null
    docker exec "$TAG-pasted" wgrest setup-link >"$WORK/said" 2>&1 ||
        fail "the lines of README at once: $(cat "$WORK/said")"
    docker exec "$TAG-pasted" wgrest init >"$WORK/said" 2>&1 || fail "init beside the first one: $(cat "$WORK/said")"
    sleep 3
    [ "$(docker exec "$TAG-pasted" wgrest network | wc -l)" = 1 ] || fail "two networks: $(docker exec "$TAG-pasted" wgrest network)"
    ok "image: setup-link right after the start waits for it, and a second init makes no second network"
    gone pasted
}

row_killed_install
row_apt_is_busy
row_killed_uninstall
row_comes_back
row_edited_file
row_login_behind_sudo
row_a_persons_user
row_older_package
row_again
row_secrets_at_install
row_readable_password
row_huge_download
row_upgrade_without_tar
row_two_upgrades
row_killed_upgrade
row_uninstall_without_keeper
row_pasted_image
