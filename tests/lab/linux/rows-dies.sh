# An engine that ends at its start. run.sh sources this after rows.sh.
# shellcheck shell=bash

boot dies
install_on dies
# A program of ForestVPN's engine that only says that it started, and ends.
within dies 'd=/var/lib/wgrest/engine/0.0.1 && mkdir -p $d && umask 077 &&
    printf "#!/bin/sh\necho an engine starts\nexit 1\n" >$d/fv && chmod 755 $d/fv && echo licence >$d/LICENSE &&
    printf "{\"seq\":1,\"packages\":{\"$(uname -m)\":{\"tar\":{\"current\":{\"version\":\"0.0.1\",\"size\":%s,\"files\":{\"fv-0.0.1-linux-$(uname -m).tar.gz\":\"%s\"}}}}}}\n" \
        "$(stat -c %s $d/fv)" "$(sha256sum $d/fv | cut -c1-64)" >$d/release.json &&
    printf "0.0.1\n\n" >/var/lib/wgrest/engine/installed && systemctl restart wgrest'
starts() {
    within dies 'journalctl -u wgrest-exit -o cat --no-pager | grep -cx "an engine starts"' || true
}
wait_for 30 within dies 'wgrest exit forestvpn smart --yes' >"$WORK/said" 2>&1
within dies 'wgrest device add lost --exit forestvpn' >"$WORK/said" 2>&1 || fail "device add: $(cat "$WORK/said")"
started() {
    [ "$(starts)" -ge 1 ]
}
wait_for 30 started
sleep 30
n=$(starts)
# systemd's pauses of 1 to 27 s leave room for five or six; a start by wgrest would pass over them.
[ "$n" -ge 2 ] && [ "$n" -le 8 ] || fail "starts of an engine that ends at once, in 30 s: $n"
said() {
    within dies 'wgrest exit list' >"$WORK/said" 2>&1 && grep -qi 'no answer\|does not answer' "$WORK/said"
}
wait_for 90 said
within dies 'wgrest exit remove forestvpn' >"$WORK/said" 2>&1 || fail "exit remove: $(cat "$WORK/said")"
stopped() {
    [ "$(within dies 'systemctl is-active wgrest-exit' || true)" = inactive ]
}
wait_for 15 stopped
ok "an engine that ends at its start: $n starts in 30 s, the exit is said not to answer, and it is gone with the exit"
gone dies
