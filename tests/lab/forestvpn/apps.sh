# Row 6, sourced by ../forestvpn.sh: the server `$a` is linked to the test account and used from
# the ForestVPN app, played by a second `fv` in `$p`, on another network than the server's. No
# port of the server is open: its container publishes none. Only words, counts and times are
# printed, never an address or a name.

ran() { docker exec "$p" "$@"; }
now() { date +%s%3N; }
took() { awk -v a="$(($(now) - $1))" 'BEGIN { printf "%.1f s", a / 1000 }'; }
# until_ SECONDS COMMAND...: 0 as soon as it succeeds.
until_() {
    local end=$((SECONDS + $1))
    shift
    until "$@" >/dev/null 2>&1; do
        [ "$SECONDS" -lt "$end" ] || return 1
        sleep 0.5
    done
}
say() { echo "PASS 6 $*"; }
bad() {
    echo "FAIL 6 $*"
    failed=1
}
answers() { ran ping -c1 -W2 1.1.1.1; }
# What `fv mesh status --json` of CONTAINER says: of the app's device, or of the server.
members() { ran /opt/app/fv mesh status --json 2>/dev/null | jq -r --arg i "$id" ".data.members[]? | select(.member_id == \$i) | $1"; }
own_id() { docker exec "$a" sh -c '/var/lib/wgrest/engine/*/fv mesh status --json' | jq -er '.data.members[]? | select(.is_self) | .member_id'; }
# How the app's device reaches the server now: relayed or direct.
road() { echo "path=$(members .path)"; }
# outage WHAT COMMAND...: how long the app's device is without the server after COMMAND: the end
# of the last three or more pings on end that got no answer, by the ping that runs all the time.
# One that is lost here and there is the line's, not the server's.
outage() {
    local what=$1 t out cut
    shift
    what="$what at $(date -u +%T)"
    t=$(date +%s.%3N)
    "$@" >/dev/null 2>&1
    sleep 45
    out=$(ran cat /root/app.ping | awk -F'[][]' -v from="$t" '
        /bytes from/ {
            match($0, /icmp_seq=[0-9]+/)
            seq = substr($0, RSTART + 9, RLENGTH - 9) + 0
            if ($2 > from && last) {
                if (seq - last > 3) end = $2 - from
                else lost += seq - last - 1
            }
            last = seq
            at = $2
        }
        END { if (at - from < 40) end = 45; printf "%.1f %d", end, lost }')
    cut=${out% *}
    out="$what: the app's device is back after $cut s, ${out#* } other pings lost"
    # In whole seconds; 45 stands for "not yet".
    if [ "${cut%.*}" -lt 15 ]; then say "$out"; else bad "$out"; fi
}
seen() { ran sh -c "tcpdump -r /root/up.pcap -n '$1' 2>/dev/null | wc -l"; }
at_server() { docker exec "$a" sh -c "tcpdump -r /root/up.pcap -n '$1' 2>/dev/null | wc -l"; }
locked() { docker exec "$a" nft list chain inet wgrest arrived | grep -F 'iifname @exits' | grep -o 'packets [0-9]*' | awk '{ print $2; exit }'; }
counted() { docker exec "$a" nft list chain inet wgrest guard | grep -F "$1" | grep -o 'packets [0-9]*' | awk '{ print $2; exit }'; }
address_of() { docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$1"; }

apps_row() {
    local out code t id near

    # A provider of WireGuard beside the server, and a host of the server's network.
    local key_s key_p
    docker run -d --name "$q" --privileged "$image" sleep infinity >/dev/null
    docker run -d --name "$l" "$image" python3 -m http.server 80 >/dev/null
    key_s=$(docker exec "$q" wg genkey)
    key_p=$(docker exec "$q" wg genkey)
    docker exec -i "$q" sh -c 'umask 077; mkdir -p /etc/wireguard; cat >/etc/wireguard/key; ip link add wg0 type wireguard &&
        wg set wg0 listen-port 51820 private-key /etc/wireguard/key peer "$0" allowed-ips 10.99.0.2/32 &&
        ip addr add 10.99.0.1/24 dev wg0 && ip link set wg0 up &&
        nft "add table ip lab; add chain ip lab post { type nat hook postrouting priority srcnat; }; add rule ip lab post oifname eth0 masquerade"' \
        "$(echo "$key_s" | docker exec -i "$q" wg pubkey)" <<<"$key_p"
    printf '[Interface]\nPrivateKey = %s\nAddress = 10.99.0.2/32\nDNS = 1.1.1.1\n[Peer]\nPublicKey = %s\nEndpoint = %s:51820\nAllowedIPs = 0.0.0.0/0\n' \
        "$key_s" "$(echo "$key_p" | docker exec -i "$q" wg pubkey)" "$(address_of "$q")" |
        docker exec -i "$a" sh -c 'umask 077; cat >/root/provider.conf'
    # What the pings go to is beside the server: a line that loses some is not to be judged here.
    near=$(address_of "$l")
    out=$(inside "$a" apps_wg0 /root/provider.conf "$near") || { bad "devices of wg0: $out"; return; }

    # A host with Docker: its list, and a FORWARD that drops what nobody accepts.
    docker exec "$a" sh -c 'iptables -N DOCKER-USER && iptables -I FORWARD -j DOCKER-USER &&
        for i in wg0 wgx+; do iptables -A FORWARD -i $i -j ACCEPT; iptables -A FORWARD -o $i -j ACCEPT; done &&
        iptables -P FORWARD DROP'

    code=$(inside "$a" apps_code)
    t=$(now)
    CODE=$code bash -c "$WGREST_FV_CLAIM" >>"$LOG" 2>&1 || { bad "the code was not claimed (see $LOG)"; return; }
    inside "$a" apps_linked >/dev/null || { bad "not linked"; return; }
    say "a) refused as link_needed, pairing code claimed by the account, linked after $(took "$t")"

    # The app's device: the account's other side, on a network of its own.
    docker network create "$far" >/dev/null
    docker run -d --name "$p" --privileged --cgroupns=private --tmpfs /run --tmpfs /run/lock \
        --network "$far" "$image" /sbin/init >/dev/null
    ran mkdir -p /opt/app /var/lib/app
    docker cp -q "$FV" "$p:/opt/app/fv"
    docker cp -q "$WGREST_FV_APP/machine.key" "$p:/var/lib/app/"
    docker cp -q "$WGREST_FV_APP/state.json" "$p:/var/lib/app/" 2>/dev/null || true
    ran sh -c 'chown -R root:root /var/lib/app && chmod -R go-rwx /var/lib/app'

    if out=$(inside "$a" apps_on); then say "a) the switch on: $out"; else bad "a) the switch: $out"; return; fi
    until_ 30 ran systemctl is-system-running || true
    ran systemd-run -q --unit=app /opt/app/fv up --iface fvpn0 --state /var/lib/app --ctl --mesh --fail-closed --http-port 0 --platform linux
    # By its id: the name that the server has right after the switch may not be the last one.
    until_ 30 own_id || { bad "b) the server does not know its own id"; return; }
    id=$(own_id)
    listed() { [ "$(members .exit_on)" = true ]; }
    if ! until_ 90 listed; then
        # A server that waits is let in by the owner, in the app.
        ran sh -c '/opt/app/fv mesh status | awk '\''$1 == "pending" { print $3 }'\'' | xargs -r -n1 /opt/app/fv mesh approve' >/dev/null 2>&1 || true
        until_ 60 listed || { bad "b) the app's device does not see the server as an exit"; return; }
    fi
    out=$(ran /opt/app/fv exits use "$id" 2>&1) || { bad "b) the server cannot be chosen: $out"; return; }
    # The page says the host name is the name in the app; the keeper's own word may come later.
    named() { docker exec "$a" bash -c "curl -sk -H 'Authorization: Bearer wgr_contract-test-token-not-a-secret' https://127.0.0.1/api/v1/$1 | jq -r .apps.$2"; }
    same() { [ "$(named live name)" = "$(members .name)" ]; }
    [ "$(named state host_name)" = "$(members .name)" ] && until_ 60 same &&
        say "b) the page, the keeper and the app give it one name" || bad "b) the page, the keeper and the app give it different names"
    t=$(now)
    until_ 90 answers || {
        ran /opt/app/fv mesh status | sed -E 's/[0-9a-f.:]{7,}/x/g' >>"$LOG"
        docker exec "$a" sh -c 'iptables -S; nft list chain inet wgrest guard' | sed -E 's/([0-9]+\.){3}[0-9]+/x/g' >>"$LOG"
        bad "b) no internet through the server in 90 s"
        return
    }
    say "b) picked as exit by the app's device, internet after $(took "$t"), $(road)"

    # Its names are asked of systemd-resolved, as on a computer, not of Docker; only now, for
    # `fv` looked up its own servers before the tunnel stood.
    ran sh -c 'echo nameserver 127.0.0.53 >/etc/resolv.conf'
    ran sh -c 'setsid -f tcpdump -i eth0 -n -U -w /root/up.pcap </dev/null >/dev/null 2>&1'
    docker exec "$a" sh -c 'setsid -f tcpdump -i eth0 -n -U -w /root/up.pcap </dev/null >/dev/null 2>&1'
    ran sh -c 'setsid -f ping -i 0.2 203.0.113.99 </dev/null >/dev/null 2>&1; setsid -f ping -i 0.2 2001:db8::99 </dev/null >/dev/null 2>&1'
    ran sh -c "setsid -f ping -D -i 0.5 $near </dev/null >/root/app.ping 2>&1"
    sleep 3

    local own out4 v6before v6after size seconds_ rc
    own=$(docker exec "$a" curl -s -m 15 https://1.1.1.1/cdn-cgi/trace | sed -n 's/^ip=//p')
    out4=$(ran curl -s -m 20 https://1.1.1.1/cdn-cgi/trace | sed -n 's/^ip=//p')
    [ -n "$own" ] && [ "$out4" = "$own" ] && [ "$(at_server 'dst host 203.0.113.99')" -gt 0 ] &&
        say "b) IPv4: outside is the server's own address, its packets are on the server's uplink" ||
        bad "b) IPv4 does not leave by the server's own way"
    v6before=$(counted 'ip6 saddr fd32:8e7a:a6e0::/48')
    sleep 2
    v6after=$(counted 'ip6 saddr fd32:8e7a:a6e0::/48')
    [ "${v6after:-0}" -gt "${v6before:-0}" ] &&
        say "b) IPv6: goes to the server and on to its IPv6 way out (a dead one here)" ||
        bad "b) IPv6 of the app's device does not reach the server's way out"
    ran getent ahosts example.org >/dev/null && ran resolvectl query --cache=no example.net | grep -q 'link: fvpn0' &&
        say "b) DNS: answered, asked through the tunnel" || bad "b) DNS"
    using() { [ "$(docker exec "$a" bash -c 'curl -sk -H "Authorization: Bearer wgr_contract-test-token-not-a-secret" https://127.0.0.1/api/v1/live | jq .apps.using')" -ge 1 ]; }
    t=$(now)
    until_ 90 using && say "b) apps.using counts it ($(took "$t") after asking)" || bad "b) apps.using stays 0"
    read -r size seconds_ rc <<<"$(ran curl -s -m 150 -o /dev/null -w '%{size_download} %{time_total} %{exitcode}' https://proof.ovh.net/files/10Mb.dat)"
    [ "$size" = 10485760 ] &&
        say "b) 10 MB in $seconds_ s, $(road)" ||
        bad "b) download: $size of 10485760 bytes in $seconds_ s (curl $rc), $(road); the server itself: $(docker exec "$a" curl -s -m 60 -o /dev/null -w '%{size_download} in %{time_total} s' https://proof.ovh.net/files/10Mb.dat)"

    # c) what the app's device does not reach, and what it does by design.
    local server drops reached=''
    server=$(address_of "$a")
    ran curl -sk -m 8 -o /dev/null "https://$server/healthz" && reached="$reached the dashboard on the server's address;"
    ran curl -sk -m 8 -o /dev/null https://10.86.12.1/healthz && reached="$reached the dashboard on wg0;"
    # By its address among the account's devices: it arrives, and the lock drops it.
    local mesh arrived
    mesh=$(members .mesh_addr)
    docker exec "$a" curl -sk -m 5 -o /dev/null "https://$mesh/healthz" || reached="$reached (the dashboard is not there to be reached);"
    arrived=$(locked)
    ran curl -sk -m 8 -o /dev/null "https://$mesh/healthz" && reached="$reached the dashboard on the address in the app;"
    [ "$(locked)" -gt "$arrived" ] || reached="$reached (nothing for the server itself arrived);"
    local d
    for d in $(docker exec "$a" bash -c 'curl -sk -H "Authorization: Bearer wgr_contract-test-token-not-a-secret" https://127.0.0.1/api/v1/state | jq -r ".devices[].address4"'); do
        ran ping -c2 -W2 "$d" >/dev/null 2>&1 && reached="$reached a device of wg0;"
    done
    ran ping -c2 -W2 10.99.0.1 >/dev/null 2>&1 && reached="$reached the provider's network;"
    drops=$(counted 'ip daddr 169.254.0.0/16')
    ran curl -s -m 5 -o /dev/null http://169.254.169.254/ && reached="$reached the metadata address;"
    # From 0.33.0 on the engine drops them itself, before the guard sees one.
    [ "$(counted 'ip daddr 169.254.0.0/16')" -gt "$drops" ] ||
        docker exec "$a" nft list chain inet fvpn_exitnat refuse 2>/dev/null | grep 'ip daddr @never_v4 .*drop' >/dev/null ||
        reached="$reached (nothing on the server drops metadata packets);"
    told() { ran /opt/app/fv services list 2>/dev/null | grep -qE "^$(members .name): off"; }
    # Engines before 0.39 tell nothing.
    ! ran /opt/app/fv services list >/dev/null 2>&1 || until_ 60 told || reached="$reached (the app still lists what runs on the server);"
    [ -z "$reached" ] && say "c) no dashboard, no device of wg0, no provider's network, metadata dropped" || bad "c) reached:$reached"
    ran curl -s -m 10 -o /dev/null "http://$(address_of "$l")/" &&
        say "c) a host of the server's own network answers, as the design says for the owner's devices" ||
        bad "c) a host of the server's own network does not answer"

    # d)
    outage "d) kill -9 of fv" docker exec "$a" sh -c 'kill -9 "$(systemctl show -p MainPID --value wgrest-exit)"'
    outage "d) restart of the keeper" docker exec "$a" systemctl restart wgrest
    outage "d) our nft table deleted" docker exec "$a" nft delete table inet wgrest
    outage "d) Docker's list emptied" docker exec "$a" iptables -F DOCKER-USER
    accepted() { docker exec "$a" iptables -S DOCKER-USER | grep -q fvpn_exitnat; }
    until_ 90 accepted && say "d) the engine's accepts stand again" || bad "d) the engine's accepts are not back"
    local bare
    bare=$(seen 'dst host 203.0.113.99 or dst host 2001:db8::99')
    [ "$bare" = 0 ] && say "c,d) nothing of the app's device left by another way" || bad "d) $bare packets beside the server"

    # e)
    inside "$a" apps_off >/dev/null || bad "e) apps off"
    sleep 20
    answers >/dev/null 2>&1 && bad "e) after off the app's device still gets out" ||
        say "e) off: the app's device has no internet until another location is picked; nothing beside: $(seen 'dst host 203.0.113.99 or dst host 2001:db8::99') packets"
    say "e) left after off: $(inside "$a" apps_left)"
    inside "$a" apps_unlink >/dev/null || bad "e) unlink"
    gone_() { [ -z "$(members .member_id)" ]; }
    until_ 60 gone_ && say "e) unlinked: the server is gone from the app's list$(answers >/dev/null 2>&1 && echo ', the device has internet' || echo ', the device still has no internet')" ||
        bad "e) the app's device still lists the server"
    say "e) left after unlink: $(inside "$a" apps_left)"
    if out=$(inside "$a" apps_wg0_lost); then
        say "c) devices of wg0 through all of it: $out"
    else
        bad "c) devices of wg0 lost pings: $out"
    fi
    ran systemctl stop app
}
apps_row
# The place is given back here too, when a part above stopped early.
out=$(inside "$a" apps_unlink) || bad "e) unlink: $out"
say "e) at the end the server is: $out"
docker rm -f "$p" "$l" "$q" >/dev/null 2>&1 || true
docker network rm "$far" >/dev/null 2>&1 || true
