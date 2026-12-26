#!/usr/bin/env bash
# Another firewall's drop is planted, found, answered in that program's own words and taken away
# again; what nobody published stays closed; `clean` takes what `fv` left for `fvpn0` and
# nothing of another's.
. "$(dirname "$0")/network/topology.sh"

topology
# A private /etc, so that ufw's files are ours: the lower one stays as it is.
mkdir "$T/upper" "$T/work"
mount -t overlay overlay -o "lowerdir=/etc,upperdir=$T/upper,workdir=$T/work" /etc

SCENE="$NET
dev 2 direct
dns 9.9.9.9"
ip netns add box
ip -n box link set lo up
ip link add docker0 type bridge
ip link set docker0 up
ip link add in0 type veth peer name p0 netns box
ip link set in0 master docker0 up
ip -n box link set p0 up
address 172.17.0.1/16 docker0
address 172.17.0.2/16 p0 box
ip -n box route add default via 172.17.0.1

# Docker, as far as its drop goes.
for tables in iptables ip6tables; do
    $tables -N DOCKER-USER
    $tables -A FORWARD -j DOCKER-USER
    $tables -P FORWARD DROP
done
rules() { nft -s list ruleset; iptables -S; ip6tables -S; }
rules >"$T/before"

drive up
devices
step() { drive check 2 | jq -r "select(.step == \"$1\") | \"\(.result) \(.code // \"\") \(.values.name // \"\")\""; }
blocked "Docker's drop, before the consent" d2 8.8.8.8
blocked "Docker's drop, before the consent, IPv6" d2 2001:db8::8
[ "$(step other_firewalls)" = "broken dropped_by Docker" ] || fail "not found: $(step other_firewalls)"
[ -z "$(iptables -S DOCKER-USER | grep wgrest || true)" ] || fail "rules without consent"

SCENE="$SCENE
manage on"
drive up
pass "with our rules" "up=192.168.1.2" d2 8.8.8.8
pass "with our rules, IPv6" "up=2001:db8:1::2" d2 2001:db8::8
blocked "a container that nobody published" d2 172.17.0.2
[ "$(step other_firewalls)" = "fine  Docker" ] || fail "still found: $(step other_firewalls)"
iptables -S DOCKER-USER >"$T/once"
drive up
diff "$T/once" <(iptables -S DOCKER-USER) || fail "a second run changes the rules"
# A tagged rule that is no longer wanted goes; an admin's own stays.
iptables -I DOCKER-USER -i gone0 -o up0 -m comment --comment wgrest -j ACCEPT
iptables -I DOCKER-USER -i mine0 -j ACCEPT
drive up
! iptables -S DOCKER-USER | has gone0 || fail "a stale rule of ours stayed"
iptables -S DOCKER-USER | has mine0 || fail "another's rule went"
iptables -D DOCKER-USER -i mine0 -j ACCEPT

drive clean
ip link del wg0
diff "$T/before" <(rules) || fail "clean left something"
echo "ok   Docker: found, fixed and removed"

# ufw, as far as its drop and its files go: a stand-in that writes what ufw writes.
for tables in iptables ip6tables; do
    $tables -D FORWARD -j DOCKER-USER
    $tables -X DOCKER-USER
done
iptables -N ufw-user-forward
ip6tables -N ufw6-user-forward
iptables -A FORWARD -j ufw-user-forward
ip6tables -A FORWARD -j ufw6-user-forward
for tables in iptables ip6tables; do
    $tables -A FORWARD -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
done
mkdir -p /etc/ufw "$T/bin"
printf 'ENABLED=yes\n' >/etc/ufw/ufw.conf
printf 'DEFAULT_INPUT_POLICY="ACCEPT"\nDEFAULT_FORWARD_POLICY="ACCEPT"\n' >/etc/default/ufw
: >/etc/ufw/user.rules
: >/etc/ufw/user6.rules
cat >"$T/bin/ufw" <<'UFW'
#!/usr/bin/env bash
# `ufw [route] [delete] allow ...` as far as wgrest uses it.
set -eu
route= delete=
[ "$1" != route ] || { route=route:; shift; }
[ "$1" != delete ] || { delete=1; shift; }
[ "$1" = allow ] || exit 1
shift
into= out= port=any proto=any comment=
while [ $# -gt 0 ]; do
    case $1 in
    in) into=$3; shift 3 ;;
    out) out=$3; shift 3 ;;
    to) shift 2 ;;
    port) port=$2; shift 2 ;;
    proto) proto=$2; shift 2 ;;
    comment) comment=" comment=$(printf %s "$2" | od -An -tx1 | tr -d ' \n')"; shift 2 ;;
    */*) port=${1%/*} proto=${1#*/}; shift ;;
    *) exit 1 ;;
    esac
done
way=in${into:+_$into}${out:+!out_$out}
for v in "" 6; do
    any=0.0.0.0/0
    [ -z "$v" ] || any=::/0
    tuple="### tuple ### ${route}allow $proto $port $any any $any $way"
    file=/etc/ufw/user$v.rules
    grep -vF "$tuple" "$file" >"$file.new" || true
    mv "$file.new" "$file"
    action=-A
    [ -z "$delete" ] || action=-D
    [ -n "$delete" ] || echo "$tuple$comment" >>"$file"
    if [ -n "$route" ]; then
        ip${v:+$v}tables $action ufw$v-user-forward -i "$into" ${out:+-o "$out"} -j ACCEPT
    fi
done
UFW
chmod +x "$T/bin/ufw"
export PATH=$T/bin:$PATH
# An admin's own rule that says the same as one of ours, and another.
ufw allow 51820/udp
ufw allow 22/tcp comment mine
rules >"$T/before"
cat /etc/ufw/user.rules >"$T/files"

SCENE="$NET
dev 2 direct
dns 9.9.9.9"
drive up
# New clients: the old ones still hold a session with the interface that is gone.
for n in 2 3 4; do ip -n "d$n" link del wg1; done
devices
blocked "ufw's drop, before the consent" d2 8.8.8.8
[ "$(step other_firewalls)" = "fine  " ] || fail "ufw's settings say accept: $(step other_firewalls)"
sed -i s/ACCEPT/DROP/ /etc/default/ufw
[ "$(step other_firewalls)" = "broken dropped_by ufw" ] || fail "not found: $(step other_firewalls)"
SCENE="$SCENE
manage on"
drive up
pass "with our ufw rule" "up=192.168.1.2" d2 8.8.8.8
pass "with our ufw rule, IPv6" "up=2001:db8:1::2" d2 2001:db8::8
[ "$(step other_firewalls)" = "fine  ufw" ] || fail "still found: $(step other_firewalls)"
grep -q 'route:allow .* in_wg0 comment=776772657374' /etc/ufw/user.rules || fail "not tagged"
cp /etc/ufw/user.rules "$T/once"
drive up
diff "$T/once" /etc/ufw/user.rules || fail "a second run changes the rules"
drive clean
ip link del wg0
diff "$T/files" /etc/ufw/user.rules || fail "our ufw rules stayed"
diff "$T/before" <(rules) || fail "clean left something"
echo "ok   ufw: found, fixed and removed"

# firewalld, as far as its reject and its commands go: a stand-in that keeps what it was given.
for tables in "iptables ufw" "ip6tables ufw6"; do
    read -r tables name <<<"$tables"
    $tables -F FORWARD
    $tables -X "$name-user-forward"
    $tables -P FORWARD ACCEPT
done
printf 'ENABLED=no\n' >/etc/ufw/ufw.conf
mkdir -p /run/firewalld
have=/run/firewalld/have
# What an admin had set, before us and for good.
printf '%s\n' "--zone=public forward" "--zone=public port=51820/udp" >"$T/permanent"
cp "$T/permanent" $have
cat >"$T/bin/firewall-cmd" <<'FW'
#!/usr/bin/env bash
# `firewall-cmd --zone=Z --{add,remove,query}-WHAT` as far as wgrest uses it.
set -eu
have=/run/firewalld/have
verb=${2#--}
line="$1 ${verb#*-}"
case ${verb%%-*} in
query) exec grep -qxF -e "$line" $have ;;
add)
    # An admin may have put an interface into another zone.
    [ "$line" != "--zone=public interface=$(cat /run/firewalld/elsewhere 2>/dev/null)" ] || exit 13
    grep -qxF -e "$line" $have || echo "$line" >>$have
    ;;
remove) grep -vxF -e "$line" $have >$have.new || true; mv $have.new $have ;;
load) ;;
*) exit 2 ;;
esac
{
    echo 'table inet firewalld; delete table inet firewalld; table inet firewalld {'
    echo 'chain filter_FORWARD { type filter hook forward priority filter + 10; policy accept;'
    echo 'ct state { established, related } accept'
    sed -n 's/.* interface=\(.*\)/iifname "\1" accept/p' $have
    echo 'reject; }; }'
} | nft -f -
FW
chmod +x "$T/bin/firewall-cmd"
firewall-cmd x load
rules >"$T/before"
SCENE="$NET
dev 2 direct
dns 9.9.9.9"
drive up
for n in 2 3 4; do ip -n "d$n" link del wg1; done
devices
blocked "firewalld's reject, before the consent" d2 8.8.8.8
[ "$(step other_firewalls)" = "broken dropped_by firewalld" ] || fail "not found: $(step other_firewalls)"
SCENE="$SCENE
manage on"
drive up
pass "with our firewalld rules" "up=192.168.1.2" d2 8.8.8.8
[ "$(step other_firewalls)" = "fine  firewalld" ] || fail "still found: $(step other_firewalls)"
cp $have "$T/once"
drive up
diff "$T/once" $have || fail "a second run changes the rules"
# A reload drops what was added at run time.
cp "$T/permanent" $have
firewall-cmd x load
[ "$(step other_firewalls)" = "broken dropped_by firewalld" ] || fail "after a reload: $(step other_firewalls)"
drive up
pass "after a reload of firewalld" "up=192.168.1.2" d2 8.8.8.8
# It refuses one of them: the others stand, the fault is told, and all of ours go again.
drive clean
echo wgx7101 >/run/firewalld/elsewhere
SCENE="$SCENE
exit 7101 provider 10.64.0.1 10.64.99.2/32"
for _ in 1 2; do ! (drive up) >"$T/told" 2>&1 || fail "a refusal of firewalld is not told"; done
grep -q DroppedBy "$T/told" || fail "another fault: $(cat "$T/told")"
pass "after a refusal of firewalld" "up=192.168.1.2" d2 8.8.8.8
drive clean
ip link del wg0
diff "$T/permanent" $have || fail "firewalld is not as the admin had it"
diff "$T/before" <(rules) || fail "clean left something"
rm -r /run/firewalld
nft delete table inet firewalld
echo "ok   firewalld: found, fixed and removed"

# What a killed `fv` leaves. What names another interface is another instance's.
leave() {
    local n=$1
    nft add table inet "fvpn_meshdrop_fvpn$n"
    ip rule add pref 26190 iif "fvpn$n" from 100.80.0.0/12 lookup 254
    ip -6 rule add pref 26190 iif "fvpn$n" from fd32:8e7a:a6e0::/48 lookup 254
    iptables -A FORWARD -i "fvpn$n" -o up0 -m comment --comment fvpn_exitnat -j ACCEPT
    ip6tables -A FORWARD -o "fvpn$n" -m comment --comment fvpn_exitnat -j ACCEPT
    iptables -N "FVPN_DROP_fvpn$n"
    iptables -I FORWARD -m comment --comment fvpn_meshdrop -j "FVPN_DROP_fvpn$n"
}
left() {
    nft list tables | grep fvpn || true
    ip rule | grep 26190 || true
    ip -6 rule | grep 26190 || true
    iptables -S | grep -i fvpn || true
    ip6tables -S | grep -i fvpn || true
}
exit_nat() {
    nft -f - <<NFT
table inet fvpn_exitnat {
  chain out { type filter hook forward priority 0; policy accept; iifname "$1" accept; }
}
NFT
}
leave 1
exit_nat fvpn1
left >"$T/theirs"
leave 0
drive clean
diff "$T/theirs" <(left) || fail "left-overs of fvpn0 stayed, or another's went"
nft delete table inet fvpn_exitnat
exit_nat fvpn0
drive clean
! nft list tables | has 'fvpn_exitnat' || fail "fvpn_exitnat of fvpn0 stayed"
echo "ok   what fv left for fvpn0 is gone"
echo PASS
