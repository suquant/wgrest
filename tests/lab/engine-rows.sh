# The rows. engine.sh sources this once the two machines stand.
# shellcheck shell=bash
S=https://127.0.0.1
api() { # AUTH METHOD PATH [curl args]: prints "STATUS BODY"
    local auth=$1 method=$2 path=$3
    shift 3
    docker exec "$TAG-s" curl -ks -m 150 -X "$method" -w '\n%{http_code}' -H "Origin: $S" ${auth:+-H "Authorization: Bearer $auth"} "$@" "$S/api/v1$path" |
        { mapfile -t a; echo "${a[-1]} ${a[*]:0:${#a[@]}-1}"; }
}
json=(-H 'Content-Type: application/json')
code=$(in_s 'wgrest setup-link' | sed -n 's|.*/welcome#||p')
login() { api "" POST /links/welcome "${json[@]}" -d "{\"code\":\"$code\",\"name\":\"admin\",\"password\":\"a-long-password-for-this-run\"}"; }
session=$(login | cut -d' ' -f2- | jq -r .session)
token=$(api "$session" POST /tokens "${json[@]}" -d '{"name":"t","kind":"all"}' | cut -d' ' -f2- | jq -r '.. | strings | select(startswith("wgr_"))')
[ -n "$token" ] || fail "no token: $session $(api "$session" GET /tokens)"
install() { api "$session" POST /engine/install; }
engine() { api "$session" GET /engine | cut -d' ' -f2-; }
job() { api "$session" GET /live | cut -d' ' -f2- | jq -c .job; }
mode() { echo "$*" >"$W/srv/mode"; : >"$W/srv/log"; }
asked() { grep -c "${1:-.}" "$W/srv/log" || true; }
clean() { # nothing waits, no job
    local left
    left=$(in_s 'ls -A /var/lib/wgrest/web/incoming')
    [ -z "$left" ] || fail "$row: left in incoming: $left"
    [ "$(job)" = null ] || fail "$row: a job stayed: $(job)"
}
is() { [ "$(engine | jq -r .installed)" = "$1" ] || fail "$row: installed: $(engine)"; }
remove() { api "$session" DELETE /engine | has '^204' || fail "$row: remove"; }
refused() { # STATUS CODE: the next POST
    local got
    got=$(install)
    echo "$row: $got"
    [[ $got == "$1 "*"\"$2\""* ]] || fail "$row: wanted $1 $2, got $got"
}
ok() { echo "ok: $row"; }

row="1 fresh"; said=$(engine); echo "$said" | jq -c '{downloads,installed,version}'
jq -e '.downloads and .installed == null' <<<"$said" >/dev/null || fail "$row: $said"; ok

row="3 token"; mode good ok; got=$(api "$token" POST /engine/install); echo "$row: $got"
[[ $got == 403*password_again* && $(asked) = 0 ]] || fail "$row: $(asked) asked"; ok
row="3 old password"
in_s "sed -i 's/\"typed\":[0-9]*/\"typed\":0/g' /run/wgrest/sessions && systemctl restart wgrest && sleep 3"
refused 403 password_again; [ "$(asked)" = 0 ] || fail "$row: asked"; ok
session=$(api "" POST /login "${json[@]}" -d '{"name":"admin","password":"a-long-password-for-this-run"}' | cut -d' ' -f2- | jq -r .session)
row="3 host off"; in_s "printf '[Host]\n# ExitsAndEngines = off\n' >/etc/wgrest/host.conf"
refused 403 turned_off_by_host; [ "$(asked)" = 0 ] || fail "$row: asked"; in_s 'rm /etc/wgrest/host.conf'; ok
row="3 no login"; got=$(api "" POST /engine/install); echo "$row: $got"; [[ $got == 401* && $(asked) = 0 ]] || fail "$row"; ok

for case in "key ok 422 download_mismatch" "archive ok 422 download_mismatch" "list ok 422 download_mismatch" "path ok 422 download_mismatch" \
    "large ok 422 download_mismatch" "good endless 422 download_mismatch" "good silent 503 download_failed" "good 404 503 download_failed" \
    "good ca 503 download_failed" "good redirect 503 download_failed"; do
    read -r set how status word <<<"$case"
    row="4 $set $how"; mode "$set" "$how"; refused "$status" "$word"; clean; is null; ok
done
[ "$(asked)" = 2 ] || fail "$row: $(asked) requests, not one to each place"

row="1 download"; mode good slow; install >"$W/post" &
post=$!; seen=
for _ in $(seq 30); do seen=$(job); [[ $seen != *'"done":'[1-9]* ]] || break; sleep 0.3; done
echo "$row: live job $seen"; [[ $seen == *'"download"'*'"total":'[1-9]* ]] || fail "$row: no job"
wait "$post"; echo "$row: $(cat "$W/post")"; has '^204' <"$W/post" || fail "$row"; clean; is "$VERSION"; ok
engine | jq -c '{installed,version,size,sha256,licence: .licence[0:40]}'
on_disk() { in_s "cd /var/lib/wgrest/engine && cat installed | tr '\n' ' ' && ls -A . $VERSION && ./$VERSION/fv --version"; }
on_disk
[ "$(engine | jq -r .sha256)" = "$(sha256sum "$W/srv/good/$ARCHIVE" | cut -d' ' -f1)" ] || fail "$row: hash"
row="1 the first place is blocked"; remove; mode good blocked; got=$(install); echo "$row: $got"
[[ $got == 204* ]] || fail "$row"; is "$VERSION"; clean
[ "$(asked downloads.fvpn.net)" = 1 ] && [ "$(asked amazonaws)" = 3 ] || fail "$row: $(cat "$W/srv/log")"; ok
row="1 the client goes away"; remove; mode good slow
api "$session" POST /engine/install -m 2 >/dev/null || true
is null; wait_for 40 bash -c "[ \$(wc -l <'$W/srv/log') = 3 ]"; sleep 10; is "$VERSION"; clean; ok

row="2 upload"; remove; mode good ok
for f in "manifest fv-files/latest/release.json" "signature fv-files/latest/release.json.sig" "archive $ARCHIVE"; do
    docker cp "$W/srv/good/${f#* }" "$TAG-s:/root/up"
    api "$session" PUT "/engine/file?name=${f% *}" --data-binary @/root/up | has '^204' || fail "$row: ${f% *}"
done
got=$(install); echo "$row: $got"; [[ $got == 204* && $(asked) = 0 ]] || fail "$row"; clean; is "$VERSION"; ok

row="5 two at once"; remove; mode good slow; install >"$W/post" &
post=$!; sleep 2; refused 409 busy; wait "$post"; echo "$row: first $(cat "$W/post")"
has '^204' <"$W/post" || fail "$row: the first"; [ "$(asked)" = 3 ] || fail "$row: $(cat "$W/srv/log")"; is "$VERSION"; clean; ok
row="5 newer"; mode newer ok; got=$(install); [[ $got == 204* ]] || fail "$row: $got"; is 99.0.0
on_disk; in_s "[ -x /var/lib/wgrest/engine/$VERSION/fv ] && systemctl restart wgrest && sleep 3"; is 99.0.0; ok
row="4 lower seq"; mode good ok; refused 422 download_mismatch; clean; is 99.0.0; ok

row="6 disk full"; remove
in_s 'mount -t tmpfs -o size=32k tmpfs /var/lib/wgrest/web/incoming && systemctl restart wgrest && sleep 3'
mode good ok; refused 503 disk_full; clean; is null; ok
echo "engine: all rows passed"
