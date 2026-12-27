# WireGuard REST API

After this page you can get a token, add and manage devices from a script, and read their state.

The API of wgrest lives under `/api/v1`. It takes and gives JSON, and times are unix seconds. The
web UI uses this API and nothing else. Within 3.x fields are only added. The machine-readable
description is [openapi.json](../api/openapi.json).

A **device** here is what WireGuard calls a peer: one phone, computer or router with its own key.
A **network** is one WireGuard interface.

The examples use `curl`, `jq` and `wg`, the address `vpn.example.net` and made-up keys.

## Before the first call

```sh
S=https://vpn.example.net
```

A new server uses a certificate that it made itself, which curl does not know. Save it once,
compare its fingerprint with the one the installer printed, and let curl accept that one key and no
other. With a Let's Encrypt certificate, skip this.

```sh
openssl s_client -connect vpn.example.net:443 </dev/null 2>/dev/null | openssl x509 > wgrest.pem
openssl x509 -in wgrest.pem -noout -fingerprint -sha256
PIN=$(openssl x509 -in wgrest.pem -pubkey -noout | openssl pkey -pubin -outform DER |
  openssl dgst -sha256 -binary | base64)
curl() { command curl -k --pinnedpubkey "sha256//$PIN" "$@"; }
```

Every call that writes needs an `Origin` header with the same scheme, name and port as the address
you call. A call with a body needs `Content-Type: application/json`.

## A token

In the page: Settings, Tokens, Make a token. It is shown once.

From a script, log in and make one. The password counts as typed for 15 minutes, which making a
token needs. With two-step codes on, add `"code":"123456"` to the login.

```sh
read -rs PASSWORD # typed unseen: not in the shell's history, nor in the list of processes
SESSION=$(PASSWORD=$PASSWORD jq -n '{name: "rosa", password: env.PASSWORD}' |
  curl -sS "$S/api/v1/login" -H "Origin: $S" -H 'Content-Type: application/json' -d @- |
  jq -r .session)

TOKEN=$(curl -sS "$S/api/v1/tokens" \
  -H "Authorization: Bearer $SESSION" -H "Origin: $S" -H 'Content-Type: application/json' \
  -d '{"name":"scripts","kind":"all"}' | jq -r .token.token)
```

A token of kind `all` does what an admin does, except what needs a password typed just before:
backup, restore, admins, tokens, turning two-step codes off, and installing or removing an engine.
It also cannot change a password or turn two-step codes on. A token of
kind `metrics` opens `/metrics` and nothing else.

```sh
AUTH="Authorization: Bearer $TOKEN"
JSON='Content-Type: application/json'
```

## Add a device

Make the key pair where you run the script and send only the public key. The answer holds the
device's file with the text `<private key>` where the key goes.

```sh
umask 077 # the key and the file are yours alone
wg genkey > phone.key
ADDED=$(curl -sS "$S/api/v1/devices" -H "$AUTH" -H "Origin: $S" -H "$JSON" \
  -d "{\"name\":\"Blue phone\",\"public_key\":\"$(wg pubkey < phone.key)\"}")
ID=$(jq -r .device.device.id <<<"$ADDED")
jq -r .device.file <<<"$ADDED" | sed "s|<private key>|$(cat phone.key)|" > blue-phone.conf
```

You must give `name`, and either `public_key` or `"link":true`. You may add `network`, `person`, `note`, `access`, `dns`,
`exit`, `ends` (unix time) and `site_lan` (the networks behind a router).

Send `"link":true` in place of a key to get a setup link code. The person who opens
`https://vpn.example.net/setup#<code>` makes the key in their own browser. The link works once and
ends after 24 hours.

## List devices

`/state` holds all settings and changes only when somebody changes something.

```sh
curl -sS "$S/api/v1/state" -H "$AUTH" | jq -r '.devices[] | "\(.id)  \(.name)"'
```

## Pause and resume

A paused device keeps its settings and cannot connect, also after a restart.

```sh
curl -sS -X POST "$S/api/v1/devices/$ID/pause" -H "$AUTH" -H "Origin: $S"
curl -sS -X POST "$S/api/v1/devices/$ID/resume" -H "$AUTH" -H "Origin: $S"
```

`/api/v1/people/{name}/pause` and `resume` do the same for all devices of one person.

## Change a device

A change needs `If-Match` with the device's `etag`. Fields you leave out stay as they are.

```sh
ETAG=$(curl -sS "$S/api/v1/state" -H "$AUTH" |
  jq -r --arg id "$ID" '.devices[] | select(.id == $id) | .etag')
curl -sS -X PATCH "$S/api/v1/devices/$ID" -H "$AUTH" -H "Origin: $S" -H "$JSON" \
  -H "If-Match: $ETAG" -d '{"person":"Rosa"}'
```

The answer says in `new_code_needed` whether the device has to take a new file.

## The config file and QR

```sh
curl -sS "$S/api/v1/devices/$ID/file" -H "$AUTH" | jq -r .file
```

The server writes all of the file but the private key, which it does not have. Put your key where
`<private key>` stands, then show the code in a terminal with
`qrencode -t ansiutf8 < blue-phone.conf`. If the key is lost, replace it:
`POST /api/v1/devices/{id}/replace` with a new `public_key` or `"link":true`. The old key stops
working at once.

## Delete a device

```sh
curl -sS -X DELETE "$S/api/v1/devices/$ID" -H "$AUTH" -H "Origin: $S"
```

Older backups still hold it.

## Networks

```sh
curl -sS "$S/api/v1/state" -H "$AUTH" | jq '.networks[] | {name, port, address4, stopped}'
NET=$(curl -sS "$S/api/v1/networks" -H "$AUTH" -H "Origin: $S" -H "$JSON" \
  -d '{"title":"Guests"}' | jq -r .network.name)
curl -sS -X POST "$S/api/v1/networks/$NET/stop" -H "$AUTH" -H "Origin: $S"
curl -sS -X POST "$S/api/v1/networks/$NET/start" -H "$AUTH" -H "Origin: $S"
curl -sS "$S/api/v1/networks/$NET/file" -H "$AUTH"
curl -sS -X DELETE "$S/api/v1/networks/$NET" -H "$AUTH" -H "Origin: $S"
```

The file is the WireGuard file with its keys hidden. A new network with no `port` and `range` gets
free ones.

## Live state and the event stream

`/live` holds what moves: each device's state, traffic and last handshake, the exits and the
faults.

```sh
curl -sS "$S/api/v1/live" -H "$AUTH" | jq .devices
```

A device's `state` is `online` (handshake in the last 3 minutes and an open way out), `last_seen`,
`never_connected`, `paused`, `ended` or `no_internet` with a `reason`. `down` and `up` are bytes
per second, `day` is bytes in 24 hours.

`/events` is one server-sent stream of whole `/live` documents, sent on a change and at most every
2 seconds, or every 10 seconds with more than 200 devices. It keeps at most 16 streams.

```sh
curl -sS -N --max-time 30 "$S/api/v1/events" -H "$AUTH"
```

`/state` and `/live` answer with an `ETag` and give 304 to `If-None-Match`.

## Errors

A refused call has a fitting status and a body with a code, and no sentence:

```json
{"code":"name_taken","field":"name","values":{"person":"Rosa"}}
```

| Status | Codes, for example |
|---|---|
| 400 | `bad_request`; `field` is `origin` when that header is missing or wrong |
| 401 | `login_needed`, `login_wrong`, `code_needed`, `code_wrong` |
| 403 | `password_again`, `needs_https` |
| 404 | `not_found` |
| 409 | `name_taken`, `change_pending`, `engine_missing`, `last_admin`, `confirm_elsewhere` |
| 410 | `link_gone`, `confirm_gone` |
| 412, 428 | `changed_meanwhile`, `etag_needed` |
| 413 | `too_large` |
| 421 | the `Host` is not an address of this server |
| 422 | `name_empty`, `key_invalid`, `address_needed`, `file_invalid`, `not_applied` |
| 429 | `slow_down`, with `retry_in` seconds |
| 503 | `keeper_away`, `disk_full` |

All codes and their sentences are in [words.json](../api/words.json).

## If-Match

Each object carries an `etag`. `PATCH` needs `If-Match` with it: without the header the answer is
428 `etag_needed`, and with an old one 412 `changed_meanwhile`, so two admins do not overwrite each
other. A script that wants its change in any case sends `If-Match: *`. `POST` and `DELETE` need
none.

## Confirm

A change that could cut off the one who asks, such as a new port for the network they came
through, is applied but not saved. The answer carries `confirm: {id, until}`. Call
`POST /api/v1/confirm` with `{"id":...}` on a new connection within 60 seconds, or the old
settings come back. If the change takes away the name that you call the server by, confirm at its new
name or its IP address: at the old one the answer is 409 `confirm_elsewhere`. A token may skip all this
with `?confirm=now`:

```sh
curl -sS -X PATCH "$S/api/v1/networks/wg0?confirm=now" -H "$AUTH" -H "Origin: $S" -H "$JSON" \
  -H 'If-Match: *' -d '{"port":51999}'
```

Until then other changes answer `change_pending`. Removing an admin or a token, a new password and a
setup link for an admin do not wait: they undo the waiting change first.

After a change of port every device needs the new one in its file.

## A proxy in another container

`PATCH /api/v1/settings` with `{"certificate":{"proxy":{"name":"dash.example.net","from":"172.20.0.5/32"}}}`;
`from` is a range, at most a `/8` of IPv4 or a `/32` of IPv6. See [behind a proxy](install.md#behind-a-proxy).

## All routes

"Login" is a session or a token of kind `all`. "Fresh" is a session whose password was typed in
the last 15 minutes. "Code" means the code in the body is the only login.

| Method | Route | Needs | What it does |
|---|---|---|---|
| GET | `/healthz` | nothing | 204, or 503 |
| GET | `/metrics` | metrics token | Prometheus text, see [monitoring](monitoring/README.md) |
| POST | `/api/v1/login` | name and password | a session |
| POST | `/api/v1/logout` | session | ends it |
| POST | `/api/v1/links/open` | code | what a link is for |
| POST | `/api/v1/links/use` | code | gives a public key, gets the file |
| POST | `/api/v1/links/watch` | code | whether that device arrived |
| POST | `/api/v1/links/welcome` | code | first login, sets the password |
| GET | `/api/v1/state` | login | all settings |
| GET | `/api/v1/live` | login | what moves |
| GET | `/api/v1/events` | login | `/live` as a stream |
| GET | `/api/v1/log` | login | who changed what |
| POST | `/api/v1/confirm` | login | keeps a risky change |
| POST | `/api/v1/devices` | login | adds a device |
| PATCH | `/api/v1/devices/{id}` | login | changes it |
| DELETE | `/api/v1/devices/{id}` | login | removes it |
| GET | `/api/v1/devices/{id}/traffic` | login | 24 hours of traffic, by hour |
| GET | `/api/v1/devices/{id}/file` | login | its file, `?for=wireguard` or `fvpnq` |
| POST | `/api/v1/devices/{id}/pause` | login | pauses it |
| POST | `/api/v1/devices/{id}/resume` | login | resumes it |
| POST | `/api/v1/devices/{id}/replace` | login | new key, same name and address |
| POST | `/api/v1/devices/{id}/link` | login | new setup link |
| DELETE | `/api/v1/devices/{id}/link` | login | cancels the link |
| POST | `/api/v1/people/{name}/pause` | login | pauses a person's devices |
| POST | `/api/v1/people/{name}/resume` | login | resumes them |
| DELETE | `/api/v1/people/{name}` | login | removes them |
| POST | `/api/v1/networks` | login | adds a network |
| PATCH | `/api/v1/networks/{name}` | login | changes it |
| DELETE | `/api/v1/networks/{name}` | login | removes it |
| POST | `/api/v1/networks/{name}/stop` | login | stops it |
| POST | `/api/v1/networks/{name}/start` | login | starts it |
| GET | `/api/v1/networks/{name}/file` | login | its WireGuard file, keys hidden |
| GET | `/api/v1/files` | login | files found or changed outside wgrest |
| GET | `/api/v1/files/{name}` | login | one of them |
| POST | `/api/v1/files/{name}/adopt` | login | looks after a found file |
| POST | `/api/v1/files/{name}/apply` | login | takes an outside edit |
| POST | `/api/v1/files/{name}/undo` | login | writes the accepted file back |
| POST | `/api/v1/exits` | login | adds an exit from a WireGuard file |
| PATCH | `/api/v1/exits/{id}` | login | changes an exit |
| DELETE | `/api/v1/exits/{id}` | login | removes it |
| POST | `/api/v1/exits/forestvpn` | login | turns the ForestVPN exit on |
| PATCH | `/api/v1/exits/forestvpn` | login | changes it |
| DELETE | `/api/v1/exits/forestvpn` | login | removes it |
| GET | `/api/v1/exits/forestvpn/locations` | login | places open to the plan |
| POST | `/api/v1/exits/forestvpn/pair` | login | starts linking with a code |
| DELETE | `/api/v1/exits/forestvpn/pair` | login | stops that |
| POST | `/api/v1/exits/forestvpn/link` | login, HTTPS | links with an account number |
| DELETE | `/api/v1/exits/forestvpn/link` | login | unlinks |
| POST | `/api/v1/exits/forestvpn/apps` | login | lets ForestVPN apps use this server |
| DELETE | `/api/v1/exits/forestvpn/apps` | login | stops that |
| GET | `/api/v1/engine` | login | facts about the optional engine |
| DELETE | `/api/v1/engine` | fresh | removes it |
| POST | `/api/v1/engine/install` | fresh | checks and installs it |
| PUT | `/api/v1/engine/file` | login | uploads one of its three files |
| GET | `/api/v1/check` | login | the last check |
| POST | `/api/v1/check` | login | runs the check |
| POST | `/api/v1/check/fix` | login | one named repair |
| GET | `/api/v1/check/report` | login | report without keys, names or addresses |
| PATCH | `/api/v1/settings` | login | changes the server's settings |
| POST | `/api/v1/certificate` | login | gets a trusted certificate |
| PUT | `/api/v1/password` | session | changes your password |
| PUT | `/api/v1/two-step` | session | turns two-step codes on |
| DELETE | `/api/v1/two-step` | fresh | turns them off |
| POST | `/api/v1/admins` | fresh | adds an admin |
| DELETE | `/api/v1/admins/{name}` | fresh | removes an admin |
| POST | `/api/v1/tokens` | fresh | makes a token |
| DELETE | `/api/v1/tokens/{name}` | fresh | removes a token |
| POST | `/api/v1/backup` | fresh, HTTPS or VPN | the sealed backup |
| POST | `/api/v1/restore` | fresh, HTTPS or VPN | restores one |

Much of this can also be done in the shell of the server, without a token: `wgrest device`,
`wgrest network` and `wgrest exit`. Add `--help` to see how one goes.
