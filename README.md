# wgrest: WireGuard REST API and web UI

wgrest is a WireGuard REST API and web UI for your own server or OpenWrt router.
Type a name, scan the code, and a phone is on your VPN. When something breaks, the check shows which step failed and what to do.
One program, no database, free and open source.

**[Try the demo](https://suquant.github.io/wgrest/)** · [Install](#install) · [Compare five panels](#compared-with-other-panels) · [OpenWrt, under 2 MB](#on-an-openwrt-router) · [REST API](#wireguard-rest-api) · [WireGuard is blocked](#when-wireguard-is-blocked) · [What is the catch?](#what-is-the-catch)

[![release](https://img.shields.io/github/v/release/suquant/wgrest)](https://github.com/suquant/wgrest/releases/latest)
[![check](https://github.com/suquant/wgrest/actions/workflows/check.yml/badge.svg)](https://github.com/suquant/wgrest/actions/workflows/check.yml)
[![licence](https://img.shields.io/github/license/suquant/wgrest)](LICENSE)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/img/hero-dark.png">
  <img alt="On a computer: the list of devices, each with its state and exit. On a phone: the page that a relative opens to set up her own phone." src="docs/img/hero-light.png" width="838">
</picture>

Left: your list of devices. Right: what Nina sees when you send her a link.

## Install

> Running 1.x or 2.x? 3.0 has a new API, settings and install: read
> [Coming from 1.x or 2.x](#coming-from-1x-or-2x) first.

On a Linux server with systemd and a public address, or a port that your router forwards, as root:

```sh
curl -fsSL https://github.com/suquant/wgrest/releases/latest/download/install.sh | sh
```

It asks nothing and ends with a link to your page. You can [read the script](packaging/install.sh) first.

1. **Open the link** and choose a password. Your browser warns you, because the server made its own
   certificate: compare the fingerprint with the one in your terminal. Let's Encrypt, in Settings, ends the warning.
2. **Press Add device** and type a name.
3. **Scan the code** with the WireGuard app. The page says "Online" when the phone has arrived.

Open TCP 443 and UDP 51820 in your provider's panel, or the ports that the script names if those are taken. A WireGuard
that already runs on this server stays as it is.

<p align="center">
<picture>
  <source media="(prefers-reduced-motion: reduce) and (prefers-color-scheme: dark)" srcset="docs/img/first-device-still-dark.png">
  <source media="(prefers-reduced-motion: reduce)" srcset="docs/img/first-device-still.png">
  <source media="(prefers-color-scheme: dark)" srcset="docs/img/first-device-dark.webp">
  <img alt="Add device: type the name Nina phone, scan the code, and the page says Online" src="docs/img/first-device-light.webp" width="640">
</picture>
</p>

<details>
<summary>In a container, also for Alpine</summary>

```sh
curl -fsSLO https://raw.githubusercontent.com/suquant/wgrest/master/packaging/image/compose.yaml
docker compose up -d
docker compose exec wgrest wgrest setup-link
```

No shell there, as in an app store? [Give it a first password](docs/install.md#container).
Caddy, Traefik or nginx in front? [Name the proxy](docs/install.md#behind-a-proxy).

</details>

[What it changes on the machine, upgrade, removal](docs/install.md) · [OpenWrt](#on-an-openwrt-router)

## What you get

- **A name, then a code.** Your browser makes the key of a new device. The server never keeps it.
- **A link for somebody far away.** It works once, and their own browser makes the key. On a router it opens only inside your
  network and the VPN.
- **Control over each device.** Pause, replace, remove, or set an end date. The others stay connected.
- **A clear view.** Who is online, and how much they used in 24 hours. Also as [Prometheus metrics](docs/monitoring/README.md).
- **Your files stay yours.** wgrest reads your `/etc/wireguard/*.conf`, keeps your comments and changes nothing
  until you say so.
- **One file to move.** An encrypted [backup](docs/backup.md) brings networks, devices and admins to a new server.

## Compared with other panels

All five are open source. In our test all five ran the WireGuard of the Linux kernel, so the figures
show what each one adds around it.

<p align="center">
<picture><source media="(prefers-color-scheme: dark)" srcset="docs/img/chart-memory-dark.svg"><img alt="Memory at rest in MB, smaller is better: wgrest 1.7 (1.5 to 1.7), wireguard-ui 10.0 (9.8 to 10.3), wg-portal 11.5 (11.0 to 11.5), wg-easy 54.3 (54.3 to 54.9), WGDashboard 120.7 (120.7 to 120.9)." src="docs/img/chart-memory-light.svg" width="410" align="top"></picture>
<picture><source media="(prefers-color-scheme: dark)" srcset="docs/img/chart-image-dark.svg"><img alt="Container image to download in MB compressed, smaller is better: wgrest 9.8, wireguard-ui 17.3, plus 40.7 beside it, wg-portal 27.1, wg-easy 82.8, WGDashboard 85.6." src="docs/img/chart-image-light.svg" width="410" align="top"></picture>
<picture><source media="(prefers-color-scheme: dark)" srcset="docs/img/chart-start-dark.svg"><img alt="From start to the first answer in seconds, smaller is better: wgrest 0.8 (0.6 to 0.8), wg-portal 1.0 (1.0 to 1.3), wg-easy 2.0, WGDashboard 3.3 (3.1 to 3.3), wireguard-ui 4.0 (3.8 to 4.1)." src="docs/img/chart-start-light.svg" width="410" align="top"></picture>
<picture><source media="(prefers-color-scheme: dark)" srcset="docs/img/chart-page-dark.svg"><img alt="Weight of the first page in kB over the network, smaller is better: wgrest 136.0, WGDashboard 926.7, wireguard-ui 1094.4, wg-portal 2954.3, wg-easy 3078.0." src="docs/img/chart-page-light.svg" width="410" align="top"></picture>
</p>

wgrest does not come first in everything. wireguard-ui uses less processor time at rest: 0.00 s against 0.09 s for wgrest.
[Every figure, the method and the script to repeat it](docs/benchmarks.md)

**Another panel may suit you better:**

- [**wg-easy**](https://github.com/wg-easy/wg-easy): single sign-on, traffic charts, firewall rules per device, years of use.
- [**WGDashboard**](https://github.com/WGDashboard/WGDashboard): a data limit per device, AmneziaWG for networks that block WireGuard, a login for each person.
- [**wg-portal**](https://github.com/h44z/wg-portal): LDAP, passkeys, MikroTik and pfSense.
- [**wireguard-ui**](https://github.com/ngoduykhanh/wireguard-ui): small, sends settings by email or Telegram.

**wgrest** is for you if you want an OpenWrt package, an exit for each device that does not leak, or a check that names
the broken step.

| | wgrest 3.0 | wg-easy 15.5.0 | WGDashboard 4.3.5 | wg-portal 2.4.0 | wireguard-ui 0.6.2 |
|---|---|---|---|---|---|
| OpenWrt package | **✓** | – | – | – | – |
| Exit for each device, blocked when it stops | **✓ on Linux** | – | – | – | – |
| Settings live in | **WireGuard files, UCI on OpenWrt** | SQLite | WireGuard files and a database | a database | JSON files |
| REST API | **✓ with an OpenAPI file** | ✓ "not yet stable" | ✓ | ✓ | only for its own page |
| Single sign-on (OpenID Connect) | **no** | ✓ | ✓ | ✓ | – |
| Data limit for each device | **no** | – | ✓ | – | – |
| Traffic history | **the last 24 hours** | charts | charts | live figures | – |
| Sends the settings by email | **no** | – | ✓ | ✓ | ✓ |
| Works where WireGuard is blocked | **with the ForestVPN&nbsp;app&nbsp;¹** | AmneziaWG, experimental | AmneziaWG | – | – |
| Languages of the page | **English** | 26 languages | 26 languages | 13 languages | English |
| Reached with no open port | **with the ForestVPN&nbsp;app&nbsp;¹** | – | – | – | – |

– means that we did not find it in the documentation or source of that version; it may exist.
Read on 25 December 2026. [More rows](docs/compare.md).

¹ Made by ForestVPN, optional. The phone uses the ForestVPN app in place of the WireGuard app:
[what it needs and where it stops](#when-wireguard-is-blocked).

## When something breaks

<p align="center">
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/img/check-dark.png">
  <img alt="The Check page: WireGuard runs, then the line is cut at: Another program uses UDP 51820. Its name is openvpn. A button says Change port." src="docs/img/check-light.png" width="640">
</picture>
</p>

- **The check** follows the traffic, stops at the first broken step and says what to do. It cannot look into your
  provider's firewall or into the phone.
- **A bad change** that could cut you off undoes itself after 60 seconds, unless you confirm it.
- **A bad update.** wgrest never updates by itself. `wgrest upgrade` puts the old version back if the new one does not
  work within 90 seconds.

## Exits

An exit is where a device's internet traffic leaves: at first, your server's own address. On a Linux server each
device can have another one:

- **[ForestVPN](https://fvpn.net/?utm_source=wgrest)**, the VPN service of the people who make wgrest. You turn it on in
  the Exits page. Free is there to try it, without an account: 5 connections a day for the whole server, each up to 1 hour
  or 2 GiB, 5 GiB a day in all. Premium has no data limit and 45 locations.
- **Any other provider** that gives you a WireGuard file.

When an exit stops, its devices have no internet until it is back, unless you chose your server's address instead.

<p align="center">
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/img/leak-dark.svg">
  <img alt="Two lines from a phone through your server. The exit works: traffic leaves in Amsterdam. The exit stops: the server holds the traffic, the phone has no internet, and nothing leaves from the server's own address." src="docs/img/leak-light.svg" width="600">
</picture>
</p>

Whoever runs an exit sees your server's address and where the traffic goes. [More about exits](docs/exits.md)

## WireGuard REST API

The web UI uses only this API, so a script can do what the page does. A new device is a new WireGuard
peer. Run [these lines](docs/rest-api.md#before-the-first-call) once, so that curl trusts your server's certificate.
Make a token in the page under Settings, Tokens, then:

```sh
S=https://vpn.example.net
TOKEN=wgr_your-token

# Read the live state of every device.
curl -sS "$S/api/v1/live" -H "Authorization: Bearer $TOKEN" | jq .devices
```

<details>
<summary>What it answers</summary>

For one device that is moving data, on a test machine (`down` and `up` are bytes per second, `day` is bytes in 24 hours):

```json
{
  "smndi4ps": {
    "state": "online",
    "handshake": 1798210374,
    "from": "198.51.100.24",
    "down": 27429296,
    "up": 27429296,
    "day": 6060544880
  }
}
```

The key is the device's id; the names are in `/api/v1/state`.

</details>

Add a device. The key is made here and only its public half is sent:

```sh
umask 077 # the key and the file are yours alone
wg genkey > phone.key
curl -sS "$S/api/v1/devices" \
  -H "Authorization: Bearer $TOKEN" -H "Origin: $S" -H 'Content-Type: application/json' \
  -d "{\"name\":\"Blue phone\",\"public_key\":\"$(wg pubkey < phone.key)\"}" |
  jq -r .device.file | sed "s|<private key>|$(cat phone.key)|" > blue-phone.conf
```

Every route, with examples: [WireGuard REST API](docs/rest-api.md). For code generators:
[api/openapi.json](api/openapi.json). Within 3.x, fields are only added.

## On an OpenWrt router

Each package is under 2 MB, wgrest runs in about 5 MB of memory, and the settings live in UCI. LuCI can already add a
WireGuard peer, show its code, switch it off and list the last handshakes. wgrest adds an end date, a new key for a lost
phone in one step, a setup link, and the REST API. The page is at port 8080 of your router's LAN address. Add the signed
feed once, as
[wgrest on OpenWrt](docs/openwrt.md) shows, then:

```sh
opkg update && opkg install wgrest # OpenWrt 24.10
apk update && apk add wgrest       # OpenWrt 25.12
wgrest setup-link
```

It was run on x86_64 virtual machines. The packages for MIPS and ARM have not run on a real router yet. Exits are for
Linux servers only.

## When WireGuard is blocked

A network can block WireGuard, because WireGuard does not hide itself. Two other ways can get through:

- **[The ForestVPN app](https://fvpn.net/?utm_source=wgrest)**, to this same server, without an open port or a public
  address. Traffic still leaves from your server's own address. It needs a free ForestVPN account and a server on x86_64
  or arm64. When the app cannot connect directly, the traffic goes through ForestVPN's relay, which is slower, above all
  on a free account. Between two networks our tests always went through the relay.
  [How to turn it on](docs/forestvpn.md#this-server-as-an-exit-in-the-forestvpn-app)
- **AmneziaWG**, a changed WireGuard. WGDashboard has it, and wg-easy as an experiment; wgrest does not.

We have not tested any country's filter. If a network blocks all UDP and DNS, the ForestVPN app does not get through
either.

## A faster engine between Linux machines

The WireGuard of the kernel is all you need. For a link between two Linux machines you can switch a network to **fvpnq**,
ForestVPN's optional engine. The gain below is only between two machines that
both run it. Phones with the WireGuard app keep working as before.

<p align="center">
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/img/chart-fvpnq-dark.svg">
  <img alt="fvpnq moved 1.8 to 2.3 times as much data. Gbit/s between two Linux machines, bigger is better: fvpnq, 2 processors 9.0, WireGuard in the kernel, 2 processors 4.9, fvpnq, 4 processors 9.2, WireGuard in the kernel, 4 processors 4.0." src="docs/img/chart-fvpnq-light.svg" width="410">
</picture>
</p>

The test's script is not in this repository. For the same data fvpnq needed less than half the processor time. It can
also add a post-quantum key and change how the traffic looks. Between two real servers the line is often the limit.
[More about fvpnq](docs/forestvpn.md#fvpnq-between-linux-machines)

## What it does not do

| You want | Use |
|---|---|
| Your devices to find each other by name, with no server of your own | The [ForestVPN app](https://fvpn.net/features/devices/?utm_source=wgrest) with Device network, on every plan, the free one too. Or Tailscale, NetBird. Or Headscale, if you want to run its server yourself |
| To reach a server with no public address | wgrest with the [ForestVPN app](docs/forestvpn.md#this-server-as-an-exit-in-the-forestvpn-app). Or Tailscale |
| An exit on a Mac, a Windows PC or an Android device | The [ForestVPN app](https://fvpn.net/features/use-as-exit/?utm_source=wgrest), or Tailscale |
| Single sign-on, roles, many servers in one view | wg-portal, NetBird |
| Ad blocking or your own DNS server | Pi-hole or AdGuard Home, then set it as the DNS |

## What is the catch?

- **Who pays.** ForestVPN pays for the work on wgrest, and can earn when you choose its exit or its app. wgrest is
  complete without them and without any account.
- **What is not part of wgrest.** `fv`, the program behind the ForestVPN exit, app and fvpnq, is made by ForestVPN, under
  its own licence. It is fetched only when you click. "Hide ForestVPN" in Settings takes the offers away.
- **What it sends.** wgrest sends nothing home. A link from here to [fvpn.net](https://fvpn.net/?utm_source=wgrest) tells
  ForestVPN that you came from wgrest. [What ForestVPN knows when you use it](docs/privacy.md#with-forestvpn-turned-on)
- **It is new.** 3.0 is written from the start; the four others have years of real use. So far it has run in virtual
  machines and containers, through reboots and power cuts too, but not yet with a real iPhone or Android phone or on a
  rented server. Nobody outside the project has audited it.

## Security

- The dashboard needs a login, and there is no default password. Two-step codes are optional.
- The part that faces the internet runs without rights and cannot read the settings, where the keys are.
- HTTPS from the first start. On OpenWrt the page is plain HTTP, inside your own network and the VPN.

Report a problem in private: [SECURITY.md](SECURITY.md). [What an attacker could still do](docs/security.md) ·
[Privacy](docs/privacy.md) · [Architecture](docs/architecture.md)

## Coming from 1.x or 2.x

Your WireGuard files stay yours, and 3.0 can take them over.
[The steps, the old routes beside the new ones, and the old downloads](docs/from-2.x.md). The old code is on the branch
[`v2`](https://github.com/suquant/wgrest/tree/v2).

## Licence and help

[Apache-2.0](LICENSE). Changes: [CHANGELOG.md](CHANGELOG.md). Help to build it: [CONTRIBUTING.md](CONTRIBUTING.md).
WireGuard is a registered trademark of Jason A. Donenfeld.
