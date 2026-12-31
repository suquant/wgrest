# Install

After this page you can install wgrest, know what it changed on the machine, upgrade it and remove
it.

## A Linux server with systemd

The server needs systemd, Linux 5.6 or later with the WireGuard module, `/dev/net/tun`, `nft` 0.9.4
or later, `curl` and 64 MB of free space. Where `nft` is missing, as on Debian's cloud images, the
installer adds the system's package `nftables`. A running wgrest takes about 5 MB of memory (x86_64,
one device) and its program about 4 MB of disk. Builds exist for x86_64, i686, aarch64, armv7, armv6 and
riscv64. The install is tested on x86_64 with Debian 12 and 13, Ubuntu 22.04, 24.04 and 26.04 and
the current Fedora, in containers that run systemd. Debian 13, Ubuntu 24.04 and Fedora 45 (with
SELinux on) are also tested as virtual machines, with reboots and a power cut, and aarch64 with
Ubuntu 24.04 on an emulated machine. The other builds are not tested as an install. Alpine and other
systems without systemd use the [container](#container).

As root:

```sh
curl -fsSL https://github.com/suquant/wgrest/releases/latest/download/install.sh | sh
```

To read the script first, download it, read it, then run `sh install.sh`.

The script asks nothing. If something is missing it says what in one sentence and writes nothing.
If another program has TCP 443, the page goes to 444 and the script says so; with both taken it
refuses. It checks the signature of the release list, then the size and hash of the download. Where
`openssl` cannot check an Ed25519 signature it says `signature not checked, hash only` and prints
the hash to compare.

Where ufw or firewalld is on, or Docker runs, it prints the rules that devices need and adds them
with that tool, tagged `wgrest`. firewalld lets the page in through the VPN only; the script prints
the two commands that open it from outside.

At the end it prints a setup link that works once, and the fingerprint of the certificate. If its
output goes to a file or another program, as under cloud-init, it prints only how to get them: run
`wgrest setup-link`. That also helps when you lost the link or your password. The browser warns
because the server made its own certificate; compare the fingerprint, or get
[a trusted one](#a-trusted-certificate) afterwards. Open TCP 443 and UDP 51820 in your provider's
panel.

If the install was cut off, by a lost connection or a power cut, run the same line again: it goes
on from there.

A WireGuard that already runs on the server is left alone. If `/etc/wireguard` holds a server's file
that can be taken over, wgrest makes no network of its own:
[take the file over](devices.md#files-you-already-have), and add your devices to it. To have a second
network instead, run `wgrest network add`, or name a port or a range before the install. A file that
cannot be taken over (`SaveConfig = true`, no `ListenPort`) stays as it is, and wgrest makes its own
network beside it, on the next free name and UDP port. A
`/etc/wgrest/wgrest.conf` that 2.x left is renamed to `wgrest.conf.2x` and never read.

### What changes on the machine

| What | Where |
|---|---|
| The program | `/usr/local/lib/wgrest/`, with a link at `/usr/local/bin/wgrest` |
| Services | `wgrest.service`, `wgrest-net.service`, `wgrest-net.timer`, `wgrest-rescue.service`, and two units for the optional engine, which stay off |
| A user | `wgrest`, without a login, for the web part |
| Files | `/etc/wireguard/<network>.conf`, `/etc/wgrest/`, `/var/lib/wgrest/` |
| Network | the interface, its routes and rules, one nft table `inet wgrest`, forwarding on |
| Ports | TCP 443 (or 444) for the page, UDP 51820 (or the next free one) for WireGuard |

wgrest never flushes your firewall. A firewall that you switch on later is named by the check,
which offers to add the rules; see
[troubleshooting](troubleshooting.md#other-firewalls).

### A trusted certificate

wgrest gets one from Let's Encrypt by itself, for a name or for the server's public IP address. In
Settings, Certificate, choose "A trusted one from Let's Encrypt", type the name or the address, and
press "Keep the change" within a minute, or it undoes itself. If the page asks for it, open the new
address first and press it there. No certbot, no other web server and no port 80 are needed.

The page has to be on TCP 443, not 444, and open to the Internet; a name has to lead to this server.
The name or address then appears in a public certificate log. wgrest renews the certificate at half
its life, for an address every few days, and keeps the old one when a try fails.

From a script, send `{"name":"vpn.example.net"}` or `{"address":"203.0.113.7"}` to
`POST /api/v1/certificate`, then the `id` of the change to `POST /api/v1/confirm`; see
[the API](rest-api.md).

### Upgrade

```sh
wgrest upgrade
```

It downloads the new release and checks its signature, its number and its hash, asks it to read
your settings, puts it in place and watches it. If it does not work within 90 seconds, the old
version comes back. Devices stay connected. The work goes on if your SSH session drops. wgrest never
upgrades by itself.

To go back to an older version later, run `wgrest uninstall`, then the `install.sh` of that
release. Networks and devices are in the files that stay; a device that the uninstall switched off
is resumed on its page.

A server that cannot reach GitHub takes the files from a folder: put `release.json`,
`release.json.sig` and the archive of its processor there and run `wgrest upgrade --from <folder>`.
The same checks apply.

### Uninstall

```sh
wgrest uninstall
```

It removes the services, the program, `/var/lib/wgrest`, the user `wgrest`, the interfaces of its
networks, its nft table and its tagged rules, after it has signed out of ForestVPN. It keeps
`/etc/wireguard` and `/etc/wgrest`. A file that `wg-quick` ran before wgrest took it over is
started by `wg-quick` again; for any other network it prints the line that starts it. Devices on an
exit that blocks are named and switched off, so they do not leave from your server's address
without you knowing; `--exits-to-direct` keeps them on. It asks first when a device loses its exit
(`--yes` answers). End dates are kept by wgrest only, so devices that have one are named too. A
file that you changed and did not apply stops it, because `wg-quick` would run what is in it.
Forwarding stays on until the next reboot.

You can run it over SSH through the VPN: it finishes even though the connection drops. If the
network you come through is one that nothing starts again, or your own device is one that is
switched off, it says so and asks first.

## Container

```sh
curl -fsSLO https://raw.githubusercontent.com/suquant/wgrest/master/packaging/image/compose.yaml
docker compose up -d
docker compose exec wgrest wgrest setup-link
```

[The compose file](../packaging/image/compose.yaml) gives the container `NET_ADMIN`,
`/dev/net/tun`, one volume and two ports. The container makes its first network when it starts for the first time.
To choose its address, port or range, add an `environment:` with the names of
[Unattended settings](#unattended-settings) to the file before that. The host needs the WireGuard
module. In a container wgrest does not see or change the host's ufw or firewalld: open the two
ports there yourself. If Docker does not start the container because of `net.ipv6`, the host has no
IPv6: take the two `net.ipv6` lines out of the file.

On a machine whose kernel has no IPv6 (`ipv6.disable=1`), devices get no IPv6, whatever the IPv6
setting says. An address `fd00::…` in a device's file leads nowhere: it keeps the device's own IPv6
from going beside the VPN. The setting is kept: after a start with IPv6 it counts again.

Without a shell, as in an app store, give the first password in the compose file:
`environment: { WGREST_PASSWORD: "a long random one of your own" }`, at least 12 characters, and
log in as `admin`. The page then asks for a password of your own. The first one works once, for 24
hours after a start: if you were too late or stopped halfway, restart the container. Once you have
your own, it counts no more, and you can take it out of the file.

Upgrade: `docker compose pull && docker compose up -d`. Replacing the container can pause tunnels
for some seconds. To go back, set the old tag.

Uninstall:

```sh
docker compose stop
docker compose run --rm wgrest uninstall
docker compose down
```

## Behind a proxy

For Caddy, Traefik or nginx in another container or on another machine. Tell wgrest the page's name
and the address that the proxy connects from, as `WGREST_PROXY="dash.example.net 172.20.0.5"` at
the first start, `Proxy = ` under `[Server]` of [setup.conf](#unattended-settings), or later on the
page under Settings, Certificate. Give the proxy a fixed address. In a container that already has a
password, run:

```sh
docker compose exec -e WGREST_PROXY="dash.example.net 172.20.0.5" wgrest wgrest init
```

`init` changes this only while the certificate is wgrest's own self-made one. Like at every start, it
also makes a first network if there is none.

Devices connect to the wgrest machine itself, not through the proxy, so wgrest does not take the
proxy's name as their address: give it as `WGREST_ADDRESS`, or on the page under Settings, Address.
An older release does not know the proxy: after going back to one, open the page at wgrest's own
address, and take `Proxy` out of `setup.conf`.

The proxy speaks HTTPS to wgrest and does not check its self-made certificate, passes `Host` on,
sets `X-Forwarded-For` itself and does not buffer `/api/v1/events`. Here wgrest is `172.20.0.2`.

Caddy:

```
dash.example.net {
    reverse_proxy https://172.20.0.2 {
        header_up Host {hostport}
        transport http {
            tls_insecure_skip_verify
        }
    }
}
```

Traefik, as a file of its file provider:

```yaml
http:
  routers:
    wgrest:
      rule: Host(`dash.example.net`)
      service: wgrest
      tls: {}
  services:
    wgrest:
      loadBalancer:
        serversTransport: wgrest
        servers:
          - url: https://172.20.0.2
  serversTransports:
    wgrest:
      insecureSkipVerify: true
```

nginx, with your own `ssl_certificate` lines:

```nginx
server {
    listen 443 ssl;
    server_name dash.example.net;
    client_max_body_size 32m;
    location / {
        proxy_pass https://172.20.0.2;
        proxy_set_header Host $http_host;
        proxy_set_header X-Forwarded-For $remote_addr;
    }
    location = /api/v1/events {
        proxy_pass https://172.20.0.2;
        proxy_set_header Host $http_host;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_http_version 1.1;
        proxy_buffering off;
        proxy_read_timeout 1h;
    }
}
```

[Who is believed](security.md#a-proxy) says what the address of the proxy gives away.

## OpenWrt

See [wgrest on OpenWrt](openwrt.md). A firmware update removes installed packages and keeps the
settings, so use an image that holds `kmod-wireguard` and `wireguard-tools`, then install wgrest
again.

## cloud-init

[cloud-init.yaml](../packaging/host-kit/cloud-init.yaml) installs wgrest at the first boot of each
machine, so each makes its own keys. It also shows `wgrest setup-link` in the login banner. A
hosting company sets its name and support link in `/etc/wgrest/host.conf`, and can switch exits
and engines off there.

## Unattended settings

`wgrest init` adds what is missing and can be run again. It reads `WGREST_ADDRESS`, `WGREST_PORT`,
`WGREST_RANGE` and `WGREST_PROXY` ([behind a proxy](#behind-a-proxy)), or `/etc/wgrest/setup.conf`. Without an address it takes the server's own if that
is public; behind a router, or in a cloud that gives the machine a private one, the first login by the
page sets it:

```ini
[Server]
Address = vpn.example.net
[Interface]
ListenPort = 51820
Address = 10.86.12.1/24
[Admin]
Name = rosa
Password = a-long-password-to-change
```

A preset password is read only from this file (a [container](#container) also takes
`WGREST_PASSWORD`), and only if root alone can read it (`chmod 600`). It
is removed from it once wgrest has it, ends after 24 hours and must be changed at the first login.
Without `Name` the admin is `admin`. If cloud-init writes this file, cloud-init and your provider
keep their own copy of it, and servers made from the same text share the password until it is
changed: `wgrest setup-link` on each server is safer.

## Coming from an older wgrest

1.x and 2.x cannot be upgraded in place. Your WireGuard files stay yours.

1. Copy `/etc/wireguard` and `/etc/wgrest` somewhere safe.
2. Remove the old program, its service and its settings: `apt purge wgrest`. After `apt remove`
   alone the package still owns files of the same names, so the installer stops.
3. Install. A running interface can stay up. An old `/etc/wgrest/wgrest.conf` that is still there is
   kept as `wgrest.conf.2x`.
4. [Take the files over](devices.md#files-you-already-have).

A file with `SaveConfig = true` is not taken over; remove that line first. The new
[REST API](rest-api.md) has other routes and tokens: [old and new routes](from-2.x.md).
