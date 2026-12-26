# wgrest on OpenWrt

This page says only what is built and was run on OpenWrt 24.10 and 25.12, on x86 virtual machines. Only the x86_64 package has been installed and run; the
others are built from the same source and are not proven on a real router.

## What the package holds

| File | What it is |
|---|---|
| `/usr/bin/wgrest` | the program with its page, built without HTTPS |
| `/etc/init.d/wgrest` | starts `wgrest keep` under procd, which starts it again whenever it ends. It makes the user `wgrest` if there is none |
| `/lib/upgrade/keep.d/wgrest` | keeps `/etc/wgrest/` across a firmware update |

It needs `kmod-wireguard` and `wireguard-tools`, which the package manager installs with it.

On x86_64 the package takes 1.5 MB of flash, and its two processes take 5 MB of memory together
at rest. The MIPS packages have 1.8 MB. See what is free with `df -h /overlay` and `free`.

## Install

The feed is signed. Put its public key on the router once, then install. Run this on the
router.

OpenWrt 24.10 (opkg):

```
URL=https://github.com/suquant/wgrest/releases/latest/download
for key in wgrest-usign.pub wgrest-usign-next.pub; do
    wget -q -O /tmp/$key $URL/$key &&
        cp /tmp/$key /etc/opkg/keys/$(head -n1 /tmp/$key | sed 's/.* //')
done
echo "src/gz wgrest $URL" >>/etc/opkg/customfeeds.conf
opkg update && opkg install wgrest
```

The second key is the one that takes over if the first is ever lost.

OpenWrt 25.12 (apk):

```
URL=https://github.com/suquant/wgrest/releases/latest/download
wget -q -O /etc/apk/keys/wgrest-apk.pem $URL/wgrest-apk.pem
echo "$URL/packages.adb" >/etc/apk/repositories.d/wgrest.list
apk update && apk add wgrest
```

The keys come from the same place as the packages, so they prove that a later download was made
by whoever made this one, not who that was.

If WireGuard was not on the router before, restart the network once, or reboot: netifd learns
the protocol `wireguard` only when it starts. This cuts the router's connections for some
seconds.

```
/etc/init.d/network restart
```

## The dashboard

It is at `http://192.168.1.1:8080` (your router's LAN address), over plain HTTP, since LuCI
holds the ports 80 and 443. The router's firewall does not let the uplink reach it. The port is
the line `wgrest_listen` in `/etc/config/wgrest`.

```
wgrest setup-link
```

## Where the settings are

UCI is the only state on a router. wgrest touches only what is its own:

| File | Its own |
|---|---|
| `/etc/config/network` | interfaces named `wgrest_*`, and their devices (`wireguard_wgrest_*`) |
| `/etc/config/firewall` | sections named `wgrest_*`: for each network a zone, forwarding to `lan` and `wan`, and a rule that opens its port |
| `/etc/config/wgrest` | the whole file |
| `/etc/wgrest/` | exits that came with a backup, and what is needed to finish or take back a save |

- Devices of a network may reach the router itself, as devices in the `lan` zone may.
- A zone is written again only when its network is added, removed, stopped or gets another
  port, so what you change in it by hand stays until then.
- wgrest reads and writes these files itself. An edit that LuCI has not saved yet is neither read
  nor committed. A change that LuCI saves is taken over within about 5 seconds; if it gives a network
  another port, the firewall's rule for that port follows.
- A line that cannot be read, in LuCI or by hand, changes nothing: everything runs on as it was,
  `logread -e wgrest` names the file and line, and wgrest does not write that file until the line is
  mended.
- While LuCI waits for you to confirm a change, wgrest writes nothing: LuCI's undo would put
  whole files back.
- A change of the firewall or of a network's port is undone after 60 seconds unless you keep it.

`/var` is in memory on a router, so the change log starts anew after each reboot.

## DNS and IPv6

Devices ask the router's own resolver, so the names of your LAN work for them too. Another one is
the line `wgrest_dns` in `/etc/config/wgrest`.

Devices reach the internet over IPv4. OpenWrt sends IPv6 to the uplink only from the addresses
that the provider gave the router, and does not translate others, so a device gets an error for
IPv6 at once and uses IPv4.

## Flow offloading

With software flow offloading on, a device that is paused or removed is cut at once, and a device
on an exit sends nothing past it, also on a connection that was offloaded before: fw4 offloads
only the traffic that arrives on the router's network cards, and what a device sends arrives on
the VPN's interface, where every packet is still checked. Hardware offloading has been switched
on only in virtual machines, whose cards cannot offload.

## ForestVPN and exits

Neither ForestVPN nor an exit from a WireGuard file is available on a router yet. The page and
the shell say so. A network with the engine fvpnq runs under procd (the engine is the program
`fv`, installed from the page); it is kept in `/usr/lib/wgrest/engine`. On a router this was run
with a stand-in for `fv`, not with `fv` itself.

## Upgrade and removal

`opkg update && opkg upgrade wgrest`, or `apk update && apk upgrade wgrest`. Connected devices
notice nothing.

`opkg remove wgrest`, or `apk del wgrest`, ends the dashboard and the engines and takes away the
table `inet wgrest` of the firewall. The networks in UCI stay, and netifd runs them on as long as
`kmod-wireguard` and `wireguard-tools` are there. **apk removes these two with wgrest**, and then
the VPN is gone after the next reboot; `apk add kmod-wireguard wireguard-tools` before the removal
keeps it. Nobody ends a device at its date any more, and a device with an exit leaves by the
router's own uplink after the next reboot. To remove the networks too, remove them on the page
before, or delete the interfaces in LuCI and the sections named `wgrest_*` of
`/etc/config/firewall`, then `/etc/config/wgrest` and `/etc/wgrest`.

## Firmware update

A firmware update removes installed packages and keeps the settings. Build the new firmware
with `kmod-wireguard` and `wireguard-tools` in it, so that the tunnels come up by themselves
after the update; then install wgrest again. Install the engine again too, if a network uses
fvpnq.
