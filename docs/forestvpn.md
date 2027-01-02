# wgrest and ForestVPN

After this page you know what the three ForestVPN parts do, when each one helps, what they cost and
how to turn them on and off.

| You want | Turn on | Costs |
|---|---|---|
| Your devices to leave from another country | [ForestVPN as an exit](#as-an-exit-for-your-devices) | Free to try, Premium for every day |
| To reach this server where WireGuard cannot | [this server in the ForestVPN app](#this-server-as-an-exit-in-the-forestvpn-app) | a free account |
| A faster link between two Linux machines | [fvpnq](#fvpnq-between-linux-machines) | nothing |

wgrest is complete without them. The program they need, `fv`, is made by ForestVPN,
under its own licence. It is not part of any download of wgrest. It is fetched when you click, checked against
ForestVPN's signature, and removed when you remove it. "Hide ForestVPN" in Settings removes the
offers.

On a server without IPv6 it takes `fv` 0.38 or newer. Older ones do not start where the kernel has none
(`ipv6.disable=1` in the boot line), and get no connection where it is switched off
(`net.ipv6.conf.all.disable_ipv6=1`). Networks on WireGuard work in both cases.

The three parts are separate switches and share one program. The exit and the app also share one of
your account's 10 devices; fvpnq needs no account.

## As an exit for your devices

Your WireGuard devices connect to your server, and their traffic leaves through ForestVPN.

| | Free | Premium |
|---|---|---|
| Account | none | needed |
| Data | 5 connections a day for the whole server, 1 hour or 2 GiB each, 5 GiB a day. Idle time counts. | no data limit |
| Locations | 5 | 45 |
| Who for | a try-out | you and your household |

Free cannot be the exit for new devices. When it is used up, its devices show until when, and you
choose Direct, another exit or wait.

In the page: Exits, turn on ForestVPN, choose the devices and what happens when it stops. To use an
account, link it with the code the page shows. In the shell, with the program already installed
from the page:

```sh
wgrest exit pair
wgrest exit forestvpn smart
wgrest exit unlink
```

On Free, choosing the place may use one of the day's connections, so the shell wants `--yes`:
`wgrest exit forestvpn smart --yes`.
With ForestVPN's engine 0.38 or newer, a place that ForestVPN refuses mostly leaves the exit where it
was, the page says so, and wgrest tries it again later; on Free your `--yes` is good for that one try.

Anyone who takes over your server can act for your ForestVPN account while it is linked.

## This server as an exit in the ForestVPN app

The ForestVPN apps on your account can use your server and leave from its own address. This helps
where the WireGuard app cannot get through: WireGuard is blocked, or no port is open. A network
that drops all UDP and DNS lets nothing through.

It needs x86_64 or arm64, on Linux or in Docker, and a free account is enough. It is not available
on OpenWrt.

1. Link the server to your account (above). Then in the page: Exits, ForestVPN app, Turn on. Or
   `wgrest exit apps on`. On a Free account without a ForestVPN exit this uses one of today's
   5 connections of the server, and the shell wants `--yes`.
2. Put your phone on the same account in the ForestVPN app.
3. In the app open Devices and turn on "Device network".
4. Open Locations and tap your server under "Yours".

These devices do not appear in wgrest. You pause, remove and share them in the app. They cannot open
the dashboard, SSH or anything else on the server itself, nor your WireGuard devices. Your own
devices do reach the network of the server's main network card, for example your home network. You
can share the server with up to 5 people in the app. The app connects directly when it can; in our
tests that was only inside one local network. Between two networks the traffic went through
ForestVPN's relay, which is slower: in one test over the relay, on a free account, we measured about
4 Mbit/s. The relay is faster on Premium. Traffic over the relay can count toward your plan's
allowance for the backup route.

Turn it off with `wgrest exit apps off`. A device that uses the server then has no internet until you
pick another location in the app. Your WireGuard devices are not affected. While it is
changed, devices on the ForestVPN exit have no internet for about 15 seconds.

The same app does two things that wgrest does not. With
[Device network](https://fvpn.net/features/devices/?utm_source=wgrest) your phones, computers and
routers reach each other by name, with no server of your own. With
[Use as an exit](https://fvpn.net/features/use-as-exit/?utm_source=wgrest) a Mac, a Windows PC, a
Linux computer or an Android device at home lends its internet to your other devices. Both are on
every plan, the free one included. wgrest neither sees nor manages them.

## fvpnq between Linux machines

fvpnq is an engine that takes the place of the kernel's WireGuard for one network. It speaks the
WireGuard protocol, so the WireGuard app keeps working on that network, without the extras below.
They work between two Linux machines that both run it:

- **More data for less processor time.** One stream between the two machines moved about twice as
  much as with WireGuard in the kernel. For the same amount of data it needed less than half the
  processor time.

  | Processors | fvpnq | WireGuard in the kernel |
  |---|---|---|
  | 2 | 9.0 Gbit/s | 4.9 Gbit/s |
  | 4 | 9.2 Gbit/s | 4.0 Gbit/s |

  ForestVPN's own test, December 2026: version 0.35.0 with its default settings at both ends, two
  Linux virtual machines on one computer, one TCP stream, median of 10 runs, without the post-quantum
  key. With 2 processors the runs of fvpnq lay between 8.7 and 9.3 Gbit/s and those of WireGuard
  between 4.3 and 5.5; with 4 processors between 5.7 and 9.8, and between 3.9 and 4.8. For one GB
  fvpnq needed 2.0 s of processor time, both ends together, and WireGuard 5.2 s with 2 processors
  and 8.6 s with 4. Version 0.33.0 moved 7.4 Gbit/s. Between two real servers the line is often the
  limit, not the engine.
- **A post-quantum key** protects against somebody who stores the traffic today to decrypt it later.
- **Obfuscation** changes how the traffic looks. It is not proven that it passes any given national
  filter.

It needs about 5.5 MB of memory. Changing a live device on such a network can stop that device for about
16 seconds.

In the page: Settings, Engines, download and verify; then Settings, Networks, choose the engine. In
the shell: `wgrest network set wg0 --engine fvpnq`, and `--engine wireguard` to go back.

A newer version of the program: Settings, Engines, Update, download and verify. The exit through
ForestVPN runs on the same program, so this updates both. Devices that use it can be offline for about
16 seconds, and wgrest goes back to the old version if the new one does not run.

The program's facts, what it contacts and its licence are shown before the download. Privacy:
[what ForestVPN then knows](privacy.md#with-forestvpn-turned-on).
