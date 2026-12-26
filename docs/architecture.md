# Architecture

After this page you can find your way in the code and you know why the hard parts are built as they
are. It is written for people who know Linux networking.

```mermaid
flowchart LR
  phone[WireGuard app] -- UDP 51820 --> engine
  browser[Browser or script] -- HTTPS --> web
  shell[root shell] -- keeper.sock --> keep
  subgraph server[Your server]
    web["wgrest web<br>no rights"] <-- socketpair, JSON lines --> keep["wgrest keep<br>root, the keeper"]
    keep -- netlink, nft --> engine["kernel WireGuard<br>or fvpnq"]
    keep -- reads and writes --> files[("/etc/wireguard<br>/etc/wgrest")]
    engine --> exits["Direct, a provider's file,<br>or ForestVPN"]
  end
```

`fvpnq` is a second, optional engine for links between Linux machines. ForestVPN makes it.

No wgrest process carries a packet. Tunnels live in the kernel or in a service of their own, so
every wgrest process may die.

## Crates

| Crate | Holds |
|---|---|
| `wgrest-core` | pure code: the file editor, changes, the network plan, what a device's state is. No I/O, no clock. |
| `wgrest-host` | the keeper: netlink, the stores, repair, exits, upgrade. The only crate with `unsafe`. |
| `wgrest-web` | HTTP, TLS, the page. It depends on core only, so it cannot touch the kernel or a file. |
| `wgrest` | the binary and its verbs. |

The page is in `ui/`, the API description in `api/openapi.json`.

## Files are the only state

There is no database. A network is `/etc/wireguard/<name>.conf`; on OpenWrt it is UCI. wgrest's
own settings of a device are comment lines that `wg-quick` and `wg` ignore. A paused device's block
is commented out, so no tool can let it back in.

Why: the file already is the truth of WireGuard. A second store drifts from it, and a person can
read and repair a file. The price is a careful editor: it changes lines and never prints a file from
memory, so an untouched file keeps its bytes. A save writes new files and syncs them, then a copy of
the whole new state, then renames. After a power cut all files are old or all are new. An edit made
outside is shown and applied only when you say so, so a half-saved edit cuts nobody.

## One routine makes the machine match the state

Boot, a click, a repair and an undo all run the same routine: compute the plan from the state, read
the machine, send the difference, read it again. It adds the nft guard first and turns forwarding on
last, so a run that stops half way blocks traffic and passes none. It runs at start, on a change, on
a kernel event and every 30 seconds. There is no second path to get wrong.

Both engines, kernel and fvpnq, take whole devices through the same difference. `replace_peers` is
never sent and `setconf` never called, because both cut everybody.

## Two locks on an exit

A device on an exit is held twice:

1. its routing table has an `unreachable` default behind the exit's route;
2. the nft chain drops its packets when they would leave by any other interface.

What an exit answers is held twice too, for the moment when the device's network is gone: by the
chain, and by a rule that drops it before the server's default route.

Losing one of them blocks or changes nothing. Losing both at the same moment leaks until the kernel
event is handled, about 300 ms. That is the known limit. No packet marks are used, so they cannot
clash with other tools, and the server's own traffic never changes its way.

## Confirm or undo

A change that can cut off the person who asks is applied and **not saved**. They have 60 seconds to
confirm it on a new connection, which proves the way in still works. Without that, the saved state
is applied again. A crash or a power cut in between ends the same way, with no undo record to lose.

## Why a second engine is allowed at all

`fv` is optional, behind the same seam as the kernel, fetched on a click and checked against a
signature. wgrest talks to it over local sockets. It never takes part in a login, and wgrest is
complete without it.
