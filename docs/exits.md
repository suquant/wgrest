# Exits

After this page you can choose where each device's internet traffic leaves.

| Exit | What it is |
|---|---|
| Direct | From the server's own address. Always there and the default. |
| A WireGuard file | From another provider. You add its file. |
| ForestVPN | Optional. See [wgrest and ForestVPN](forestvpn.md). |

Whoever runs an exit other than Direct sees your server's address and where the traffic goes.
Traffic through such an exit uses your server's line twice.

## Add a provider's file

In the page: Exits, Add WireGuard file, then pick the devices. In the shell:

```sh
wgrest exit add provider ./provider.conf
wgrest exit
```

The file needs `AllowedIPs = 0.0.0.0/0`. Its `PostUp` and similar lines are left out and never run.
Then choose the exit on a device's page, or with `--exit` when you add one.

## When an exit stops

You choose per exit:

- **Block** (preselected): its devices have no internet until the exit is back. Nothing leaks to
  your server's address. Your LAN and the dashboard still work.
- **Use this server's address**: internet goes on from your server. Anybody who can cut the exit's
  line can cause this. In the shell: `wgrest exit add ... --direct`.

wgrest asks each exit in use every 15 seconds with one DNS question, and calls it down after three
misses. An idle server sends nothing.

## Limits

- With IPv6 switched off on the server, devices use IPv4 only. Their own IPv6 does not go beside
  the VPN: the file sends it into the tunnel, where it ends.
- Through an exit without IPv6, a device's IPv6 has no way out and apps use IPv4.
- On OpenWrt, exits from a provider's file are not available in 3.0. A ForestVPN exit is not
  available there either.
- A hosting company can switch exits off; the page then says "Turned off by your provider".
