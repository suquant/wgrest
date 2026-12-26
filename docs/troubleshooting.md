# Troubleshooting

After this page you can find the step that is broken and fix it.

Run the check in the page (Check, Run check) or in the shell:

```sh
wgrest check
wgrest check "Blue phone"
wgrest check --bundle
```

It follows the traffic step by step and names the first broken one. `--bundle` prints a report
without keys, names or addresses, to add to an issue. The check cannot see your provider's firewall
or a phone's own line.

## device

"Nothing from Blue phone yet" (with your device's name): check the switch in the WireGuard app and that the phone has internet.
"This key cannot be used": replace the device and scan the new code.

## engine

"This server has no WireGuard module." Install the module or ask your provider. In a container the
host has to load it. "The network's program does not run": start the network again.

## port

"Another program uses UDP": stop it, or give the network another port. "No packet has reached this
server's port" almost always means the provider's firewall: open UDP 51820 in its panel. At home,
forward UDP 51820 on your router. If your provider gives you no public address at all, or the port
cannot be opened, the WireGuard app cannot reach you. The ForestVPN app can, with a
free account: [this server in the ForestVPN app](forestvpn.md#this-server-as-an-exit-in-the-forestvpn-app).

## forwarding

"This server does not pass traffic on." Run the fix the check offers. In a container, set
`net.ipv4.ip_forward=1` for it as the compose file does.

## other firewalls

"... drops the traffic." Docker, ufw or firewalld refuses what wgrest allows. Let the check fix it:
wgrest then adds its tagged rules with that tool. Under firewalld a second network card that is in
no zone is not reached: add it to the zone of the uplink. Another firewall that drops forwarding is named,
and you add the rule yourself.

## nat

"The rule that shares this server's address is missing." wgrest puts it back by itself. "Another
program keeps removing what wgrest sets up" means a second tool rewrites the firewall; stop that.

## address clash

Two networks, or a network and your LAN, use the same addresses. Change the range of one.

## exit

"The exit does not answer": its devices have no internet until it does, unless you chose this
server's address. "ForestVPN Free is used up until ...": use Direct, another exit, or wait.

## dns

"The DNS server does not answer." Choose another DNS in Settings, or on the device.

## large packets

"Large packets get lost on the way." Lower the MTU of the network with
`wgrest network set wg0 --mtu 1280`, then give devices their new file.

## clock

"The server's clock cannot be trusted, so no device is ended." Turn time sync on.

## apps

Shown while ForestVPN apps may use this server. It never says anything about WireGuard devices. See
[wgrest and ForestVPN](forestvpn.md).

## The page itself

- "This change undoes itself": confirm it, or wait and the old setting is back. After a port came
  back, a device that was connected may need its VPN switched off and on.
- "This page has lost the server": devices stay connected without the page. See
  `journalctl -u wgrest`.
- "This network was changed outside wgrest": run `wgrest apply` to see the difference.
- Lost password: `wgrest setup-link`, or `wgrest setup-link --admin rosa`.
- The browser warns about the certificate: compare the fingerprint that `wgrest setup-link` prints.
