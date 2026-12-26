# Privacy

After this page you know what your server stores and for how long. `wgrest about-data` prints the
same.

| What | Where | How long |
|---|---|---|
| Server private key, devices' public keys, shared keys, tunnel addresses, access, DNS | disk, root only | until removed |
| Device name, person, note, end date | disk, root only | until removed; all but the name optional |
| Admin names, password hashes, two-step secrets, token hashes | disk, root only | until removed |
| Change log: time, admin, action, device id | disk, root only | 90 days, at most 1,000 lines |
| Open setup links: hash of the link, device, end time | disk, root only | until used or 24 h |
| Exit files; the ForestVPN identity while it is used | disk, root only | until removed |
| How many app devices use the server now | memory | now |
| Traffic history, last-seen times, current source addresses | memory | 24 h or until restart; a source address only while connected |

The addresses that logged in to the dashboard, and those that typed a wrong password, are held in
memory only, to make a guesser wait.

Never written to disk or logged: private keys of devices, source addresses, sites visited, DNS questions
(wgrest runs no resolver), addresses of people who open the dashboard, anything about who reads a
setup link, names or addresses of app devices.

A seized disk shows that this was a VPN server, the names you typed, public keys, end dates, 90 days
of admin actions and the server's key. A linked ForestVPN identity on it gives use of that account.
It does not show who connected, from where, when, or what they opened. A machine taken while running
also shows current source addresses and today's traffic totals. The hosting company can watch the
server's traffic.

A backup holds names, keys, admins and exit files. Removing a device leaves it in older backups.

## What leaves the server

wgrest sends nothing to its authors. It makes requests only when something you did needs them: a
name lookup and probes for an exit, the DNS question of the check, a Let's Encrypt certificate, a
download you clicked, and `wgrest upgrade`. The security update notice asks GitHub once a day and is
off until you switch it on. New devices get a public DNS resolver that the page names and you can
change.

## With ForestVPN turned on

Whoever runs an exit sees your server's address and where the traffic goes. With "This server from
the ForestVPN app" on, ForestVPN knows that the server is on your account, its address, its host name
and which devices of the account are online. When you press Download and verify, its download server
sees your server's address; where that one is blocked, its copy at Amazon or GitHub does.
ForestVPN's own privacy policy covers its service.
