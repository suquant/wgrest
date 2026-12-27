# Security

After this page you know what protects the dashboard, what an attacker could do and what wgrest
does not cover. To report a problem, see [SECURITY.md](../SECURITY.md).

## Two processes and a wall

| Process | Runs as | Does |
|---|---|---|
| `wgrest keep`, the keeper | root | holds the settings, checks logins, sets up the network. It parses no HTTP or TLS. |
| `wgrest web` | user `wgrest`, no capabilities, locked into one folder | HTTP, TLS, the page. It cannot read the settings or start a program. |

They talk over one socket that only they have. No message carries a command, a path or firewall
text, and the keeper checks the login of every message.

## Login

- No page works without a login and no default password exists. The first login is a one-use link
  made on the server's command line, or a password that you give the server or the container
  yourself and that has to be replaced at once.
- Passwords have at least 12 characters and are stored as PBKDF2-HMAC-SHA-256 with 600,000 rounds.
  Two-step codes are optional.
- After 5 wrong tries from one address it has to wait. The wait starts at 1 second and doubles with
  each further wrong try, up to 5 minutes. Wrong two-step codes also count for the admin, whatever
  address they come from; only the VPN and addresses that have logged in before do not wait for that.
- Tokens are shown once and stored hashed.
- "Reachable from: Only through the VPN" stops the page answering anybody else.
- Before login no answer names the product or its version.

## A proxy

`Proxy = NAME FROM` believes `X-Forwarded-For` from `FROM` alone, and of it only the
last entry, which the proxy added. Whoever can connect from `FROM` can claim any address: to get
past the wait after wrong passwords, or to pass for a device of the VPN. With the range of a whole
Docker network that is every container in it, and whatever comes through Docker's own gateway
address. So name the proxy's own address, or do not publish the page's port.

## An attacker who owns the web process

| Can | Cannot |
|---|---|
| Read what passes: names, states, addresses of connected devices, passwords typed while there | Read a settings file, or anything before an admin logs in |
| With an admin's session: add, pause and remove devices, change exits | Become root or start a program |
| After an admin types a password: all that admin can, a backup with the attacker's own passphrase included, and so every key, until the password changes | Put a command into a file, or install an engine that ForestVPN did not sign |
| Keep a device, admin or token they added; each is in the change log | Erase the change log |
| Use the certificate's key, show a false page, stop the page | Stop a tunnel, the repair or the undo clock |

## What is not covered

- Somebody with root on the server, or the company that hosts it. They can read the keys and watch
  the traffic.
- Somebody who holds the disk: it shows that this was a VPN server, the names you typed and the
  server's key. See [privacy](privacy.md).
- ForestVPN's programs, when you install them, run as root with two capabilities. In a container and
  on OpenWrt their sandbox does not exist.
- A proxy in front of wgrest on the same machine: any local program can then claim another address.
- Plain HTTP on OpenWrt: somebody in your LAN can read the login. Use it through the VPN if that
  matters to you.
- One server does not hide who you are.

## Releases

The list of a release is signed with Ed25519. The key is held by a person and never by the build
service. Two builds of one commit give the same bytes, and the recipe is
[public](release.md#building-the-same-bytes-yourself). The installer and `wgrest upgrade` check the
signature.
