# Backup

After this page you can save one file and move your VPN to another server with it.

## Save

In the page: Settings, Backup. In the shell:

```sh
wgrest backup --out /root/wgrest-backup.json
```

It asks for a passphrase of at least 12 characters. Without it nobody can open the file, you
included. The file is made with mode 0600 and nothing is overwritten. `--plain` writes it without
encryption; then it holds your keys in clear text.

It holds networks, devices, keys of the server, admins and exit files. It does not hold the
ForestVPN identity, traffic history, or the private keys of your devices, which the server never
had.

## Restore

On the new server, install wgrest, then either use Settings, Backup in the page, or:

```sh
wgrest restore /root/wgrest-backup.json
```

Devices connect again with no new code once their address points to the new server. If your devices
dial a bare IP address, each needs that one line changed in the WireGuard app. Link ForestVPN again.

A restore in the page leaves out `PostUp` and similar commands that are not already on this server,
and names them, so a false backup cannot run a command as root. `wgrest restore` in the shell keeps
them in the files. wgrest itself never runs them. A restore in the page undoes itself after 60 seconds unless confirmed; in the
shell `--yes` keeps it at once. On OpenWrt the page takes backups only over the VPN or on the router.

Setup links and first-login links that were open when the backup was made do not open again after a
restore, unless this server still holds them open: each works once. Make new ones. Admins and
tokens come back as they were in the backup, also those you have removed since.

A backup from a Linux server restores on OpenWrt and back. Comments that were not wgrest's are lost
on that way.
