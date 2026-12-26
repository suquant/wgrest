# Devices

After this page you can add, change and remove devices, and take over files you already have.

A device is one phone, computer or router with its own key. Each has a name. A person, a note and
an end date are optional.

## Add one

In the page press Add device and type a name. Choose where the device is:

| Where | What happens |
|---|---|
| Next to me | The page shows a code. Scan it in the WireGuard app with the plus sign. |
| This is the device | Download the file and import it in the WireGuard app. |
| Somewhere else | You get a setup link. It opens once and ends after 24 hours. The person's own browser makes the key. |

In the shell of the server:

```sh
wgrest device add "Blue phone"
wgrest device add "Guest tablet" --link --ends 2027-01-31
```

The first prints a code for the terminal and the file. The code and the file hold the private key,
which the server does not keep, so they are shown once. Lost them? Replace the device.

## Change, stop, remove

| Do | Effect | Shell |
|---|---|---|
| Pause | It cannot connect, also after a restart. Settings stay. | `wgrest device pause "Blue phone"` |
| Resume | No new code needed. | `wgrest device resume "Blue phone"` |
| Replace | New key, same name and address. The old key stops at once. | `wgrest device replace "Blue phone"` |
| Remove | Deleted. Older backups still hold it. | `wgrest device remove "Blue phone"` |
| End date | It stops on that day and stays in the list as Ended. | `--ends` when adding, or in the page |

`wgrest device pause --person Rosa` acts on all devices of a person. Other devices stay connected.

## States

Online means a handshake in the last 3 minutes and an open way out. A sleeping phone shows "Last
seen". "Never connected", "Paused", "Ended" and "No internet" with its reason are the others. After
a reboot of the server, traffic history and last-seen times start again, because they are kept in
memory only.

## What a device sends through the VPN

- **Everything**: all its traffic.
- **Local network only**: it reaches your LAN and its internet stays outside.
- **Custom**: only the ranges you type.

This is what the device's own file says. It is no permission on the server, and devices can reach
each other. Changing it, or the address, means the device has to take a new file. Exit, DNS,
person, note and end date need no new file.

## A router with a network behind it

Tick "This is a router with a network behind it" and give its range. wgrest refuses a range that
clashes with one it knows. The page lists the lines you have to add on your routers. The server
cannot see behind that router.

## Files you already have

wgrest reads `/etc/wireguard/*.conf`. It shows a file it did not make and does not start or change
it until you press Look after this network, or run:

```sh
wgrest network adopt wg0
```

On a new install with such a file there is no network yet, and no device can be added until the file
is taken over or you add a network. A new device then goes into that file, on its port.

Names come from the comments, also those wg-easy 14 and PiVPN write. A device that PiVPN switched
off shows as paused and keeps its address. Your comments, order and unknown settings stay. `PostUp`
and similar lines are kept and never run: wgrest opens the port and gives your devices the internet
itself. If a line does something else, set that up outside wgrest.
If you edit a file by hand later, wgrest shows the difference; `wgrest apply wg0` takes it, and
`wgrest apply wg0 --undo` writes the accepted file back.
