# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed

- The container image no longer holds GNU tar: the one of its base does the same work, and the scan's last open findings were in that package.

### Fixed

- A choice of place that ForestVPN refuses is no longer lost without a word: the exit stays where it was, the page and `wgrest exit list` say so, and the place is asked for again when the refusal can be over. On Free your word is good for that one later try.
- On a machine whose kernel has no IPv6, new codes no longer give a device an IPv6 address that the server does not have, and Settings says that there is no IPv6 instead of "On". `wgrest check` says when the page is set to listen on an IPv6 address only.
- A new code whose ranges hold IPv6, with Custom access or with a site's LAN, always has an IPv6 address, one that leads nowhere when the server has none to give. Without it some systems left the range out, and the device's own IPv6 went beside the VPN.
- When the disk was full, installing ForestVPN's engine mostly said that the file is not the one ForestVPN signed. It says that the disk is full.
- An engine that ended at its start was started again and again past the pause of its service manager, also after its exit or network was removed. It is left to that pause now and is stopped with what used it. The pause grows to a minute with systemd 254 or newer and in a container. An exit whose engine is down is not shown as open.

## [3.1.1] - 2026-12-28

### Added

- Add device says when the server's address works only in its own network, such as at home, and leads to the setting. The first login gives the server its address, and at home that is often one like 192.168.1.2.

### Fixed

- On a machine whose kernel has no IPv6 (`ipv6.disable=1`), the page did not open with its usual settings; the VPN ran. A container there also needs the two `net.ipv6` lines taken out of the compose file.
- After a change that takes away the name in the page's address, the page also says that the server's IP address leads to it: at home a public name often does not.

## [3.1.0] - 2026-12-28

### Added

- The container takes a first password from `WGREST_PASSWORD`, for those who have no shell there. It works for 24 hours after a start, and until somebody has chosen a password of their own.
- A proxy in another container or on another machine: `WGREST_PROXY`, or Settings, Certificate. Its clients are told apart by their own addresses, and the page answers to its name.

### Changed

- A change that takes away the name in the page's address, such as another `Address`, is kept at the new name or at the server's IP address, no longer at the old name (409 `confirm_elsewhere`): a typing mistake in the new name could be kept, and the page was gone. With a token `?confirm=now` still keeps it at once.
- The last admin who has a password cannot be removed while the others are only invited.
- On an ARMv6 machine, such as a Raspberry Pi 1 or Zero, wgrest installs ForestVPN's engine of that kind. It asked for the ARMv7 one, which does not run there.

### Fixed

- The check no longer says that all is well with the firewalls when another one drops what comes in and wgrest has no network yet.
- Installing ForestVPN's engine again in the same version leaves no moment without an engine: a power cut just then left none.
- The page no longer goes on showing a download that is over when the server was very busy at its end.
- `wgrest upgrade` in the first minute after a release no longer says that the list is not signed: it takes every file from the version that the list names.
- A pairing code for the ForestVPN app is asked for again when ForestVPN could not be reached for a moment, and if it stays so, the page says that there is no answer.
- An entry for another kind of machine in ForestVPN's list of files, in a form that this version does not know, can no longer keep the engine from being installed.
- Settings, Engines gave figures for fvpnq that its default settings do not reach. It now says what version 0.35.0 does.

## [3.0.1] - 2026-12-27

### Fixed

- `wgrest network adopt` for a network that wgrest already looks after says so instead of failing; `apply` for one with no change outside says that too.
- The sentence for something that is not there no longer speaks of a device when it is a network, an exit, an admin or a token.
- A network's range can be made wider when its devices' addresses lay outside it, as after taking over a file with `Address = .../32`.
- On Debian 13 and other systems that give every program 2 MB pages, wgrest holds about 4 MB less memory.
- `wgrest setup-link` no longer offers `device add` while it cannot work, with no address for devices known or no network yet: it names `wgrest init` first.
- In a container, every command that wgrest tells you to run is the one typed on the host.
- `wgrest setup-link` offers `device add phone` only while there is no device yet, so never a name that is taken.
- A network whose IPv6 range has no room, such as a server address with `/128`, no longer gives a new device an IPv6 address outside it: the device gets none, as in a network without IPv6.
- The container image brings the fixes of its Alpine packages with each build.

## [3.0.0] - 2026-12-26

### BREAKING CHANGES

- Written anew in Rust. Not compatible with 1.x and 2.x.
- Removed: the `/v1/devices` API, the TOML `wgrest.conf`, the static token, CORS `*`, and the macOS and FreeBSD builds.
- New API under `/api/v1`. The table of old and new routes is in docs/from-2.x.md.

### Added

- Web UI for Linux servers, containers and OpenWrt routers, in the same binary.
- Settings live in the WireGuard files (UCI on OpenWrt). Existing files are taken over and keep their comments, those of PiVPN and wg-easy 14 too.
- Setup links, end dates, pause, replace, people, routers with a network behind them.
- Logins with optional two-step codes, tokens, HTTPS from the first start.
- A check that names the broken step, live state, Prometheus metrics, change log.
- Exit per device, with block when the exit stops: a provider's WireGuard file, or ForestVPN.
- The server can be used from the ForestVPN app, also behind a router with no open port. Optional, as is ForestVPN's faster engine fvpnq.
- Confirm or undo for changes that can cut you off, encrypted backup, upgrade with a way back, signed releases that anybody can build again byte for byte.
- One-line install on systemd, a container image, `wgrest uninstall` that leaves your WireGuard files working, rules for Docker, ufw and firewalld.

## [2.0.0] - 2026-02-06

### ⚠️ BREAKING CHANGES

- Complete API rewrite with new endpoint structure
- All JSON responses now use `snake_case` notation (was `CamelCase`)
- Service now requires root privileges for `wg-quick up/down` operations
- Removed legacy OpenAPI-generator models

### Added

- **Clean Architecture**: Domain-driven design with separate layers (domain/usecase/infrastructure/interface)
- **Fiber v2**: Migrated from Echo v4 to Fiber v2 web framework
- **Device Discovery**: `GET /devices/` now returns both running interfaces AND config-only devices
- **Running Status**: New `running` field on Device entity indicates if interface is up
- **Multi-Directory Config Search**: Searches `/etc/wireguard`, `/usr/local/etc/wireguard`, `/opt/homebrew/etc/wireguard`
- **Config Write-Back**: Saves configs back to the directory where they were found
- **macOS Support**: Automatic `utun*` interface name resolution via `/var/run/wireguard/*.name`
- **Swagger UI**: Integrated documentation at `/swagger/`
- **Config Dump Service**: Periodic background service saves running state to disk
- **Platform Defaults**: Platform-aware default configuration directories (Linux/macOS/FreeBSD)
- **GitHub Actions CI**: Multi-platform builds, automated packaging, and releases

### Changed

- **Authentication**: Bearer token middleware with configurable token
- **JSON Format**: All responses use `snake_case` (e.g., `public_key`, `allowed_ips`)
- **OpenAPI**: Clean model names (`Device`, `Peer`, `Error`) instead of `entity.*` prefixes
- **Packaging**: Service runs as root (required for wg-quick operations)
- **wg-quick Commands**: 30-second timeout prevents hanging on sudo password prompts

### Removed

- Legacy Echo v4 handlers (`handlers/`)
- OpenAPI-generator models (`models/`)
- Legacy storage layer (`storage/`)
- Legacy utility functions (`utils/`)
- Drone CI configuration (`.drone.yml`)

### Fixed

- Device listing now shows configs even when interface is not running
- macOS WireGuard integration with userspace `utun` interfaces
- Non-interactive wg-quick execution (no sudo password prompts)

## [1.x.x] - Previous

See git history for changes prior to the v2.0.0 rewrite.
