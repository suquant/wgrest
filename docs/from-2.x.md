# Coming from 1.x or 2.x

After this page you can move a server from an older wgrest and change your scripts.

In 1.x and 2.x a "device" was a WireGuard interface. In 3.0 an interface is a **network** and a
**device** is one phone or computer. Devices have an id; you no longer address them by public key.

| 2.x route | 3.0 route |
|---|---|
| `GET /v1/devices/` | `GET /api/v1/state`, field `networks` |
| `POST /v1/devices/` | `POST /api/v1/networks` |
| `GET /v1/devices/{name}/` | `GET /api/v1/state`, field `networks` |
| `PATCH /v1/devices/{name}/` | `PATCH /api/v1/networks/{name}` |
| `DELETE /v1/devices/{name}/` | `DELETE /api/v1/networks/{name}` |
| `POST /v1/devices/{name}/up/` | `POST /api/v1/networks/{name}/start` |
| `POST /v1/devices/{name}/down/` | `POST /api/v1/networks/{name}/stop` |
| `GET /v1/devices/{name}/peers/` | `GET /api/v1/state`, field `devices`, and `GET /api/v1/live` |
| `POST /v1/devices/{name}/peers/` | `POST /api/v1/devices` |
| `GET /v1/devices/{name}/peers/{urlSafePubKey}/` | `GET /api/v1/state`, and `GET /api/v1/devices/{id}/file` |
| `PATCH /v1/devices/{name}/peers/{urlSafePubKey}/` | `PATCH /api/v1/devices/{id}` |
| `DELETE /v1/devices/{name}/peers/{urlSafePubKey}/` | `DELETE /api/v1/devices/{id}` |

The static token, the TOML `wgrest.conf`, open CORS and the macOS and FreeBSD builds are gone.

To stay on the old version, use [2.0.0-alpha.1](https://github.com/suquant/wgrest/releases/tag/v2.0.0-alpha.1)
or [1.0.0-alpha10.5](https://github.com/suquant/wgrest/releases/tag/1.0.0-alpha10.5). The old code
and its README are on the branch [`v2`](https://github.com/suquant/wgrest/tree/v2). Download links
with `latest` in them now point to 3.0.

To move a server, follow [Coming from an older wgrest](install.md#coming-from-an-older-wgrest).
