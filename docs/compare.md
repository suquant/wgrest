# wgrest beside four other panels

After this page you know what each of five WireGuard panels has and has not.

Read on 25 December 2026. ✓ means yes. – means that we did not find it in the documentation or source of
that version; it may exist.

| | wgrest 3.0 | wg-easy 15.5.0 | WGDashboard 4.3.5 | wg-portal 2.4.0 | wireguard-ui 0.6.2 |
|---|---|---|---|---|---|
| Release compared | **3.0, new** | 24 October 2026 | 20 December 2026 | 20 December 2026 | 7 January 2024 |
| OpenWrt package | **✓** | – | – | – | – |
| Exit for each device, blocked when it stops | **✓ on Linux** | – | – | – | – |
| Settings live in | **WireGuard files, UCI on OpenWrt** | SQLite | WireGuard files and a database | a database | JSON files |
| REST API | **✓ with an OpenAPI file** | ✓ "not yet stable" | ✓ | ✓ | only for its own page |
| Single sign-on (OpenID Connect) | **no** | ✓ | ✓ | ✓ | – |
| Data limit for each device | **no** | – | ✓ | – | – |
| Traffic history | **the last 24 hours** | charts | charts | live figures | – |
| Sends the settings by email | **no** | – | ✓ | ✓ | ✓ |
| Works where WireGuard is blocked | **with the ForestVPN&nbsp;app&nbsp;¹** | AmneziaWG, experimental | AmneziaWG | – | – |
| Languages of the page | **English** | 26 languages | 26 languages | 13 languages | English |
| Reached with no open port | **with the ForestVPN&nbsp;app&nbsp;¹** | – | – | – | – |
| First password | **you choose it** | you choose it | `admin`, then you change it | `wgportal-default` until you set one | `admin` until you set one |
| Two-step codes | **✓** | ✓ | ✓ | – | – |
| LDAP, passkeys | **no** | – | – | ✓ both | – |
| People log in and see their own devices | **no** | – | ✓ | ✓ | – |
| Prometheus metrics | **✓** | ✓ | – | ✓ | – |
| Webhooks | **no** | – | ✓ | ✓ | – |
| Firewall rules for each device | **no** | ✓ | – | –, its README calls firewall rules out of scope | – |
| Exits in other countries, ready to turn on | **ForestVPN ¹** | – | – | – | – |
| Post-quantum key | **between Linux machines, with fvpnq ¹** | – | – | – | – |
| Obfuscation between Linux machines | **with fvpnq ¹** | AmneziaWG, experimental | AmneziaWG | – | – |
| Other systems it manages | **no** | – | – | MikroTik, pfSense | – |
| Program file to download | **✓** | none released | none released | ✓ | ✓ |

¹ Made by ForestVPN, optional. For "Works where WireGuard is blocked" and "Reached with no open port" the phone
uses the ForestVPN app in place of the WireGuard app, the server is on x86_64 or arm64 and a free account is
needed. A network that drops all UDP and DNS lets nothing through, and no country's filter was tested.
[More](forestvpn.md#this-server-as-an-exit-in-the-forestvpn-app)

Sizes, memory and times are measured: [benchmarks](benchmarks.md).
