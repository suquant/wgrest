# Benchmarks

wgrest beside four other WireGuard panels, on one machine. To repeat every figure, on a Linux
machine of your own with cgroup v2, Docker, curl, the WireGuard module and the network:

    sudo tests/lab/bench.sh

It runs for a little under two hours and removes the containers and images that it made. What follows is
its output, word for word.

## Results

- Date: 2026-12-26
- Machine: QEMU Virtual CPU version 2.5+, 2 processors, 3.8 GiB of memory, 0 kB of swap, virtualisation: kvm
- System: Ubuntu 26.04.1 LTS, Linux 7.0.0-43-generic, Docker 29.1.3, cgroup v2
- Settings: 3 runs of each, 10 devices, 300 s at rest, default settings of each program. A cell is the median; in brackets the lowest and the highest run, where they differ.

| Program | Version | Image measured |
|---|---|---|
| wgrest | wgrest 3.0.0, built from this tree; program sha256 `202ccf53ffafbccb940c9d975b6e4aafd038e009bd8734d3208f01ea8ba18e7b` | packaging/image/Dockerfile |
| wg-easy | v15.5.0 | `ghcr.io/wg-easy/wg-easy@sha256:709d053b19ecf1deca376e62f6f71c660f2147ed9cdf3175c77177265f0cd291` |
| WGDashboard | v4.3.5 | `ghcr.io/wgdashboard/wgdashboard@sha256:b51438f333b21efbcf1d1035e83115eb177a41fc0519ddc922e8ef0f5e377db2` |
| wg-portal | v2.4.0 | `wgportal/wg-portal@sha256:f1836de7cd7ff9e3223cc3d4269245e084bd516578b116904a82bbc84ac6482e` |
| wireguard-ui | v0.6.2 | `ngoduykhanh/wireguard-ui@sha256:3721b5602b0eb12cfa43d9f89c3d9250a8386528e95a6caaea6697b60573305f` |
| beside wireguard-ui | linuxserver/wireguard | `linuxserver/wireguard@sha256:48a0c390f3513b3e429557adf99f30b742a9ac65a352521157ff799608ba379f` |

| | wgrest | wg-easy | WGDashboard | wg-portal | wireguard-ui |
|---|---|---|---|---|---|
| Image, compressed | 9.8 MB | 82.8 MB | 85.6 MB | 27.1 MB | 17.3 MB, plus 40.7 MB beside it |
| Program download, compressed | 2.6 MB | none released | none released | 17.3 MB | 10.6 MB |
| Memory at rest, 10 devices | 1.7 MB (1.5 to 1.7) | 54.3 MB (54.3 to 54.9) | 120.7 MB (120.7 to 120.9) | 11.5 MB (11.0 to 11.5) | 10.0 MB (9.8 to 10.3); 7.7 MB (7.5 to 7.9) without the container beside it |
| of it, anonymous memory of the processes | 0.5 MB | 51.7 MB (51.7 to 52.2) | 119.0 MB (118.9 to 119.0) | 10.8 MB (10.3 to 10.8) | 7.9 MB (7.9 to 8.2) |
| Processor time at rest, in 300 s | 0.09 s | 0.17 s (0.17 to 0.18) | 0.42 s (0.42 to 0.49) | 0.14 s (0.10 to 0.17) | 0.00 s |
| From start to the first answer at `/` | 0.8 s (0.6 to 0.8) | 2.0 s | 3.3 s (3.1 to 3.3) | 1.0 s (1.0 to 1.3) | 4.0 s (3.8 to 4.1) |
| First page, bytes | 136.0 kB | 3078.0 kB | 926.7 kB | 2954.3 kB | 1094.4 kB |
| First page, requests | 13 | 53 | 25 | 14 | 14 |
| What else runs beside it | no database: WireGuard's own files; HTTPS without a proxy | SQLite file inside; for HTTPS its guide puts a reverse proxy in front | SQLite file inside; no other service | SQLite file inside; no other service | files inside; a second container (linuxserver/wireguard), whose network it shares |

Only wgrest:

| | |
|---|---|
| 1,000 devices from nothing | 0.16 s (0.16 to 0.17); processor time 0.12 s |
| One more device beside 1,000 | 176 ms (159 to 199) from the request to the answer |
| A run that changes nothing | 0.07 s (0.06 to 0.07); processor time 0.06 s |
| Memory of the keeper and of web, apart | keeper 2.1 MB, of it anonymous 0.2 MB; web 2.8 MB, of it anonymous 0.3 MB |

How each figure is taken:

- Image: the sum of the compressed layers of its linux/amd64 manifest in a registry; wgrest's from a
  registry that the script runs. Program download: wgrest's archive as a release packs it; wg-portal's
  release binary after gzip -9; wireguard-ui's release archive.
- Installed as containers, each by its compose file at its release tag (wg-portal: the one its Docker
  page gives for interfaces inside the container), with the image pinned; wgrest by
  packaging/image/compose.yaml with the image built here. wgrest is set up as its install page says:
  `wgrest init` with WGREST_ADDRESS=panel.test, the name its page is opened by, and the first admin
  by the link of `wgrest setup-link`. It makes no private keys: each device is added with a public
  key made outside, while the others make the keys themselves. wg-easy's setup is answered
  by its INIT_ variables; WGDashboard keeps its default login and wg0 is switched on; wg-portal gets
  an admin password of its own, which its API demands, an API token and, as its documentation asks,
  as external_url the address it is opened by (a name: with an IP address it does not start);
  wireguard-ui keeps its default login. The devices are added through each program's own API and counted on the kernel's
  tunnel.
- Memory: cgroup v2, all containers of a program together: memory.current less the page cache of
  files (file less shmem in memory.stat) and less slab_reclaimable, the kernel's cache of names and
  inodes. What is left is what the kernel charges to the processes and cannot simply give back, its
  own memory for them included (stacks, page tables, sockets, slab). Docker's own processes are
  counted for nobody. A program's own code, mapped from its file, is page cache and so in no
  program's figure. 1 MB is 1,000,000 bytes.
- Processor time: usage_usec of cpu.stat over the same time at rest, with no request from outside.
  A health check that an image brings runs as shipped and is counted, in memory too (wg-easy:
  `wg show` each minute; WGDashboard: `pgrep` each 30 s).
- Start: from `docker compose up -d`, the image on the machine and no data yet, to the first 200
  from `/` (redirects followed), asked every 50 ms. wgrest serves HTTPS as it ships and is asked at
  127.0.0.1, with the certificate that it makes in that time not checked; the others serve plain HTTP.
- First page: headless Chrome, its cache off, in a network of its own, opens `/` at the published
  port by the name panel.test and waits for 3 s of silence. Bytes are those of HTTP on the wire,
  headers and bodies; what a page loads from other hosts is in, and a request that fails makes the
  run a failure. wgrest's page comes over HTTPS (HTTP/1.1, its files gzipped), the browser going on
  past the warning about its certificate; the others over plain HTTP. The bytes of TLS itself are
  not in any figure, so wgrest's handshake costs more than its row shows.
- Memory of the keeper and of web: Pss and Anonymous of /proc/PID/smaps_rollup at the end of the
  rest. Pss holds the pages of the program file too, which the memory row leaves out as page cache,
  and nothing of the kernel's own memory: the two do not add up to that row.
- 1,000 devices: a second, new wgrest, with a range of /20 (the default /24 holds 253), the
  devices added through its API one after another. One more: five times, a device added and
  removed again, each time after 5 s of quiet, timed by curl from the request on an open TLS connection to the whole answer, on
  the same machine (no network in between). From nothing: `wgrest up` in a new network of the
  container, which has no interface yet, with the 1,000 devices in its files; a run that changes
  nothing: `wgrest up` once more right after. Both include starting the program and reading the
  files, which the running keeper does not do again every 30 s. Time on the clock in steps of
  0.01 s; processor time is that of the container's cgroup, the shell that times it included.
- wgrest is built here from this tree, with the flags its release uses for x86_64.

Throughput is not compared and nothing is said about it. Here every one of these panels sets up
the WireGuard of the Linux kernel; the rules that each adds around the tunnel are not measured.

wireguard-ui: on its first start it refused every session (each request after the login went back
to the login page), so its two containers were taken down and up once before the devices
were added. Memory and processor time are from after that.
