# Making a release

GitHub builds the files of a tag and compares two builds. It never holds a key. A person builds
the same files again, signs their list on their own machine and publishes.

## What a release holds

| File | What |
|---|---|
| `wgrest-<version>-linux-<machine>.tar.gz` | the program and its units, for x86_64, i686, aarch64, armv7, armv6, riscv64 |
| `install.sh` | the installer, with the two public keys filled in |
| `wgrest-sbom.cdx.json` | the parts list (CycloneDX) |
| the files of the OpenWrt feed | `Packages.gz`, `packages.adb` and the packages |
| `Packages.sig`, `wgrest-usign.pub`, `wgrest-usign-next.pub`, `wgrest-apk.pem` | added when you sign: the feed's signature for opkg and the public keys for routers |
| `release.json` | `seq`, version, and size and SHA-256 of every file above |
| `release.json.sig` | the Ed25519 signature over `release.json` |

`install.sh` and `wgrest upgrade` take a list only if one of the two keys signed it, and
`wgrest upgrade` takes none with a lower `seq` than its own.

## Once, before the first release: the three keys

On your own machine, with OpenSSL 3 (macOS ships LibreSSL, which cannot: `brew install openssl`):

    bash packaging/release/keys.sh ~/wgrest-keys

It makes the present key and the next one, which sign the list of a release, and a third for the
index of the feed that apk reads, which takes no Ed25519. Each asks for a passphrase of its own;
make them long. The private halves stay in that folder, which must lie outside every clone. The
public ones go to `packaging/release/`: commit `present.pub`, `next.pub` and `feed.pub`. A release
with a placeholder in one of them is refused.

Keep the private keys apart, offline, each with a copy. The next key is used only when the present
one is lost or given away.

## Each release

1. Set the version in `Cargo.toml`, run `cargo update --workspace` here and in `fuzz/` so that the
   lock files follow, write the entry in `CHANGELOG.md`, and commit. `seq` follows from the version.
2. Tag that commit `v<version>` and push the tag. Wait for the workflow `release` to pass.
3. On a Linux x86_64 machine with docker, in a clean clone of the tag:
   `bash packaging/release/build.sh dist`
4. Fetch what GitHub built and compare. Stop if a single byte differs.
   `gh run download <run id> -n release -D ci && diff -r ci dist`
5. Sign, on the machine that holds the keys, in a clone of the same tag with `dist` copied into
   it. It signs the feed first (`Packages.sig` for opkg with the release key, the index for apk
   with the feed key), lists the signed files in `release.json` and signs that. `openssl` asks for
   the passphrases, three times; a key itself is never an argument. The command says which of the
   two release keys it was.
   `cargo xtask release sign dist /path/to/wgrest-present.key /path/to/wgrest-feed.key`
   (It needs `gzip` and `openssl` 3; if `openssl` is another, name one:
   `OPENSSL=/path/to/openssl cargo xtask ...`.)
6. `cargo xtask release verify dist` reads the release as `wgrest` will.
7. Publish the files of `dist`, not its folder `bin`:
   `find dist -maxdepth 1 -type f -exec gh release create v<version> --draft --verify-tag {} +`
8. Download the draft and compare, so that nothing was changed or added on the way:
   `gh release download v<version> -D draft && diff -r -x bin dist draft`. Then publish the draft.
9. The container image, from the signed archives, once per platform: `amd64` with `x86_64`,
   `arm64` with `aarch64`, `arm/v7` with `armv7`. The image itself is not in the signed list.
   ```
   mkdir -p image/amd64 && cp packaging/image/* image/amd64/
   tar -xzf dist/wgrest-<version>-linux-x86_64.tar.gz -C image/amd64 --strip-components=1 wgrest-<version>-linux-x86_64/wgrest
   touch image/amd64/wgrest
   docker buildx build --no-cache --pull --platform linux/amd64 -t ghcr.io/suquant/wgrest:<version>-amd64 --push image/amd64
   docker run --rm --platform linux/amd64 --entrypoint sha256sum ghcr.io/suquant/wgrest:<version>-amd64 /usr/local/bin/wgrest
   sha256sum dist/bin/wgrest-linux-x86_64
   ```
   The last two lines must name the same hash. `touch` is needed: the programs of two builds have the
   same size and the same date, and then the builder takes the old one from its cache.
   Then give the three one name:
   `docker buildx imagetools create -t ghcr.io/suquant/wgrest:<version> -t ghcr.io/suquant/wgrest:3 ghcr.io/suquant/wgrest:<version>-amd64 ghcr.io/suquant/wgrest:<version>-arm64 ghcr.io/suquant/wgrest:<version>-armv7`
10. The feed for OpenWrt, from the published release: `gh workflow run demo.yml`. It lies on the page
    of the demo, because the downloader of OpenWrt 24.10 and older cannot read github.com: a header
    line of its answers is longer than the 4096 bytes the downloader has room for.

## When the present key is lost or given away

Sign with `wgrest-next.key` (step 5): every installed wgrest accepts it, and so does a router,
which has both public keys. In the same release move
`next.pub` to `present.pub` and commit the public half of a new key as `next.pub`. Routers need
the new `wgrest-usign-next.pub` before the next switch. A lost feed key is replaced by a new
`feed.pub`, and each router with apk has to fetch the new `wgrest-apk.pem` once.

## Building the same bytes yourself

`packaging/release/build.sh` is the whole recipe. It runs in the container of
`packaging/release/Dockerfile`: a base image pinned by digest, Rust 1.100.0, a dated nightly for
MIPS, zig 0.14.1 and Node 22, each download checked against its SHA-256. The standard library is
built with the program, from the sources of the same toolchain. The OpenWrt packages and their
lists are written by `packaging/openwrt/feed.sh` inside a container of its own, pinned by digest. The crates and the page's
packages are checked against `Cargo.lock` and `ui/package-lock.json`. To check a release without
building it: `cargo xtask release verify <folder with its files>`, in a clone of its tag.
