# The one environment a release is built in, so that two people get the same bytes. Every
# download is pinned by its SHA-256, the base image by its digest.
FROM rust@sha256:75d26c23c24cc6ea1cdabf0714a6bff8fd7bf3248716043fd7ae86dac7f41b94

ENV RUSTUP_TOOLCHAIN=1.100.0 WGREST_NIGHTLY=nightly-2026-09-02 NEXT_TELEMETRY_DISABLED=1

RUN set -eu; cd /tmp; \
    fetch() { curl -fsSL --proto '=https' -o "$1" "$2"; echo "$3  $1" | sha256sum -c -; }; \
    fetch zig.tar.xz https://ziglang.org/download/0.14.1/zig-x86_64-linux-0.14.1.tar.xz \
        24aeeec8af16c381934a6cd7d95c807a8cb2cf7df9fa40d359aa884195c4716c; \
    mkdir /opt/zig && tar -xf zig.tar.xz -C /opt/zig --strip-components=1; \
    fetch node.tar.xz https://nodejs.org/dist/v22.24.0/node-v22.24.0-linux-x64.tar.xz \
        d97f6cf3dcda8aac8401ffc168b0e6b6debb387a10816752e40e4bc88de33fa2; \
    tar -xf node.tar.xz -C /usr/local --strip-components=1; \
    rm zig.tar.xz node.tar.xz

# rustup checks each part against the list of its toolchain. That of 1.100.0 is in the base image;
# the one it fetched for the nightly is checked here.
RUN set -eu; \
    rustup target add --toolchain 1.100.0 x86_64-unknown-linux-musl i686-unknown-linux-musl \
        aarch64-unknown-linux-musl armv7-unknown-linux-musleabihf arm-unknown-linux-musleabi \
        riscv64gc-unknown-linux-musl; \
    rustup component add --toolchain 1.100.0 rust-src; \
    rustup toolchain install nightly-2026-09-02 --profile minimal --no-self-update -c rust-src -c llvm-tools-preview; \
    list=$(rustc +nightly-2026-09-02 --print sysroot)/lib/rustlib/multirust-channel-manifest.toml; \
    echo "7b47c5ac6dd66587012b7ef0f8cfb06a41a5cfb74b9ec8bd668a0aa3a0b42b09  $list" | sha256sum -c -

ENV PATH=/opt/zig:$PATH
