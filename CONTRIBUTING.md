# Contributing

## Report a problem

Open an issue with the version (`wgrest --version`), the system, what you did and what you saw. Add
the report of `wgrest check --bundle`; it holds no keys, names or addresses. A security problem goes
to [SECURITY.md](SECURITY.md), never to an issue.

## Build and test

You need the Rust version of `rust-toolchain.toml`, [just](https://github.com/casey/just),
cargo-deny and Node 22.

```sh
just check
bash tests/docs/run.sh
```

`just check` formats, lints, checks licences and file length, compares `api/openapi.json`, builds
and tests the page and runs the tests. The namespace tests need Linux with root and
`wireguard-tools`. Use a machine you can throw away, or `just lab check` with `WGREST_LAB` set to
such a host. `just check-all` also runs the fuzzing and browser tests. On a pull request and
every push, [check.yml](.github/workflows/check.yml) runs all of `check-all` in parts beside each
other; a new package command goes into one of its parts.

## Rules

- A test comes with the change, in a sibling file (`conf.rs`, `conf/tests.rs`).
- A source file has at most 500 lines, a test file 800. No `unwrap`, `expect`, `panic!` or unchecked
  index outside tests.
- A new dependency needs a reason in the pull request.
- Words to a user: server, network, device, exit. "Peer" and "client" appear only where WireGuard's
  own names are shown.
- Docs: each claim is true of the code. `tests/docs/run.sh` checks links, routes and verbs.

The design is described in [architecture](docs/architecture.md). Contributions are under
[Apache-2.0](LICENSE).
