# Building, testing and packaging

## Build

```bash
cd rust
scripts/nicecargo.sh build --release --locked     # target/release/heimdalld-rs, installed as /usr/bin/heimdalld
scripts/nicecargo.sh test --offline               # everything: no Sarina, no model, no network
```

`scripts/nicecargo.sh` runs cargo at a low priority. The daemon and every command are Rust, in [`rust/`](../rust/README.md). The Go
sources they were ported from (`cmd/`, `internal/`) are not installed. They stay as the reference that the recorded test
fixtures are written from; `go test ./... && go vet ./...` checks them.

## How it is tested

Every change to the code runs the `rust` workflow: formatting, clippy and the tests, with the
commands run in throwaway fake roots; the Go daemon's recorded fixtures checked against the Rust port; a differential run
that feeds both detection engines the same 50,000 events; a rogue router in a network namespace; and the shell programs
beside their Rust ports on Arch's own tools. How the port was proven is in [docs/RUST_PORT.md](RUST_PORT.md) and
[docs/RUST_CLI.md](RUST_CLI.md); running the two daemons side by side on my PC is
[docs/RUST_SHADOW.md](RUST_SHADOW.md).

## Why a separate process

A monitor that shares a runtime, a dependency tree or a crash with the thing it watches is a weaker monitor. Heimdall is its own
binary, run as its own unprivileged `heimdall` user. It sees Sarina only through what Sarina writes to disk and what Sarina asks it
over its loopback API. It shares no memory with Sarina and imports none of Sarina's code.

It was first written in Go, for the same reason [CrowdSec](https://github.com/crowdsecurity/crowdsec) and
[Tailscale](https://github.com/tailscale/tailscale) use it: one static binary, low CPU and memory for something that runs all the
time. In Rust it idles on half the CPU, in 13.6 MB of memory instead of 39.8, and most commands take 0.6-1.0 ms instead of
1.8-2.3. Every program, its numbers and where Rust is worse: [RUST_MIGRATION.md](RUST_MIGRATION.md). **Arch Linux only**: both
distributions are built on Arch.

## Packaging

`packaging/install.sh DESTDIR` installs everything (the daemon, the updaters, the Wi-Fi check and guard, the DNS block list, the
containment, request and inventory units, and the docs). Every package recipe calls it (`packaging/arch/PKGBUILD`, Labyrinth's
and LykanOS's `heimdall-git`), so the file list lives in one place. On a fresh install a pacman hook switches on the service,
its timers and the path units, never again on upgrades. The user units on for every account (the Wi-Fi notices, the question
before an unknown access point, the downloads guard) start only in people's accounts, never in a system account such as the
login screen's.

The service is sandboxed (`ProtectSystem=strict`, `ProtectHome=read-only`). The optional connection-watch drop-in
(`heimdall-connwatch.conf.example`) gives it read-only `CAP_SYS_PTRACE` and `CAP_DAC_READ_SEARCH`, to see which program owns a
connection and to read other users' files. Read access to Sarina's session folder (`/var/lib/sarina/sessions`) comes
from an ACL the package sets (`heimdall-sarina-read.conf` in tmpfiles.d: read and enter, never write), applied at boot and by
`heimdall-sarina-access.path` the moment Sarina's service makes the folder. Session files written before Heimdall was
installed stay unreadable (each is reported once); `sudo setfacl -R -m u:heimdall:rX /var/lib/sarina/sessions` opens them. See [`rust/heimdall/src/config.rs`](../rust/heimdall/src/config.rs) for every setting and its
default.

## Version

`VERSION` is Heimdall's own version; its number goes up once a week if something in it changed. Its package is `heimdall-git` `VERSION-<build number>`. How the numbers work and how to make a release: [Labyrinth_OS docs/VERSIONING.md](https://github.com/Artifex-Technologies/Labyrinth_OS/blob/main/docs/VERSIONING.md).
