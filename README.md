# fail2ban-rs

fail2ban-rs monitors Linux logs and bans IP addresses that repeatedly match a jail's
filter. It implements the Fail2Ban 1.1.1 daemon and command-line tools in Rust, uses
the original jail, filter, and action configuration formats, and supports the upstream
Unix socket protocol and SQLite v4 ban database.

Static Linux binaries are available for amd64 and arm64. The stock actions run without
a Python runtime. [Download a release](https://github.com/jasper-khan/fail2ban-rs/releases/latest)
or read the [migration and rollback guide](docs/MIGRATION_AND_ROLLBACK.md) when switching
from [Fail2Ban 1.1.1](https://github.com/fail2ban/fail2ban/releases/tag/1.1.1).

## Benchmark results

The batched file reader reduced the daemon's peak resident memory by **43%** during a
1,000-ban burst and **91%** with a backlog of 150,000 unmatched lines. The benchmark
compared fail2ban-rs v1.1.6 (`eefb8a9`) with the batched reader (`e1c792f`)
included in v1.1.7. Each value is the median of three interleaved runs per build.

| Workload | Peak RSS, v1.1.6 | Peak RSS, batched | Time to all bans, v1.1.6 | Time to all bans, batched |
| --- | ---: | ---: | ---: | ---: |
| 24,780-line burst, 1,000 new bans | 46.62 MiB | 26.57 MiB | 9.09 s | 9.28 s |
| 10,000 unmatched lines, 20 new bans | 28.11 MiB | 17.31 MiB | 0.68 s | 0.45 s |
| 150,000 unmatched lines, 20 new bans | 202.32 MiB | 17.45 MiB | 2.52 s | 3.44 s |

All runs used four jails, the `pyinotify` backend, and the same starting SQLite state
on Debian 13 (x86-64 musl, 4 vCPUs, 8 GiB RAM). Peak RSS was sampled every 100 ms.
Timing started with the first log write and ended when all expected bans appeared in
`nftables`, polled every 200 ms. In all 18 runs, both the jail ban lists and the
firewall sets matched the expected IPs exactly. [v1.1.7 release notes](https://github.com/jasper-khan/fail2ban-rs/releases/tag/v1.1.7)

## Build and test

```bash
cargo build --locked --bins
export FAIL2BAN_111_SOURCE=/path/to/fail2ban-1.1.1
cargo test --locked
```

Use Linux and the Rust toolchain pinned in `rust-toolchain.toml`. The reference integration
tests use Python 3 to run the original tools from `FAIL2BAN_111_SOURCE`.

## Build and install a release

With Zig and `cargo-zigbuild` installed, build the Linux amd64 and arm64 archives.

```bash
rustup target add x86_64-unknown-linux-musl aarch64-unknown-linux-musl
bash scripts/build-release.sh 1.1.7
```

Run the installer for your architecture from the release directory.

```bash
cd dist/v1.1.7
sha256sum -c fail2ban-rs-1.1.7-linux-amd64.tar.gz.sha256
sudo bash ../../scripts/install.sh fail2ban-rs-1.1.7-linux-amd64.tar.gz
```

The installer puts `fail2ban-client`, `fail2ban-server`, and `fail2ban-regex` in `/usr/local/bin`.
Configuration is under `/etc/fail2ban` and the default database is
`/var/lib/fail2ban/fail2ban.sqlite3`. Enable jails in `jail.local` or `jail.d` and install the
system commands required by the configured actions.

```bash
sudo fail2ban-client -t
sudo systemctl enable --now fail2ban.service
sudo fail2ban-client status
```

## SMTP and Python actions

The built-in stock `smtp.py` action runs natively in Rust (no Python runtime required).
`ssl=true` upgrades the connection with `STARTTLS` and accepts self-signed server
certificates, matching Fail2Ban 1.1.1. Custom or third-party `.py` actions are not
supported and return an explicit error when configured.

## License

The package contains the upstream GPL license in `COPYING` and retains the fork's
original MIT license notice in `LICENSE`.
