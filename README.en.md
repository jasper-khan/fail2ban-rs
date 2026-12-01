# fail2ban-rs

[简体中文](README.md) | **English**

fail2ban-rs monitors Linux logs and bans IP addresses that repeatedly match a jail's
filter. It implements the Fail2Ban 1.1.1 daemon and command-line tools in Rust, uses
the original jail, filter, and action configuration formats, and supports the upstream
Unix socket protocol and SQLite v4 ban database.

Static Linux binaries are available for amd64 and arm64. The stock actions run without
a Python runtime. [Download a release](https://github.com/jasper-khan/fail2ban-rs/releases/latest)
or read the [migration and rollback guide](docs/MIGRATION_AND_ROLLBACK.md) when switching
from [Fail2Ban 1.1.1](https://github.com/fail2ban/fail2ban/releases/tag/1.1.1).

## Benchmark results

### fail2ban-rs v1.1.7 vs. Fail2Ban 1.1.1 (Python)

Medians from three runs per workload for the shipped `fail2ban-rs` v1.1.7
(`262afa8`, x86-64 musl), interleaved against upstream Fail2Ban 1.1.1
(`f6097861`, Python) on the two hosts with Python installed (the minimal 1 vCPU
host has no Python runtime and runs `fail2ban-rs` standalone). All environments
use identical stock four-jail configurations (`sshd`, `nginx-http-auth`,
`postfix`, `dovecot`) with `pyinotify`, stock `nftables`, SQLite, and
`usedns = no`.

**Debian 12 minimal cloud VPS (1 vCPU Xeon 8260 @ 2.40 GHz, 1 GiB RAM, 0 swap, Linux 6.1, no Python installed)**

| Workload | fail2ban-rs v1.1.7 |
| --- | ---: |
| Cold start (4 jails) | 0.14 s |
| Idle RSS (4 jails, steady) | 11.25 MiB |
| `fail2ban-regex`, 100k `sshd` lines (10k matched) | 2.51 s (39.8k/s) · 26.36 MiB |
| 25k-line burst, 1,000 new bans (`nftables`) | 9.22 s · 21.89 MiB |
| `fail2ban-client ping` during burst (med / max) | 6.24 ms / 49.22 ms |
| Restart & restore 1,000 SQLite bans (`nftables`) | 5.83 s · 17.89 MiB |
| 150k unmatched lines, 20 new bans (`nftables`) | 2.52 s · 16.55 MiB |

**Debian 12 cloud VPS (2 vCPUs @ 2.0 GHz, 1 GiB RAM, Linux 6.1, Python 3.11.2)**

| Workload | Fail2Ban 1.1.1 (Python) | fail2ban-rs v1.1.7 |
| --- | ---: | ---: |
| Cold start (4 jails) | 0.25 s | 0.17 s |
| Idle RSS (4 jails, steady) | 17.52 MiB | 11.22 MiB (−36%) |
| `fail2ban-regex`, 100k `sshd` lines (10k matched) | 3.36 s (29.8k/s) · 37.70 MiB | 1.38 s (72.7k/s, 2.4×) · 26.41 MiB |
| 25k-line burst, 1,000 new bans (`nftables`) | 8.62 s · 24.74 MiB | 8.18 s · 24.19 MiB |
| `fail2ban-client ping` during burst (med / max) | 52.84 ms / 288.83 ms | 2.06 ms / 8.36 ms |
| Restart & restore 1,000 SQLite bans (`nftables`) | 8.04 s · 26.88 MiB | 5.01 s (1.6×) · 18.01 MiB (−33%) |
| 150k unmatched lines, 20 new bans (`nftables`) | 3.71 s · 19.68 MiB | 1.10 s (3.4×) · 20.11 MiB |

**Debian 13 VM (4 vCPUs AMD EPYC, 8 GiB RAM, Linux 6.18, Python 3.13.5)**

| Workload | Fail2Ban 1.1.1 (Python) | fail2ban-rs v1.1.7 |
| --- | ---: | ---: |
| Cold start (4 jails) | 0.29 s | 0.10 s |
| Idle RSS (4 jails, steady) | 18.96 MiB | 12.30 MiB (−35%) |
| `fail2ban-regex`, 100k `sshd` lines (10k matched) | 1.76 s (56.9k/s) · 38.18 MiB | 0.93 s (108.0k/s, 1.9×) · 26.85 MiB |
| 25k-line burst, 1,000 new bans (`nftables`) | 11.64 s · 26.30 MiB | 6.03 s (1.9×) · 27.07 MiB |
| `fail2ban-client ping` during burst (med / max) | 57.99 ms / 98.83 ms | 2.20 ms / 5.99 ms |
| Restart & restore 1,000 SQLite bans (`nftables`) | 11.55 s · 28.55 MiB | 5.85 s (2.0×) · 19.30 MiB (−32%) |
| 150k unmatched lines, 20 new bans (`nftables`) | 2.39 s · 21.38 MiB | 0.85 s (2.8×) · 21.04 MiB |

Peak memory is kernel `VmHWM` for the `fail2ban-server` (or `fail2ban-regex`)
process. Daemon burst timings start at the first log write (or restart
invocation) and end when all expected IPs appear in an isolated `nftables`
table, polled every 100 ms; every run passed exact IP audits on both
`fail2ban-client` and `nftables`. `fail2ban-client ping` measures full CLI
invocation round-trip (including Python interpreter startup for upstream); under
1,000-ban bursts, total wall time is largely bounded by per-IP `nft` subprocess
execution.

### Batched file reader (v1.1.6 vs. v1.1.7)

Medians from three interleaved runs per build, comparing v1.1.6 (`eefb8a9`)
with the batched file reader (`e1c792f`) included in v1.1.7.

| Workload | Peak RSS, v1.1.6 | Peak RSS, batched | Time to all bans, v1.1.6 | Time to all bans, batched |
| --- | ---: | ---: | ---: | ---: |
| 24,780-line burst, 1,000 new bans | 46.62 MiB | 26.57 MiB (−43%) | 9.09 s | 9.28 s |
| 10,000 unmatched lines, 20 new bans | 28.11 MiB | 17.31 MiB (−38%) | 0.68 s | 0.45 s |
| 150,000 unmatched lines, 20 new bans | 202.32 MiB | 17.45 MiB (−91%) | 2.52 s | 3.44 s |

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
