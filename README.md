# fail2ban-rs

**简体中文** | [English](README.en.md)

`fail2ban-rs` 是 [Fail2Ban 1.1.1](https://github.com/fail2ban/fail2ban/releases/tag/1.1.1) 的纯 Rust 重写实现，用于监控 Linux 日志并封禁反复触发过滤规则的 IP 地址。它完整实现了守护进程与命令行工具，直接兼容原版 jail、filter、action 配置格式、Unix Socket 控制协议以及 SQLite v4 封禁数据库。

提供 Linux `amd64` 与 `arm64` 静态链接二进制包，所有内置 action 均无需 Python 运行时。可前往 [Releases 页面下载最新版](https://github.com/jasper-khan/fail2ban-rs/releases/latest)，从原版切换时请参考 [迁移与回滚指南](docs/MIGRATION_AND_ROLLBACK.md)。

## 压测结果

### fail2ban-rs v1.1.7 对比原版 Fail2Ban 1.1.1（Python）

以下为各场景 3 轮测试的中位数，评估已发布的 `fail2ban-rs` v1.1.7（`262afa8`，x86-64 musl 静态版），并在装有 Python 的两台环境上与上游 Fail2Ban 1.1.1（`f6097861`，Python）做交替对比（1c1g 主机未安装 Python，仅独立运行 `fail2ban-rs`）。所有环境均使用完全一致的 4 个内置 jail（`sshd`、`nginx-http-auth`、`postfix`、`dovecot`）、`pyinotify` 后端、原版 `nftables` action、SQLite 持久化及 `usedns = no`。

**Debian 12 极简小内存云服务器（1 vCPU Xeon 8260 @ 2.40 GHz，1 GiB 内存，0 Swap，Linux 6.1，未安装 Python）**

| 测试场景 | fail2ban-rs v1.1.7 |
| --- | ---: |
| 冷启动（4 个 jail） | 0.14 s |
| 空载常驻内存 RSS（4 个 jail，稳态） | 11.25 MiB |
| `fail2ban-regex` 10 万行 `sshd`（1 万行命中） | 2.51 s（39.8k 行/s）· 26.36 MiB |
| 2.5 万行突发日志，1,000 个新封禁（`nftables`） | 9.22 s · 21.89 MiB |
| 突发封禁期间 `fail2ban-client ping`（中位 / 最大） | 6.24 ms / 49.22 ms |
| 重启并从 SQLite 恢复 1,000 条封禁（`nftables`） | 5.83 s · 17.89 MiB |
| 15 万行未命中噪声 + 20 个新封禁（`nftables`） | 2.52 s · 16.55 MiB |

**Debian 12 云服务器（2 vCPU @ 2.0 GHz，1 GiB 内存，Linux 6.1，Python 3.11.2）**

| 测试场景 | Fail2Ban 1.1.1 (Python) | fail2ban-rs v1.1.7 |
| --- | ---: | ---: |
| 冷启动（4 个 jail） | 0.25 s | 0.17 s |
| 空载常驻内存 RSS（4 个 jail，稳态） | 17.52 MiB | 11.22 MiB（−36%） |
| `fail2ban-regex` 10 万行 `sshd`（1 万行命中） | 3.36 s（29.8k 行/s）· 37.70 MiB | 1.38 s（72.7k 行/s，2.4×）· 26.41 MiB |
| 2.5 万行突发日志，1,000 个新封禁（`nftables`） | 8.62 s · 24.74 MiB | 8.18 s · 24.19 MiB |
| 突发封禁期间 `fail2ban-client ping`（中位 / 最大） | 52.84 ms / 288.83 ms | 2.06 ms / 8.36 ms |
| 重启并从 SQLite 恢复 1,000 条封禁（`nftables`） | 8.04 s · 26.88 MiB | 5.01 s（1.6×）· 18.01 MiB（−33%） |
| 15 万行未命中噪声 + 20 个新封禁（`nftables`） | 3.71 s · 19.68 MiB | 1.10 s（3.4×）· 20.11 MiB |

**Debian 13 虚拟机（4 vCPU AMD EPYC，8 GiB 内存，Linux 6.18，Python 3.13.5）**

| 测试场景 | Fail2Ban 1.1.1 (Python) | fail2ban-rs v1.1.7 |
| --- | ---: | ---: |
| 冷启动（4 个 jail） | 0.29 s | 0.10 s |
| 空载常驻内存 RSS（4 个 jail，稳态） | 18.96 MiB | 12.30 MiB（−35%） |
| `fail2ban-regex` 10 万行 `sshd`（1 万行命中） | 1.76 s（56.9k 行/s）· 38.18 MiB | 0.93 s（108.0k 行/s，1.9×）· 26.85 MiB |
| 2.5 万行突发日志，1,000 个新封禁（`nftables`） | 11.64 s · 26.30 MiB | 6.03 s（1.9×）· 27.07 MiB |
| 突发封禁期间 `fail2ban-client ping`（中位 / 最大） | 57.99 ms / 98.83 ms | 2.20 ms / 5.99 ms |
| 重启并从 SQLite 恢复 1,000 条封禁（`nftables`） | 11.55 s · 28.55 MiB | 5.85 s（2.0×）· 19.30 MiB（−32%） |
| 15 万行未命中噪声 + 20 个新封禁（`nftables`） | 2.39 s · 21.38 MiB | 0.85 s（2.8×）· 21.04 MiB |

峰值内存取内核 `VmHWM`（统计 `fail2ban-server` 或 `fail2ban-regex` 进程）。守护进程耗时自写入首条日志（或触发重启）起算，至所有预期 IP 出现在独立隔离的 `nftables` 表为止（每 100 ms 轮询）；所有轮次均通过 `fail2ban-client` 与 `nftables` 集合的 100% 精确 IP 核对。`fail2ban-client ping` 计入完整 CLI 启动与往返耗时（原版包含 Python 解释器冷启动开销）；1,000 条突发封禁的总墙钟耗时主要受逐 IP 调用 `nft` 子进程的开销限制。

### 有界分批文件读取优化（v1.1.6 vs. v1.1.7）

以下为每组 3 轮交替测试中位数，对比 v1.1.6（`eefb8a9`）与 v1.1.7 引入的有界分批文件读取器（`e1c792f`）：

| 测试场景 | 峰值 RSS（v1.1.6） | 峰值 RSS（分批读取） | 全部封禁耗时（v1.1.6） | 全部封禁耗时（分批读取） |
| --- | ---: | ---: | ---: | ---: |
| 24,780 行突发，1,000 个新封禁 | 46.62 MiB | 26.57 MiB（−43%） | 9.09 s | 9.28 s |
| 10,000 行未命中噪声，20 个新封禁 | 28.11 MiB | 17.31 MiB（−38%） | 0.68 s | 0.45 s |
| 150,000 行未命中噪声，20 个新封禁 | 202.32 MiB | 17.45 MiB（−91%） | 2.52 s | 3.44 s |

以上 18 轮测试均运行在 Debian 13（x86-64 musl，4 vCPU，8 GiB 内存），启用 4 个 jail、`pyinotify` 后端与相同初始 SQLite 状态；每 100 ms 采样一次峰值 RSS，每 200 ms 轮询 `nftables` 集合，全部轮次 jail 封禁列表与防火墙集合均与预期 IP 严格一致。详见 [v1.1.7 发布说明](https://github.com/jasper-khan/fail2ban-rs/releases/tag/v1.1.7)。

## 构建与测试

```bash
cargo build --locked --bins
export FAIL2BAN_111_SOURCE=/path/to/fail2ban-1.1.1
cargo test --locked
```

需在 Linux 环境下使用 `rust-toolchain.toml` 固定的 Rust 工具链构建。对照集成测试会调用 Python 3 运行 `FAIL2BAN_111_SOURCE` 中的原版工具进行行为校验。

## 构建并安装发行版

安装 Zig 与 `cargo-zigbuild` 后，可一次构建 Linux `amd64` 与 `arm64` 静态发行包：

```bash
rustup target add x86_64-unknown-linux-musl aarch64-unknown-linux-musl
bash scripts/build-release.sh 1.1.7
```

在发行目录中校验压缩包并执行安装脚本：

```bash
cd dist/v1.1.7
sha256sum -c fail2ban-rs-1.1.7-linux-amd64.tar.gz.sha256
sudo bash ../../scripts/install.sh fail2ban-rs-1.1.7-linux-amd64.tar.gz
```

安装脚本会将 `fail2ban-client`、`fail2ban-server` 与 `fail2ban-regex` 安装至 `/usr/local/bin`，配置目录位于 `/etc/fail2ban`，默认数据库为 `/var/lib/fail2ban/fail2ban.sqlite3`。请在 `jail.local` 或 `jail.d` 中启用所需 jail，并确保系统已安装对应 action 依赖的命令（如 `nft` / `iptables`）：

```bash
sudo fail2ban-client -t
sudo systemctl enable --now fail2ban.service
sudo fail2ban-client status
```

## SMTP 与 Python Action 支持范围

内置原版 `smtp.py` action 已使用纯 Rust 原生实现（不依赖 Python 运行时）；`ssl=true` 会通过 `STARTTLS` 升级连接并接受自签名证书，与 Fail2Ban 1.1.1 行为保持一致。不支持自定义或第三方 `.py` action，配置时会明确报错拒绝。

## 许可证

发行包包含上游 GPL 许可证文件 `COPYING`，同时保留仓库原有的 MIT 许可证声明 `LICENSE`。
