# SN-0 FirmAE 接入 spike 记录

- 日期：2026-11-30
- 目标：验证“场景化影子网络”最关键的技术前提——复用 FirmAE 影子设备，给它加同网段 sink 地址，能否在不改 guest 网关的前提下完成 DNS 劫持、行为抓包、nft 阻断。
- 环境：Windows 11 + WSL2 Ubuntu 22.04；FirmAE 在 `/home/rmua/t12/FirmAE`；DCS-960L 1.07.102 使用现成 `scratch/2` 镜像（`image.raw` 1 GB）。
- 结论：**PASS（带 3 个 caveat）**。核心架构成立，可以进入 `src/shadownet` 实现。

## 1. 复用了什么

- FirmAE 的 `scratch/2` 已经包含 DCS-960L 的 `image.raw`、内核和网络推断结果，**不需要重新跑 7 分钟网络推断**。
- 从 FirmAE 根目录执行 `./scratch/2/run.sh`，脚本会自动：
  - 创建 `tap2_0`；
  - 给 host 侧配 `192.168.0.2/24`；
  - 启动 QEMU，guest 为 `192.168.0.1/24`。
- 这比重新 `./run.sh -r dlink <fw.bin>` 快得多，适合做“预启动镜像 + 场景网络”的 MVP。

关键命令：

```bash
cd /home/rmua/t12/FirmAE
setsid ./scratch/2/run.sh > /tmp/dcs_spike_run.log 2>&1 < /dev/null &
```

## 2. 影子网络怎么搭

在 `tap2_0` 上做三件事：

1. **加 sink 地址**：`192.168.0.250/24`，和 guest 同网段，不碰 guest 网关。
2. **假 DNS**：`dnsmasq` 监听 `192.168.0.2:53`，把所有域名解析到 sink；用 `nft` DNAT 把 guest 的 53 端口流量强制指向它。
3. **抓包 + 阻断**：
   - `tcpdump -i tap2_0 -w /tmp/dcs_sink/dcs_spike.pcap`；
   - `inet spike` 表：`iifname tap2_0` 的 forward 流量直接 drop，防止 guest 访问真实互联网；
   - `inet spike` input 链：按 `daddr sink + dport` 计数并 drop，用于策略验证。

脚本：`materials/shadownet/setup_sink.sh`。

## 3. 关键结果

### 3.1 tap / sink / Web

| 项 | 结果 |
|---|---|
| `tap2_0` | `UP 192.168.0.2/24 192.168.0.250/24` |
| guest 初始 IP | `192.168.0.1` |
| guest 改配置后 IP | `192.168.0.20` |
| `GET /`（guest） | **401**（Basic realm=DCS-960L） |
| `GET /HNAP1/`（guest） | **200**（未认证 HNAP，E2） |
| 给 tap 加 sink IP 后 Web | **仍然 401**，未破坏 guest |
| ICMP ping | **不通**（guest 不回 ICMP；不能用 ping 做 readiness） |

> 重要：DCS guest 不回 ICMP，readiness 必须用 HTTP/HNAP 或串口日志，不能用 ping。

### 3.2 DNS 劫持

guest 的 `/etc/resolv.conf` 是指向 `/var/resolv.conf` 的符号链接，静态 rootfs 里是 broken link，**默认没有 DNS**。通过 DCS 网络设置页把 DNS 指到 `192.168.0.2` 后，guest 开始发查询：

```text
query[A] ntp.spike.test from 192.168.0.20
config ntp.spike.test is 192.168.0.250

query[A] signal.auto.mydlink.com from 192.168.0.20
config signal.auto.mydlink.com is 192.168.0.250
```

`nft` DNAT 计数器：**88 packets / 5,433 bytes**。

> 这说明：DCS 会自动访问 `signal.auto.mydlink.com`（D-Link 云）。这是真实的云外联行为，可作为 `EGRESS_FIXED_CLOUD_ENDPOINT` 的运行时证据。

### 3.3 NTP 外联

把 guest 的 NTP 服务器设为 `ntp.spike.test` 后：

```text
192.168.0.20 > 192.168.0.250.123: NTPv3, Client, length 48
```

说明 DNS 解析 → NTP 客户端 → sink 的链路打通。

### 3.4 nft 阻断

在 `inet spike` input 链加：

```bash
nft add rule inet spike input iifname tap2_0 ip daddr 192.168.0.250 udp dport 123 counter drop
```

再次触发 NTP 后，计数器：

```text
counter packets 3 bytes 228 drop
```

说明“策略下发 → 真实阻断”成立。

### 3.5 HTTPS/云外联

guest 反复向 `signal.auto.mydlink.com` 建立连接：

```text
192.168.0.20.46642 > 192.168.0.250.443: Flags [S]
192.168.0.250.443 > 192.168.0.20.46642: Flags [R.]
```

每约 6 秒重试一次。当前 sink 没有 443 监听，所以 host 回 RST；**下一版要加自签 TLS sink，抓 TLS ClientHello/SNI**，把这条从“TCP SYN”升级为“TLS 握手”证据。

### 3.6 PCAP

- 路径：`data/shadownet/dcs_spike.pcap`（gitignored，不入库）
- 大小：**804 KB**
- 包数：**2,896**
- 内容：DNS、NTP、TCP/443 SYN、mDNS `_dhnap._tcp.local`、ARP、ICMP 等。

## 4. 验收对照

| SN-0 验收项 | 结果 |
|---|---|
| tap/br 名称可发现且稳定 | PASS（`tap2_0`） |
| 给 host 加 IP 不破坏 guest Web | PASS（401/HNAP 200） |
| guest DNS 查询能被假 DNS 收到 | PASS（`ntp.spike.test`、`signal.auto.mydlink.com`） |
| nft 在 `iifname tap` 上 drop 生效 | PASS（3 packets / 228 bytes） |
| tcpdump 能抓到 PCAP | PASS（804 KB / 2,896 packets） |
| 不访问真实互联网 | PASS（forward 链 `iifname tap2_0` drop；DNS 全部指向 sink） |

## 5. 三个 caveat

1. **DNS 不是自动就有的**：DCS 的 `/etc/resolv.conf` 是 broken symlink，默认没有 DNS。产品化必须二选一：
   - 在场景网关/DHCP 里下发 DNS（更通用）；
   - 或为特定设备写 adapter（本次用的是 DCS 的 `network.cgi`）。
   MVP 建议优先 DHCP option 6 / 网关 DNS，不要把 DCS 的 token 流程写进核心。
2. **DCS 的 CGI 有 CSRF token**：`time.asp?token=N` 生成 `Token1–4`，请求头必须是 `TOKEN: N@calToken(Token1-4)`。本次已用 `materials/shadownet/dcs_token.py` 复算成功；`network.cgi` 和 `wdatetime.cgi` 都返回 200。这个 adapter 只适合 DCS，不要当成通用协议。
3. **HTTPS 还没有 TLS sink**：目前只能看到 TCP/443 SYN，拿不到 SNI。下一版加自签 443 监听，把 `signal.auto.mydlink.com` 的 TLS 握手抓下来。

## 6. 现场脚本

| 文件 | 用途 |
|---|---|
| `materials/shadownet/wait_dcs.sh` | 等 guest 就绪（注意：DCS 不回 ICMP，这个脚本会超时，仅作启动观察） |
| `materials/shadownet/setup_sink.sh` | 加 sink IP、起 dnsmasq/HTTP/tcpdump、建 nft 表 |
| `materials/shadownet/dcs_token.py` | 复算 DCS CSRF token |
| `materials/shadownet/dcs_set_ntp.sh` | 在 `192.168.0.1` 上设置 NTP（初始 IP） |
| `materials/shadownet/dcs_set_dns.sh` | 在 `192.168.0.1` 上把 DNS 指到 `192.168.0.2`，IP 改到 `.20` |
| `materials/shadownet/dcs_set_ntp_20.sh` | 在 `192.168.0.20` 上设置 NTP |

> 这些脚本是 spike 现场脚本，不是最终产品代码；最终实现放在 `src/shadownet/`，并用 fake runner 单测覆盖，不依赖 root。

## 7. 对 `src/shadownet` 的直接结论

- **采用**：复用 FirmAE `scratch` 镜像；host tap `192.168.0.2/24`；sink `192.168.0.250/24`；`dnsmasq` 通配解析；`nft` 独立表；`tcpdump` 抓包。
- **必须补**：
  - 场景配置里增加 `sink_ip`、`guest_ip`、`dns_mode`（`dhcp` / `adapter`）；
  - 通用 DNS 注入优先用 DHCP option 6 或网关，不写死 DCS token；
  - TLS sink（443）与 SNI 解析；
  - readiness 用 HTTP/HNAP，不用 ping；
  - 预启动镜像/快照，避免每次 7 分钟启动。
- **不要做**：不要改 guest 默认网关；不要把真实互联网放通；不要把 DCS adapter 当成通用设备协议。

## 8. 清理步骤

本次 spike 结束后需要：

```bash
pkill -f 'qemu-system-mips.*scratch/2'
pkill -f 'dnsmasq.*tap2_0'
pkill -f 'tcpdump -i tap2_0'
pkill -f 'http.server 80 --bind 192.168.0.250'
nft delete table inet spike 2>/dev/null || true
nft delete table ip spike_nat 2>/dev/null || true
ip addr del 192.168.0.250/24 dev tap2_0 2>/dev/null || true
```

> 注意：本次为了触发 DNS，把 scratch 镜像里的 guest 网络改成了 `192.168.0.20`、DNS `192.168.0.2`。下次启动仍会沿用该配置；如要恢复，需用同一套 CGI 改回，或重新解包/重跑 FirmAE。该改动只影响 `/home/rmua/t12/FirmAE/scratch/2`，不影响仓库。

## 9. 下一步

1. 把 `setup_sink.sh` 的逻辑抽象成 `src/shadownet` 的 `NetnsBackend`，用 fake runner 覆盖命令顺序和 teardown。
2. 加 TLS sink（自签证书，运行时生成到 `data/`），抓 `signal.auto.mydlink.com` 的 SNI。
3. 在场景配置里支持 `dns_mode`，优先 DHCP/网关 DNS，DCS adapter 作为 fallback。
4. 用 `src/exposure` 把本次的 `signal.auto.mydlink.com` 与 NTP 行为映射成运行时证据（E2/E1），跑一次报告。
