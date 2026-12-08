# WSL / FirmAE 环境状态

- 检查日期：2026-12-08
- 任务：S0 WSL / FirmAE 环境修复与门禁
- 结论：**环境可用**。Windows 到 WSL、WSL 到 FirmAE、FirmAE 到 host tap、guest HTTP 的链路已实际验证。
- 范围：仅检查和修复运行环境；未修改 `src/`、`tests/`、`data/` 或用户的 DOCX。

## 1. Windows 到 WSL

| 检查 | 结果 |
|---|---|
| `wsl.exe --status` | 退出码 `0`；默认发行版 `Ubuntu-22.04`，默认版本 `2` |
| `wsl.exe -l -v` | 退出码 `0`；`Ubuntu-22.04` 状态 `Running`，版本 `2` |
| `wsl.exe -d Ubuntu-22.04 -u root -e true` | 退出码 `0` |
| WSL 版本 | `3.0.5.0`，程序路径 `C:\Program Files\WSL\wsl.exe` |
| WSL 服务 | `WslService`、`vmcompute` 均为 `Running` |

执行环境注意事项：

- Codex 默认沙箱命令身份为 `LAPTOP-3VC7HG2V\codexsandboxoffline`。该身份直接调用 WSL 会返回退出码 `-1`，错误为 `指定的登录会话不存在。可能已被终止。`
- 这不是 WSL 发行版损坏；在沙箱外使用当前 Windows 登录用户执行后，三项必需检查均通过。
- 本机 WSL 为 NAT 模式，启动时提示 `localhost` 代理未镜像到 WSL。该提示不影响 FirmAE 的直连 tap 链路，但后续若从 WSL 访问仅监听 Windows `localhost` 的代理会受影响。

## 2. WSL 内工具与网络

| 检查项 | 结果 |
|---|---|
| 内核 | `6.18.58.1-microsoft-standard-WSL2`，x86_64 |
| Python | `Python 3.10.12`，`/usr/bin/python3` |
| binwalk | `/usr/bin/binwalk` |
| tcpdump | `/usr/bin/tcpdump`，`tcpdump version 4.99.1` |
| nft | `/usr/sbin/nft`，`nftables v1.0.2` |
| ip | `/usr/sbin/ip` |
| 项目路径 | `/mnt/e/dsh_talking/firmware-admission`，可读 |
| 回环接口 | `lo` |
| WSL 主接口 | `eth0`，`172.25.54.143/20` |
| Docker 接口 | `docker0`，`DOWN` |

## 3. 固件与 FirmAE 路径

FirmAE 根目录：

```text
/home/rmua/t12/FirmAE
```

原始固件位于只读的 `data/firmware/`，WSL 路径为
`/mnt/e/dsh_talking/firmware-admission/data/firmware/`。已确认以下输入可读：

| 固件 | 字节数 |
|---|---:|
| `DCS-960L_REVA_FIRMWARE_1.07.102.zip` | 10383663 |
| `2021.07.21-16.18_DIR_825E_RT8197F_3.0.3_release.bin` | 9219174 |
| `US_AC15V1.0BR_V15.03.05.18_multi_TD01.zip` | 10557324 |

FirmAE 的 `firmwares/` 当前只有 `README.md`；既有仿真目标保存在
`/home/rmua/t12/FirmAE/scratch/`。

| Scratch ID | 型号 | 架构 | 既有结果 |
|---|---|---|---:|
| 1 | `US_AC15V1.0BR_V15.03.05.18_multi_TD01` | armel | `false` |
| 2 | `DCS-960L_A1_FW_1.07.102` | mipseb | `true` |
| 3 | `US_O4V3.0_si_V1.0.0.19(6074)_EN_TDE01_HighPower` | mipsel | 无 `result` 文件 |
| 4 | `2021.07.21-16.18_DIR_825E_RT8197F_3.0.3_release` | mipsel | `true` |

四个 scratch 目录的元数据、镜像和启动脚本均可读取；scratch 2 的
`image.raw` 为 1 GiB 且可读。

## 4. Tap 命名与启动门禁

FirmAE 的 scratch 启动脚本使用以下规则：

```text
tap${IID}_0
host: 192.168.0.2/24
guest: 由 scratch/<IID>/ip 记录，scratch 2 为 192.168.0.1
```

本次使用的启动命令：

```bash
cd /home/rmua/t12/FirmAE
./scratch/2/run.sh
```

实测结果：

- `tap2_0` 建立成功，状态为 `UP`、`LOWER_UP`。
- host 地址为 `192.168.0.2/24`。
- QEMU 使用 `qemu-system-mips` 和 `vmlinux.mipseb.4` 启动。
- `ip neigh show dev tap2_0` 观察到 guest 邻居
  `192.168.0.1 lladdr 52:54:00:12:34:56`。
- `http://192.168.0.1/` 返回 `HTTP/1.1 401 Unauthorized`，响应头包含
  `WWW-Authenticate: Basic realm="DCS-960L"`。
- ICMP 未响应，但 TCP 80 和 HTTP 已响应，因此以 HTTP 结果证明 guest 服务和 tap 链路可达。

结束本次门禁时向 QEMU 发送 `TERM`，原启动脚本继续执行并正常输出：

```text
Bringing down TAP device...
Deleting TAP device tap2_0...
Done!
```

最终复核：`tap2_0` 不存在，无遗留 `qemu-system-mips` 或 scratch 启动进程。

操作注意：不要让外部 `timeout` 直接杀死 `run.sh` 包装进程，否则可能留下已 `DOWN` 的持久 tap。应终止 QEMU，让 `run.sh` 完成 tap 清理。

## 5. 验收结果

| S0 验收项 | 状态 | 证据 |
|---|---|---|
| root 启动返回 `0` | 通过 | `wsl.exe -d Ubuntu-22.04 -u root -e true` |
| WSL 可访问项目路径 | 通过 | `/mnt/e/dsh_talking/firmware-admission` 可读 |
| WSL 可访问 FirmAE | 通过 | `/home/rmua/t12/FirmAE` 可读且可启动 |
| 可读取既有 scratch | 通过 | scratch 1–4 元数据与镜像可读 |
| host tap 与 guest 可达 | 通过 | `tap2_0`、邻居项、HTTP 401 实测 |
| 不修改 `src/`、`tests/` | 通过 | 本任务只新增本报告 |
| 测试后无残留网络/进程 | 通过 | `tap2_0` 与 QEMU 均不存在 |

项目回归：

```text
290 passed, 2 skipped in 8.48s
```

执行命令为 `.\.venv\Scripts\python.exe -m pytest -q`，并按项目约定设置了
`OPENSSL_CONF=output/openssl-test.cnf`。

## 6. 阻塞与后续约束

- S0 无剩余阻塞。
- 后续在本机操作 WSL/FirmAE 时，需要沙箱外执行权限或用户在正常登录会话中执行。
- WSL 的 NAT 模式不支持 `localhost` 代理镜像；涉及联网的后续任务应使用可路由地址显式配置代理，或先在 Windows 侧提供 WSL 可访问的监听地址。
