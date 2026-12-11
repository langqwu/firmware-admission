# P0-04 最小路由器、VLAN 与真实 forward 验证

## 结论

工程与运行期验收通过。验证使用真实 Linux 内核 netns、VLAN-aware bridge、veth、nftables forward hook 和 tcpdump，不是同网段 sink 旁路。

本结果证明“当前实现能在隔离网络里构建多网段路径并让策略在转发层生效”。它不证明任何真实厂商设备、物理交换机或生产网络已经完成同类验证；流量源为测试客户端，不是 FirmAE/QEMU 设备。

## 拓扑

```text
guest namespace 192.168.0.1/24
        |
        | untagged -> VLAN 100
        v
router namespace
  VLAN-aware bridge
  br.vlan100 192.168.0.2/24
  ip_forward=1
  nft inet forward + postrouting
        |
        +-- services namespace 10.99.0.0/24
        |     10.99.0.10:443  allow update
        |     10.99.0.20:443  deny cloud
        |
        +-- management namespace 10.10.10.0/24
        |     10.10.10.10:22 deny management
        |
        +-- NVR namespace 10.99.99.0/24
              10.99.99.10:554 allow east-west
```

## 验收证据

| 检查 | 结果 | 证据 |
|---|---|---|
| DNS | 通过 | `update.vendor.example -> 10.99.0.10`，DNS rcode=0 |
| 允许：设备到更新服务 | 通过 | HTTPS 返回正常服务响应；forward `allow-update` 计数 1 |
| 拒绝：设备到厂商云 | 通过 | curl 被阻断；forward `deny-cloud` 计数 3 |
| 拒绝：设备到管理 SSH | 通过 | TCP 连接失败；forward `deny-management` 计数 2 |
| 东西向：设备到 NVR RTSP | 通过 | TCP connect 成功；forward `allow-east-west` 计数 1 |
| forward 而非 input | 通过 | 规则位于 router namespace 的 `forward` 链，既有允许也有拒绝 |
| 抓包 | 通过 | `capture.pcap` 2839 字节，21 个包、6 个 flow、无解析警告 |
| 重复执行 | 通过 | 相同计划连续两次完整执行成功 |
| 回滚 | 通过 | LIFO 删除 nft table 与 5 个 namespace；残留检查 `residual=0` |

## forward 计数

```json
{
  "allow-update": {"packets": 1, "bytes": 60},
  "deny-cloud": {"packets": 3, "bytes": 180},
  "deny-management": {"packets": 2, "bytes": 120},
  "allow-east-west": {"packets": 1, "bytes": 60},
  "allow-established": {"packets": 21, "bytes": 4101},
  "deny-default": {"packets": 0, "bytes": 0}
}
```

## 复现

从仓库根执行：

```powershell
.\.venv\Scripts\python.exe -c "from pathlib import Path; from src.shadownet.scenario import load_scenario; from src.shadownet.planner import build_command_plan; from src.shadownet.backend import DryRunBackend; s=load_scenario(Path('configs/scenarios/enterprise.yaml')); p=build_command_plan(s, 's04-routed', topology='routed_vlan', pcap_path='output/S04-retry/s04-routed/capture.pcap'); DryRunBackend(Path('output/S04-retry/plan')).run(p)"
wsl.exe -u root --cd /mnt/e/dsh_talking/firmware-admission -e python3 output/S04-retry/run_plan_in_wsl.py output/S04-retry/plan/plan.json
```

测试：

```powershell
.\.venv\Scripts\python.exe -m pytest -q tests/test_shadownet_planner.py tests/test_shadownet_executor.py tests/test_shadownet_backend.py --basetemp=output/pytest-S04-retry-core-20261210-c
.\.venv\Scripts\python.exe -m pytest -q tests --ignore=tests/test_shadownet_services.py --ignore=tests/test_shadownet_integration.py --basetemp=output/pytest-S04-retry-full-20261210-c
```

定向结果为 `40 passed`；当前允许的全量结果为 `480 passed, 3 skipped`。两个被排除测试属于 `docs/05` 已记录的本机 Python 3.14/OpenSSL/WMI 环境阻塞，不是本次业务回归。

## 剩余边界

- `orchestrator.py` 与 CLI 尚未接入 `routed_vlan`，因此现有 `src.shadownet run` 仍默认单一 veth 模式。
- 本拓扑是隔离实验环境，不是完整企业网络，也没有动态路由、无线、物理交换机或真实 WAN。
- 当前证据是网络策略执行能力验证，不能作为某台固件的 E1 运行期安全结论。
