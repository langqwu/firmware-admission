# P0-04 最小路由与真实 forward 证据

状态：**PASS（仅限本机隔离 WSL netns）**

本目录来自 `2026-12-10`、运行 ID `S04-retry-runtime-4` 的真实 Linux netns 运行。拓扑由
`src/shadownet/planner.py` 的 `routed_vlan` 模式生成，由
`src/shadownet/topology.py` 执行两轮并做双次回滚。

## 已验证

- 设备 VLAN 100 → router → 内部服务、管理、NVR 四类跨段路径。
- `update.vendor.example:443` 允许路径可达，forward 计数器命中。
- 摄像头地址 `192.168.0.1` → NVR `10.99.99.10:554` 东西向允许路径可达。
- 未登记云端 `10.99.0.20:443` 与管理面 `10.10.10.10:22` 被 forward 链阻断并计数。
- router 命名空间内 dnsmasq 提供 DNS 和 DHCP 配置，DNS 查询实测成功。
- 两轮执行、两轮回滚均成功；结束后 netns、veth、bridge、nft 和后台服务残留均为 0。
- pcap 含真实跨段报文，不是 stub 自测或 dry-run 计划。

## 环境与边界

- 运行环境：WSL Ubuntu，root + `CAP_NET_ADMIN`，独立 netns。
- 服务、固件地址和外部端点均为隔离影子环境中的模拟对象。
- 本结果证明当前 Linux/nft 实现具备真实转发验证能力，不代表已复刻真实企业网络，
  也不代表已在物理交换机或现网下发验证。
- HTTPS 服务使用本地临时自签证书；私钥未复制到 `materials/`。

复现入口：

```text
python3 -m src.shadownet.topology run \
  --scenario configs/scenarios/enterprise.yaml \
  --run-id <run-id> \
  --out-root materials/shadownet/topology
```

