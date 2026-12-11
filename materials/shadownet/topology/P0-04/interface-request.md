# S04 → INT-1 接口请求

## 目的

把已通过 WSL netns 实测的 `routed_vlan` 计划接入现有 `orchestrator.py` 与 CLI。S04 未直接修改 `orchestrator.py`，避免越过文件所有权。

## 已完成能力

- `build_logical_plan(..., topology="routed_vlan")`
- `build_command_plan(..., topology="routed_vlan")`
- 5 个 namespace：guest/router/services/management/NVR
- VLAN-aware bridge、VLAN 100、`ip_forward=1`
- router namespace 内 nft forward + postrouting
- 四条真实路径：allow update、deny cloud、deny management、allow east-west
- 每条 forward 规则独立 counter
- DNS、服务就绪检查、pcap、LIFO teardown、残留检查
- 运行产物：`materials/shadownet/topology/P0-04/`

## 建议修改

1. `RunOptions` 增加 `topology: str = "single_veth"`，只接受 `single_veth/routed_vlan`。
2. CLI `run` 增加 `--topology {single_veth,routed_vlan}`。
3. `_prepare()` 将 topology 同时传给 `build_logical_plan()` 与 `build_command_plan()`。
4. `routed_vlan` 下跳过旧 `plan_with_policy()`；新计划已包含 forward、NAT 与探针。
5. `_execute()` 在 routed 模式识别 `router-dns-check`、四条 `probe-forward-*`、`forward-counters`，把返回码与规则计数写入 `verify.json`。
6. 旧 `single_veth` 路径保持默认，避免破坏现有 replay/enforce 行为。

## 验收

- `run --mode dry-run --topology routed_vlan` 只落计划，不声称产生证据。
- `run --mode netns --topology routed_vlan` 必须实际执行计划，不以 dry-run 充当 E1。
- `verify.json` 至少包含 DNS、allow/deny 四条探针、四条目标 counter、teardown residual。
- `routed_vlan` 未执行或任一探针/counter/残留检查失败时，整体不得为 pass。

## 场景卡解锁

`routing-enterprise-dual-zone` 当前 `execution_ready=false`、`blocked_by=[P0-04]`。接口合并后由 INT-1 依据集成验收决定是否更新卡片；S04 未直接修改 `configs/scenarios/cards/**`。
