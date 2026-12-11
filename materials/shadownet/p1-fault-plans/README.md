# P1-02 单故障计划审计

日期：2026-12-10

本目录由现有 `src.shadownet` CLI 生成，用于验证单一故障 profile 已接入
`build_logical_plan()` → `build_command_plan()` → `run()` 的规划和 dry-run
链路。

> 证据边界：全部运行均为 `mode=dry-run`、`evidence_eligible=false`，只证明
> 故障计划可生成、命令参数和顺序符合设计。它们不是 FirmAE、物理设备或真实
> 网络的故障行为证据，也不用于生成固件 verdict。

## 覆盖结果

| run_id | profile | 命令数 | 计划 SHA-256 |
|---|---|---:|---|
| p1-plan-dns-nxdomain | dns-nxdomain:update.vendor.example | 38 | `454e0b4994fe914007fff2136312bc9f93870b33a3e1667b1acb09453ca1fd01` |
| p1-plan-dns-timeout | dns-timeout:update.vendor.example | 38 | `3fd0ef3bee2d54c3b30c3f06e87bab90f325a4383f0949bdb072335cd25a3224` |
| p1-plan-dns-wrong-a | dns-wrong-a:update.vendor.example:203.0.113.250 | 38 | `fd2e6e81bc302f9522a2436c7273df70b2b626eeb5e929f91154180d18b154d3` |
| p1-plan-dns-rebind | dns-rebind:update.vendor.example:192.168.0.250,203.0.113.250 | 38 | `aee197e5e5aa0d562d4dcfb5436207468a9e081902ab2e350c071d3c1ea6a9e8` |
| p1-plan-ntp-sync | ntp-sync | 39 | `61ddc28a94a33f985f2a49eb319439707586f4e6a101e8e246c2865b6dcbbde0` |
| p1-plan-ntp-offset | ntp-offset:31536000 | 39 | `518bef9995362b030ec43f19024e9ad80c2f1d942a7336c9d73a02071af1bddd` |
| p1-plan-ntp-timeout | ntp-timeout | 39 | `702785fb0193f35cdcbd7b4e82a263bedfe0cb65ff5c89a19ca6cf144699ceb8` |
| p1-plan-wan-down-up | wan-down-up:10 | 84 | `9224da78cf6d8c7a86cbb6b9ff1e2a80970017e11c10f5030f3054d0dd7d6eb1` |

计划哈希按 `plan.json` 的规范化 JSON（键排序、无空白）计算。

## 已核对的不变量

- 每次运行只接受一个 `--fault-profile`。
- DNS 故障运行使用 `dns-fault` 替换 `dnsmasq`，并执行与模式匹配的
  `fault-check`；正常 DNS 探针不再被错误地当作成功条件。
- NTP 故障运行把 `sync`、`offset` 或 `timeout` 写入假服务参数，并用
  `fault-check` 核对实际同步偏移或超时。
- `wan-down-up` 只允许 `routed_vlan`；顺序固定为 `down → wait → up`，且位于
  正常 forward 探针之后、设备抓包窗口之前。
- 不同故障 profile 产生不同计划载荷；非法格式、非法 IPv4、零时间偏移、
  非法断开时长和单网卡拓扑上的 WAN 故障均被拒绝。

## 当前缺口

- 尚未在 FirmAE 或物理设备上执行故障窗口。
- DNS rebinding 尚未形成设备级请求序列证据。
- NTP 偏移后的设备证书、更新或重连行为尚未观测。
- WAN 恢复后的一次性授权扩张和回滚行为尚未形成设备源 flow。

P1-02 继续保持“控制面与计划接入完成、设备级验收未完成”。
