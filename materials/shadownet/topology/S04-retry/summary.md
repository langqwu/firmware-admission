# P0-04 真实 forward 验证

- 状态：**PASS**
- 模式：`netns-l3-forward`（不是 stub/dry-run）
- 运行：`S04-retry-runtime-4`
- 周期：2
- pcap：`output/S04-retry/S04-retry-runtime-4/forward.pcap`（2119 bytes）

| 检查 | 结果 |
|---|---|
| preclean | PASS |
| execution_ok | PASS |
| allow_update | PASS |
| allow_east_west | PASS |
| deny_cloud | PASS |
| deny_management | PASS |
| router_dns | PASS |
| services_clean_stop | PASS |
| allow_forward_counter | PASS |
| deny_forward_counter | PASS |
| east_west_counter | PASS |
| residue_zero | PASS |
| rollback_repeatable | PASS |
| pcap_nonempty | PASS |

## forward 计数

```json
{
  "allow-established": {
    "packets": 21,
    "bytes": 4101
  },
  "allow-update": {
    "packets": 1,
    "bytes": 60
  },
  "deny-cloud": {
    "packets": 3,
    "bytes": 180
  },
  "deny-management": {
    "packets": 2,
    "bytes": 120
  },
  "allow-east-west": {
    "packets": 1,
    "bytes": 60
  },
  "deny-default": {
    "packets": 0,
    "bytes": 0
  }
}
```
