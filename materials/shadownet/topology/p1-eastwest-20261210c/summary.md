# P0-04 真实 forward 验证

- 状态：**PASS**
- 模式：`netns-l3-forward`（不是 stub/dry-run）
- 运行：`p1-eastwest-20261210c`
- 周期：2
- pcap：`materials/shadownet/topology/p1-eastwest-20261210c/forward.pcap`（6172 bytes）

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
| allow_rtsp | PASS |
| deny_rtsp_management | PASS |
| allow_rtsp_counter | PASS |
| deny_rtsp_counter | PASS |
| allow_onvif | PASS |
| deny_onvif_management | PASS |
| allow_onvif_counter | PASS |
| deny_onvif_counter | PASS |
| allow_mqtt | PASS |
| deny_mqtt_management | PASS |
| allow_mqtt_counter | PASS |
| deny_mqtt_counter | PASS |

## forward 计数

```json
{
  "allow-established": {
    "packets": 47,
    "bytes": 6654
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
  "allow-onvif": {
    "packets": 1,
    "bytes": 60
  },
  "allow-mqtt": {
    "packets": 1,
    "bytes": 60
  },
  "deny-rtsp-management": {
    "packets": 2,
    "bytes": 120
  },
  "deny-onvif-management": {
    "packets": 2,
    "bytes": 120
  },
  "deny-mqtt-management": {
    "packets": 2,
    "bytes": 120
  },
  "deny-default": {
    "packets": 0,
    "bytes": 0
  }
}
```
