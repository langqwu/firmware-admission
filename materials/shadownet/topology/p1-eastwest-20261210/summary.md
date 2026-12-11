# P0-04 真实 forward 验证

- 状态：**FAIL**
- 模式：`netns-l3-forward`（不是 stub/dry-run）
- 运行：`p1-eastwest-20261210`
- 周期：2
- pcap：`materials/shadownet/topology/p1-eastwest-20261210/forward.pcap`（0 bytes）

| 检查 | 结果 |
|---|---|
| preclean | PASS |
| execution_ok | FAIL |
| allow_update | FAIL |
| allow_east_west | FAIL |
| deny_cloud | FAIL |
| deny_management | FAIL |
| router_dns | FAIL |
| services_clean_stop | PASS |
| allow_forward_counter | FAIL |
| deny_forward_counter | FAIL |
| east_west_counter | FAIL |
| residue_zero | PASS |
| rollback_repeatable | PASS |
| pcap_nonempty | FAIL |
| allow_rtsp | FAIL |
| deny_rtsp_management | FAIL |
| allow_rtsp_counter | FAIL |
| deny_rtsp_counter | FAIL |
| allow_onvif | FAIL |
| deny_onvif_management | FAIL |
| allow_onvif_counter | FAIL |
| deny_onvif_counter | FAIL |
| allow_mqtt | FAIL |
| deny_mqtt_management | FAIL |
| allow_mqtt_counter | FAIL |
| deny_mqtt_counter | FAIL |

## forward 计数

```json
{}
```
