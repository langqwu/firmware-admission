# P1-04 东西向协议控制面自测

- 状态：**PASS**
- 通过：5/5
- 证据等级：控制面自测，**不具设备 E1/E2 资格**

| 用例 | 结果 |
|---|---|
| `rtsp-options-allowed` | PASS |
| `rtsp-get-denied` | PASS |
| `onvif-device-service-allowed` | PASS |
| `onvif-wrong-path-denied` | PASS |
| `mqtt-connect-publish-ping-allowed` | PASS |

网络路径的允许/拒绝必须另由受控拓扑 forward 计数验证。
