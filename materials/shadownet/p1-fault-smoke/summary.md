# P1-02 故障注入控制面自测

- 状态：**PASS**
- 通过：9/9
- 证据等级：控制面自测，**不具设备 E1/E2 资格**
- WAN down/up：仅验证命令计划生成，未执行 link down

| 用例 | 结果 |
|---|---|
| `dns-normal-a` | PASS |
| `dns-nxdomain` | PASS |
| `dns-timeout` | PASS |
| `dns-wrong-a` | PASS |
| `dns-rebind-first` | PASS |
| `dns-rebind-second` | PASS |
| `ntp-sync` | PASS |
| `ntp-clock-forward` | PASS |
| `ntp-timeout` | PASS |
