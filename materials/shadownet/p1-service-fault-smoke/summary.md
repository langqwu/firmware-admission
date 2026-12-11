# P1-03 服务异常控制面自测

- 状态：**PASS**
- 通过：8/8
- 证据等级：控制面自测，**不具设备 E1/E2 资格**
- 范围：正常响应、429、503、证书主机名不匹配、证书过期、TLS 重置、畸形 HTTP、不可达

| 用例 | 结果 |
|---|---|
| `service-http-200` | PASS |
| `service-http-429` | PASS |
| `service-http-503` | PASS |
| `service-tls-cert-invalid` | PASS |
| `service-tls-cert-expired` | PASS |
| `service-tls-reset` | PASS |
| `service-http-malformed` | PASS |
| `service-https-unreachable` | PASS |
