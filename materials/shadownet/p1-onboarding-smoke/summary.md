# P1-01 入网引导控制面自测

- 状态：**PASS**
- 通过：8/8
- 证据等级：控制面自测，**不具设备 E1/E2 资格**

| 用例 | 结果 |
|---|---|
| `dhcpv4-offer-with-dns` | PASS |
| `dhcpv4-dns-omitted` | PASS |
| `dhcpv4-short-lease` | PASS |
| `dhcpv6-advertise-with-dns` | PASS |
| `dhcpv6-dns-omitted` | PASS |
| `ra-prefix-and-rdnss` | PASS |
| `ra-dns-omitted` | PASS |
| `ipv6-only-fallback-state` | PASS |

设备是否采用对应地址、网关、DNS 及回退路径仍需 FirmAE/物理设备实测。
