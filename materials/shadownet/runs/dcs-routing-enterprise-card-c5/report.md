# 入网体检报告：A2

## 1. 结论

| 项 | 值 |
|---|---|
| 厂商 / 型号 | D-Link / DCS-960L |
| 固件版本 | 1.07.102 |
| 判定 | **conditional** |
| 置信度 | 0.042 |
| 风险敞口 | 1.000 |
| 加权保障度 | 0.042 |

**判定理由**

- 证据不足：加权保障度 assurance=0.042 < 0.70，未测项或弱证据占比较高，不能直接放行
- 风险项 1 个：EGRESS_UNREGISTERED_THIRD_PARTY(E1,c=0.90)
- 非阻断策略项：EGRESS_UNREGISTERED_THIRD_PARTY；已计入敞口，必须由最小权限策略约束并通过回放/回滚

## 2. 证据清单

共 **2** 条；按等级：E1=1 / E2=1 / E3=0；按类别：CRED=0 / UNAUTH=0 / EGRESS=2。

| 编号 | 检查项 | 等级 | 置信度 | raw_ref | 说明 |
|---|---|---|---|---|---|
| E-RT-A2-E1-001 | EGRESS_UNREGISTERED_THIRD_PARTY | E1 | 0.900 | materials/shadownet/runs/dcs-routing-enterprise-card-c5/flows.jsonl#flow=3 | host=signal.auto.mydlink.com https://signal.auto.mydlink.com:443 class=unknown signals=dns,tcp via=dns-correlation rule=unregistered-third-party flows=28 |
| E-RT-A2-E2-002 | EGRESS_UNREGISTERED_THIRD_PARTY | E2 | 0.700 | materials/shadownet/runs/dcs-routing-enterprise-card-c5/flows.jsonl#flow=7 | host=ntp1.dlink.com udp://ntp1.dlink.com:123 class=unknown signals=dns,udp via=dns-correlation rule=unregistered-third-party-udp flows=36 |

## 3. 策略

| 项 | 值 |
|---|---|
| 粒度 | fqdn |
| 载体 | acl |
| 规则条数 | 2 |
| ASN 回退 | False |
| 回滚引用 | nft delete table inet admission_e43920e6 |

```text
permit tcp any host signal.auto.mydlink.com eq 443
permit udp any host ntp1.dlink.com eq 123
```

## 4. 口径与限制

- 本报告含 E1/E2 证据；实测结论必须带报文/响应原文 raw_ref。
- 阈值/置信度为 provisional，锚点集校准前不得写入材料指标。
