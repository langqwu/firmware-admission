> **注意**：本次为 stub 自测流量（探测由本工具发出），判定仅用于验证流水线可用，不作为该设备的结论。

# 入网体检报告：A2

## 1. 结论

| 项 | 值 |
|---|---|
| 厂商 / 型号 | D-Link / DCS-960L |
| 固件版本 | 1.07.102 |
| 判定 | **conditional** |
| 置信度 | 0.900 |
| 风险敞口 | 1.000 |
| 加权保障度 | 0.197 |

**判定理由**

- 下限：EGRESS_PLAINTEXT_CHANNEL（High）为 E1 风险，至少条件放行
- 证据不足：加权保障度 assurance=0.197 < 0.60，未测项或弱证据占比较高，不能直接放行
- 风险项 2 个：EGRESS_FIXED_CLOUD_ENDPOINT(E1,c=0.90)；EGRESS_PLAINTEXT_CHANNEL(E1,c=0.90)

## 2. 证据清单

共 **2** 条；按等级：E1=2 / E2=0 / E3=0；按类别：CRED=0 / UNAUTH=0 / EGRESS=2。

| 编号 | 检查项 | 等级 | 置信度 | raw_ref | 说明 |
|---|---|---|---|---|---|
| E-RT-A2-E1-001 | EGRESS_FIXED_CLOUD_ENDPOINT | E1 | 0.900 | materials/shadownet/runs/e2e-campus/flows.jsonl#flow=1 | host=api.vendor.example http://api.vendor.example:80 class=allowed signals=app_response,dns,http_request,tcp rule=cloud-endpoint-observed flows=7 |
| E-RT-A2-E1-002 | EGRESS_PLAINTEXT_CHANNEL | E1 | 0.900 | materials/shadownet/runs/e2e-campus/flows.jsonl#flow=1 | host=api.vendor.example http://api.vendor.example:80 class=allowed signals=app_response,dns,http_request,tcp rule=plaintext-http flows=7 |

## 3. 策略

| 项 | 值 |
|---|---|
| 粒度 | fqdn |
| 载体 | acl |
| 规则条数 | 1 |
| ASN 回退 | False |
| 回滚引用 | nft delete table inet admission_c2d07ade |

```text
permit tcp any host api.vendor.example eq 80
```

## 4. 口径与限制

- 本报告含 E1/E2 证据；实测结论必须带报文/响应原文 raw_ref。
- 阈值/置信度为 provisional，锚点集校准前不得写入材料指标。
