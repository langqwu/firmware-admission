# 入网体检报告：A2

## 1. 结论

| 项 | 值 |
|---|---|
| 厂商 / 型号 | D-Link / DCS-960L |
| 固件版本 | 1.07.102 |
| 判定 | **reject** |
| 置信度 | 0.900 |
| 风险敞口 | 0.932 |
| 加权保障度 | 0.341 |

**判定理由**

- 红线：CRED_DEFAULT_ADMIN_WEB（Critical）为 E1 确认风险，直接拒绝
- 证据不足：加权保障度 assurance=0.341 < 0.60，未测项或弱证据占比较高，不能直接放行
- 风险项 4 个：CRED_DEFAULT_ADMIN_WEB(E1,c=0.90)；UNAUTH_MGMT_ENDPOINT(E2,c=0.70)；UNAUTH_INFO_DISCLOSURE(E2,c=0.70)；EGRESS_UNREGISTERED_THIRD_PARTY(E1,c=0.90)

## 2. 证据清单

共 **7** 条；按等级：E1=2 / E2=3 / E3=2；按类别：CRED=1 / UNAUTH=4 / EGRESS=2。

| 编号 | 检查项 | 等级 | 置信度 | raw_ref | 说明 |
|---|---|---|---|---|---|
| E-A2-0001 | UNAUTH_MGMT_ENDPOINT | E3 | 0.300 | etc/httpd.ini:2 | 静态发现接口 /hnap/hnap_service；鉴权状态未验证，需影子设备实测 TODO(measure) |
| E-A2-0002 | UNAUTH_MGMT_ENDPOINT | E3 | 0.300 | usr/sbin/eventd@0x22690 | 静态发现接口 /cgi-bin/lang；鉴权状态未验证，需影子设备实测 TODO(measure) |
| E-A2-E1-0001 | CRED_DEFAULT_ADMIN_WEB | E1 | 0.900 | materials/firmae/dcs_login_home_headers.txt:1 | DCS-960L 1.07.102 影子设备；HTTP Basic admin/空口令返回 200，/home.asp 返回 38,782 字节管理页；默认口令实测复现 |
| E-A2-E2-0001 | UNAUTH_MGMT_ENDPOINT | E2 | 0.700 | materials/firmae/dcs_login_hnap.txt:1 | DCS-960L 1.07.102 影子设备；未认证 GET /HNAP1/ 返回 200 与 GetDeviceSettingsResponse；单次请求，未形成完整利用链 TODO(measure) |
| E-A2-E2-0002 | UNAUTH_INFO_DISCLOSURE | E2 | 0.700 | materials/firmae/dcs_login_hnap.txt:1 | 未认证 HNAP 响应泄露型号/固件/硬件/MAC（DCS-960L / A1 / 1.07 / 52:54:00:12:34:56）；单次请求 TODO(measure) |
| E-RT-A2-E2-001 | EGRESS_UNREGISTERED_THIRD_PARTY | E2 | 0.700 | materials/shadownet/runs/dcs-runtime/flows.jsonl#flow=3 | host=ntp1.dlink.com udp://ntp1.dlink.com:123 class=unknown signals=dns,udp via=dns-correlation rule=unregistered-third-party-udp flows=92 |
| E-RT-A2-E1-002 | EGRESS_UNREGISTERED_THIRD_PARTY | E1 | 0.900 | materials/shadownet/runs/dcs-runtime/flows.jsonl#flow=41 | host=signal.auto.mydlink.com https://signal.auto.mydlink.com:443 class=unknown signals=dns,peer_reply,tcp,udp via=dns-correlation rule=unregistered-third-party flows=61 |

## 3. 策略

| 项 | 值 |
|---|---|
| 粒度 | fqdn |
| 载体 | acl |
| 规则条数 | 2 |
| ASN 回退 | False |
| 回滚引用 | nft delete table inet admission_29ceb1f1 |

```text
permit tcp any host signal.auto.mydlink.com eq 443
permit udp any host ntp1.dlink.com eq 123
```

## 4. 口径与限制

- 本报告含 E1/E2 证据；实测结论必须带报文/响应原文 raw_ref。
- 阈值/置信度为 provisional，锚点集校准前不得写入材料指标。
