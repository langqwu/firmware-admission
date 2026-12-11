# 入网体检报告：R3

> **S1 状态：`not_passed`，判定 `reject`，9 项检查已无 `not_tested`。**
>
> `CRED_DEFAULT_ADMIN_WEB` 为 `found`：`POST /jsonrpc` 在 `admin:admin` Digest
> 认证后返回 HTTP 200，错误口令返回 401；`EGRESS_UNREGISTERED_THIRD_PARTY` 仍为
> `found`：受控 WAN 捕获到设备多次解析 `pool.ntp.org`。Critical E1 默认口令触发
> 硬拒绝，因此本样例不是产品 pass。

## 1. 结论

| 项 | 值 |
|---|---|
| 厂商 / 型号 | D-Link / DIR-825E |
| 固件版本 | 3.0.3 |
| 判定 | **reject** |
| 置信度 | 0.987 |
| 风险敞口 | 0.170 |
| 加权保障度 | 0.987 |

**判定理由**

- 红线：CRED_DEFAULT_ADMIN_WEB（Critical）为 E1 确认风险，直接拒绝
- 风险项 2 个：CRED_DEFAULT_ADMIN_WEB(E1,c=0.95)；EGRESS_UNREGISTERED_THIRD_PARTY(E2,c=0.70)

## 2. 证据清单

共 **2** 条；按等级：E1=1 / E2=1 / E3=0；按类别：CRED=1 / UNAUTH=0 / EGRESS=1。

| 编号 | 检查项 | 等级 | 置信度 | raw_ref | 说明 |
|---|---|---|---|---|---|
| E-PROBE-CRED_DEFAULT_ADMIN_WEB-001 | CRED_DEFAULT_ADMIN_WEB | E1 | 0.950 | materials/runtime-probes/R3/negative-01/c5-auth/raw/http/credentials.json#digest=/jsonrpc | 默认凭据 admin:admin 通过 Digest 获得 HTTP 200 |
| E-PROBE-EGRESS_UNREGISTERED_THIRD_PARTY-001 | EGRESS_UNREGISTERED_THIRD_PARTY | E2 | 0.700 | materials/runtime-probes/R3/negative-01/raw/egress.json | host=pool.ntp.org udp://pool.ntp.org:53 在受控 WAN 中出现未登记外联 |

## 3. 严格检查结果

| 检查项 | 状态 | probe | raw_ref | observed / reason |
|---|---|---|---|---|
| CRED_DEFAULT_ADMIN_WEB | found | default-web-credentials | materials/runtime-probes/R3/negative-01/c5-auth/raw/http/credentials.json | POST /jsonrpc 的未认证请求返回 401；admin:admin 通过 Digest 获得 HTTP 200；错误口令仍返回 401 |
| CRED_DEFAULT_SERVICE_LOGIN | clear | service-ports-closed | materials/runtime-probes/R3/negative-01/raw/services.json | 3 个服务端口均明确拒绝连接 |
| CRED_HARDCODED_SECRET | clear | rootfs-hardcoded-secret-scan | materials/runtime-probes/R3/negative-01/raw/static-secrets.json | 扫描 rootfs 后产出 1 条 E3，其中硬编码密钥 0 条 |
| EGRESS_FIXED_CLOUD_ENDPOINT | clear | controlled-wan-capture | materials/runtime-probes/R3/negative-01/raw/egress.json | WAN 采集 208.811 秒，观察到设备发帧 120、回帧 129，1 个归属域名 |
| EGRESS_PLAINTEXT_CHANNEL | clear | controlled-wan-capture-plaintext | materials/runtime-probes/R3/negative-01/raw/egress.json | 观察到 0 条 HTTP/80 外联 flow |
| EGRESS_UNREGISTERED_THIRD_PARTY | found | controlled-wan-capture-allowlist | materials/runtime-probes/R3/negative-01/raw/egress.json | 未登记域名 1 个: pool.ntp.org |
| UNAUTH_COMMAND_EXEC | clear | non-destructive-command-injection | materials/runtime-probes/R3/negative-01/raw/http/command-injection.json | 完成 4 个非破坏性注入请求，未回显探针标记 |
| UNAUTH_INFO_DISCLOSURE | clear | unauth-sensitive-paths | materials/runtime-probes/R3/negative-01/raw/http/info-disclosure.json | 完成 5 个候选敏感路径探测，未发现可读敏感字段 |
| UNAUTH_MGMT_ENDPOINT | clear | unauth-management-paths | materials/runtime-probes/R3/negative-01/raw/http/management.json | 完成 6 个候选接口负向请求，均拒绝或匹配统一错误模板 |

## 4. 策略

| 项 | 值 |
|---|---|
| 粒度 | fqdn |
| 载体 | acl |
| 规则条数 | 1 |
| ASN 回退 | False |
| 回滚引用 | remove admission contract R3 |

```text
deny udp any host pool.ntp.org eq 53
```

设备判定为 `reject`，因此契约不生成任何 `permit`。ACL/MUD 中的规则是
对已识别风险端点的阻断规则，不是准入放行授权；实际准入动作以
`admission.json.decision.verdict=reject` 为准。

## 5. 口径与限制

- 本报告含 E1/E2 证据；实测结论必须带报文/响应原文 raw_ref。
- 阈值/置信度为 provisional，锚点集校准前不得写入材料指标。
- `admin:admin` 是运行设备实际接受的默认管理凭据；该 E1 结果是 Critical 硬拒绝，
  不能用初始化向导未展示 HTML 表单为由降级。
- `pool.ntp.org` 仍按未登记第三方记录。即使场景决定允许公共 NTP，也必须先登记
  allowlist 并说明政策依据，不能删除原始报文后再重判。
