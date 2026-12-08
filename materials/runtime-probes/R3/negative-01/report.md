# 入网体检报告：R3

> **S1 状态：`not_passed`，存在 instrumentation blocked。**
>
> `CRED_DEFAULT_ADMIN_WEB` 为 `not_tested`：设备停在初始化向导，没有可提交口令的
> 登录表单；`EGRESS_UNREGISTERED_THIRD_PARTY` 为 `found`：受控 WAN 捕获到设备
> 多次解析 `pool.ntp.org`。因此这不是产品 pass，也不能用 allowlist 或判据调整抹平。

## 1. 结论

| 项 | 值 |
|---|---|
| 厂商 / 型号 | D-Link / DIR-825E |
| 固件版本 | 3.0.3 |
| 判定 | **conditional** |
| 置信度 | 0.846 |
| 风险敞口 | 0.170 |
| 加权保障度 | 0.846 |

**判定理由**

- 风险项 1 个：EGRESS_UNREGISTERED_THIRD_PARTY(E2,c=0.70)

## 2. 证据清单

共 **1** 条；按等级：E1=0 / E2=1 / E3=0；按类别：CRED=0 / UNAUTH=0 / EGRESS=1。

| 编号 | 检查项 | 等级 | 置信度 | raw_ref | 说明 |
|---|---|---|---|---|---|
| E-PROBE-EGRESS_UNREGISTERED_THIRD_PARTY-001 | EGRESS_UNREGISTERED_THIRD_PARTY | E2 | 0.700 | materials/runtime-probes/R3/negative-01/raw/egress.json | host=pool.ntp.org udp://pool.ntp.org:53 在受控 WAN 中出现未登记外联 |

## 3. 严格检查结果

| 检查项 | 状态 | probe | raw_ref | observed / reason |
|---|---|---|---|---|
| CRED_DEFAULT_ADMIN_WEB | not_tested |  |  | 完成 3 个入口探测，但未发现可提交口令的登录表单；不能把“未出现表单”记为默认口令 clear |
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
permit udp any host pool.ntp.org eq 53
```

## 5. 口径与限制

- 本报告含 E1/E2 证据；实测结论必须带报文/响应原文 raw_ref。
- 阈值/置信度为 provisional，锚点集校准前不得写入材料指标。
