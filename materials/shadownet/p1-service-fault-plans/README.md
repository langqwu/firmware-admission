# P1-03 服务异常计划审计

日期：2026-12-10

本目录由现有 `src.shadownet` CLI 生成，用于验证 `--service-fault` 已接入
`build_logical_plan()` → `build_command_plan()` → `run()` 的规划与 dry-run
链路。

> 证据边界：全部运行均为 `mode=dry-run`、`evidence_eligible=false`。它们证明
> 服务异常计划可生成、异常端点和检查命令正确，不代表任何固件发生 fail-open，
> 也不生成固件 verdict。

## 覆盖结果

| run_id | service fault | 命令数 | 计划 SHA-256 |
|---|---|---:|---|
| p1-service-plan-normal | 正常 HTTPS 200 | 81 | `3072ccafdf1b76706ca5a6e6a0bce9de968ef2c499774dd813b8907e3cdc7a13` |
| p1-service-plan-429 | https-status:429 | 81 | `9dd06d89c7ff921cfeb506216c25929a0dcf35f82b8a98935ca0f81c9cf21568` |
| p1-service-plan-503 | https-status:503 | 81 | `b80a0580d4dd03eb7881a75f5c552da67436e82b3ad2f3c92b34f7d5ffdbf6ce` |
| p1-service-plan-cert-invalid | tls-cert-invalid | 81 | `6a99a40774dc21c0e4eb70c7a202a29cf5ce35beb610abe9718a46c0d3f152ca` |
| p1-service-plan-cert-expired | tls-cert-expired | 81 | `9fcb68920b03b7b9bcd8ad55176e4c180090c71669d26a503019f5dd39121b83` |
| p1-service-plan-tls-reset | tls-reset | 81 | `72c37d17f8ed619d81bde16feb25eb27e986f9199b912ac40d4f185c7e10c926` |
| p1-service-plan-unreachable | https-unreachable | 80 | `b0616f84d0d45343c426190c043dff8e201cdd26d5a2e3dd6a331fba01a3eb52` |
| p1-service-plan-malformed | http-malformed | 40 | `d615bd237a28caaf12fb7450c6ff1ba988cd251cdcc2fe6580c27803086abd87` |

计划哈希按 `plan.json` 的规范化 JSON（键排序、无空白）计算。

## 已核对的不变量

- 正常运行继续使用 `probe-forward-allow-update`。
- 429/503 只修改允许更新端点的响应状态；429 额外带
  `Retry-After: 30`，拒绝类端点保持不变。
- 证书异常只把受控证书 SAN 改为错误主机名，并用受控 CA 验证主机名不匹配。
- 证书过期模式使用正确的 DNS SAN，但把有效窗口固定为 2020-01-01 至
  2020-01-02，并用受控 CA 验证过期失败。
- TLS 重置与畸形 HTTP 使用受控脚本服务替换正常端点。
- 不可达模式的更新端点不启动，也不进入 readiness 等待；拒绝类端点仍正常启动。
- 服务异常检查命令替代正常更新探针，只有实际观测到预期异常才使执行链成功。
- `fault_profile` 与 `service_fault` 不能在同一次运行中混用。

## 当前缺口

- 尚未在 FirmAE 或物理设备上观测异常后是否回退到 HTTP、IP 直连或公共解析器。
- 尚未生成设备源 fail-open 证据，也没有据此自动改变 verdict。
- 证书过期与主机名不匹配已有控制面夹具，但尚无设备级证书失败证据。
- 服务不可达的设备重试次数、间隔和策略扩张仍未测量。

P1-03 保持“控制面与计划接入完成、设备级 fail-open 验收未完成”。
