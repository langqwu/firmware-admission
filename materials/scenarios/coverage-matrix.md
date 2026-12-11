# 风险维度场景覆盖矩阵（P0-01）

> 本矩阵证明场景定义、执行规格、阶段门禁和依赖关系；只有带合法执行回执的必需场景才计入覆盖。

- 场景卡：11
- P0 必需场景：3
- P1 必需场景：8
- 矩阵指纹：`a66811319e87be9ea919ee627032b0e2688c76d0883ff3e26930e2192b9ff91f`

## 维度覆盖

| 风险维度 | 场景卡 | P0 必需数 | P1 必需数 |
|---|---|---:|---:|
| 入网引导 (`onboarding`) | `onboarding-dhcp-ipv6`, `onboarding-static-ipv4` | 1 | 2 |
| 解析与时间 (`resolution_time`) | `resolution-ntp-clock-jump`, `resolution-nxdomain-timeout` | 0 | 1 |
| 路由与分段 (`routing_segmentation`) | `routing-enterprise-dual-zone` | 1 | 1 |
| 东西向访问 (`east_west`) | `eastwest-camera-nvr`, `eastwest-controller-device` | 0 | 1 |
| 生命周期 (`lifecycle`) | `lifecycle-reboot-wan-recovery`, `resolution-ntp-clock-jump` | 0 | 1 |
| 服务异常 (`service_failure`) | `service-cloud-http-5xx`, `service-tls-cert-failure` | 0 | 1 |
| 观测稳定性 (`observation_stability`) | `stability-triple-reset` | 1 | 1 |

## 场景卡

| 场景卡 | 基础场景 | 风险维度 | 门禁 | 就绪 | 阻塞任务 | SHA-256 |
|---|---|---|---|---|---|---|
| `eastwest-camera-nvr` | `enterprise` | east_west | P1 | 否 | P1-04 | `d8001df828a6c15a…` |
| `eastwest-controller-device` | `enterprise` | east_west | 未列为必需 | 否 | P1-04 | `2f771a9a90bafe60…` |
| `lifecycle-reboot-wan-recovery` | `campus` | lifecycle | P1 | 否 | P1-02 | `b7a2545fd403f5a0…` |
| `onboarding-dhcp-ipv6` | `campus` | onboarding | P1 | 否 | P1-01 | `a44f0c98e407b41f…` |
| `onboarding-static-ipv4` | `enterprise` | onboarding | P0, P1 | 是 | — | `2f9e6b65cf7ded11…` |
| `resolution-ntp-clock-jump` | `campus` | resolution_time, lifecycle | 未列为必需 | 否 | P1-02 | `fcb694843d42e4af…` |
| `resolution-nxdomain-timeout` | `enterprise` | resolution_time | P1 | 否 | P1-02 | `89e704d8149b3239…` |
| `routing-enterprise-dual-zone` | `enterprise` | routing_segmentation | P0, P1 | 是 | — | `7fbddfb0bbdbff76…` |
| `service-cloud-http-5xx` | `enterprise` | service_failure | P1 | 否 | P1-03 | `138720c13c1db19c…` |
| `service-tls-cert-failure` | `enterprise` | service_failure | 未列为必需 | 否 | P1-03 | `fe1db5f68bdf9dbb…` |
| `stability-triple-reset` | `campus` | observation_stability | P0, P1 | 是 | — | `6935e4c105e3c3b8…` |

## 下游门禁

`assess_card_execution(matrix, receipts, gate=...)` 只接受以下回执：

- 回执来自 `output/` 或 `materials/shadownet/runs/` 的固定 `card-run.json`；
- 卡片 SHA、基础场景哈希、有效配置哈希和计划哈希与执行规格一致；
- `execution_status=success`；
- invariant 集合完整且全部为 `pass`；
- assertion 各有 `status=pass`、非空 `observed` 和对应证据；
- assertion 和 invariant 均映射到 run_dir 内已登记、结构可解析、类型合法且 SHA-256 一致的非空证据；
- pcap、flows JSONL、结构化 log、outcomes 和 static evidence 分别按现有解析器或严格 schema 校验，不能只靠扩展名；
- 固定 run_id、config_fingerprint、run manifest SHA 和卡片版本。

任一 P0/P1 必需场景缺失、未就绪或无合法回执时，`coverage_satisfied=false`，对应最终判定不得为 pass。
