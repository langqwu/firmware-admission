# P0-01 风险场景卡与覆盖矩阵

本目录是 P0-01 的可复核产物，不是运行期实验结论。场景卡已拆成
“场景定义”和“真实执行回执”两层：只有回执满足卡片 SHA、执行规格指纹、
invariant、run_id 和非空 evidence_ref 约束时才计入覆盖。

- 场景卡源文件：`configs/scenarios/cards/`
- 校验与矩阵实现：`src/shadownet/risk_matrix.py`
- 定向测试：`tests/test_shadownet_risk_matrix.py`
- 人读矩阵：`materials/scenarios/coverage-matrix.md`
- 机器可读矩阵：`materials/scenarios/coverage-matrix.json`

## 当前覆盖

首批 11 张场景卡覆盖七个风险维度：

1. 入网引导
2. 解析与时间
3. 路由与分段
4. 东西向访问
5. 生命周期
6. 服务异常
7. 观测稳定性

P0 门禁当前只要求可以由 P0-03/P0-04 闭环的场景：

- `onboarding-static-ipv4`
- `routing-enterprise-dual-zone`
- `stability-triple-reset`

依赖 P1 能力的 DHCP/IPv6、DNS/WAN 扰动、东西向、服务异常和生命周期卡
只在 P1 门禁生效。三张 P0 必需卡均已通过严格回执校验，P0 场景覆盖为
**3/3**：

- `onboarding-static-ipv4`：DCS-960L 设备源 `192.168.0.20` 访问固定云/NTP，
  并进入企业 forward default-deny；
- `routing-enterprise-dual-zone`：DCS 设备源验证未登记云外联阻断，受控客户端
  验证更新允许路径与管理拒绝路径，不把探针行为混写为设备主动行为；
- `stability-triple-reset`：DIR-868L 三次独立冷启动，端点 Jaccard=1.0、
  策略变化 0。

机器可读结论见 `materials/scenarios/p0-runtime-coverage.json`。场景卡定义和
execution spec 的存在仍不等于物理设备行为已经验证。

## 场景卡字段

每张卡必须包含：

- `card_id`、`version`、`base_scenario`、`purpose`
- `risk_dimensions`
- `required_at_gates`（`P0` / `P1`）
- `execution_ready` 与 `blocked_by`
- `duration_s`
- `preconditions`
- `traffic.allow` 与 `traffic.deny`
- `faults`（含可执行参数）
- `assertions`（独立策略/漂移/服务断言；只有 `risk_check` 可引用 9 个检查项）
- `invariants`
- `failure_outcome`
- `related_tasks`

卡文件使用 UTF-8 和 LF。文件内容的 SHA-256 会进入矩阵和命令计划元数据。
每张卡还生成 execution spec；execution spec 固定包含：

- 卡文件 SHA-256 与语义摘要；
- 基础场景 YAML 原始 SHA-256；
- 规范化 `Scenario` 配置 SHA-256；
- 卡专属基线计划 SHA-256；
- run_id、门禁、执行就绪状态和阻塞任务。

修改基础 campus/enterprise YAML、卡语义或计划都会改变 execution spec，
旧回执随之失效。

## 复现

```powershell
.\.venv\Scripts\python.exe -m pytest -q tests\test_shadownet_risk_matrix.py `
  --basetemp=output/pytest-S01-risk

.\.venv\Scripts\python.exe -m src.shadownet.risk_matrix `
  --cards-dir configs/scenarios/cards `
  --scenario-dir configs/scenarios `
  --out materials/scenarios/coverage-matrix.md `
  --json-out materials/scenarios/coverage-matrix.json `
  --run-id p0-01-baseline
```

矩阵和基线命令计划哈希在相同输入下逐字一致。

## 下游接口

`build_coverage_matrix()` 生成分阶段覆盖矩阵；`assess_card_execution()`
接收结构化 `CardExecutionReceipt`，不接受裸 `card_id`。回执至少包含：

```text
card_id
card_sha256
run_id
execution_status
invariant_results
evidence_refs
config_fingerprint
run_dir
run_manifest_sha256
invariant_evidence
assertion_results
```

`run_dir` 只能位于 `output/` 或 `materials/shadownet/runs/`，且必须包含固定的
`card-run.json`。manifest 要绑定卡 ID、版本、卡 SHA、执行规格 SHA、基础场景
哈希、有效配置哈希、计划哈希、run_id、invariant 与 assertion 证据映射。
每个 assertion 结果必须是：

```json
{
  "status": "pass",
  "evidence_refs": ["flows.jsonl"],
  "observed": {"result": "allow-path-reachable"}
}
```

`status` 只允许 `pass/fail/not_tested`，只有全部为 `pass` 才计入覆盖。
证据必须是 run_dir 内已声明类型和扩展名的文件，SHA-256 必须与 manifest
一致，并进一步按类型校验内容：pcap 必须能由现有抓包解析器得到 flow；
flows/log 必须是结构正确的 JSONL；outcomes 复用严格 outcomes 加载器；
static evidence 必须符合证据条目 schema。任意外部路径、任意文本冒充证据、
未登记文件、跨 run 证据或篡改证据均被拒绝。

任一门禁必需场景缺失、未就绪、manifest 缺失、卡片 SHA/规格指纹不匹配、
execution manifest 不是 success、invariant/assertion 未通过、observed 为空、
证据结构或哈希不一致时，
`coverage_satisfied=false`，P0-02 的最终判定不得为 pass。

## 边界

- 当前只证明场景定义、执行规格、分阶段覆盖关系、基础场景/有效配置/计划哈希
  和回执校验契约可复现。
- 三张 P0 卡均为 `execution_ready=true`，且已有通过严格读取器的
  `card-run.json`；企业卡必须分开陈述设备源云外联证据与受控客户端 forward
  路径证据。
- P1 其他卡仍为未就绪，其故障注入由 P1-01 至 P1-04 逐项落地后才能产生真实
  执行回执。
- 场景卡合法不等于网络行为已验证，也不等于设备安全。
