# Pass v2 六门槛与三维证据坐标

本目录保存 Pass v2 的输入模板、示例证据和说明。Pass v2 不替代
`src.exposure` 的敞口计算，只决定一次原始判定是否仍有资格保持 `pass`。

## 当前模板的含义

`context.template.json` 使用 schema
`firmware-admission.pass-gate-context/2`，引用同一目录下的
`example-evidence/`。该示例用于验证加载器、证据结构和错误处理，**不是一次
固件实测，也不能用于证明任何设备可放行**：

- 场景执行目录为空，P0 场景覆盖率为 `0.0`。
- 环境为 `stub`，用户态和目标服务均明确记录为未到达。
- replay 与 rollback 的 raw 状态为 `failed`，没有被包装成成功结果。
- 身份门引用 `example-evidence/contract/`，它是 DCS 契约结构的自包含冻结
  样例；不表示本模板中的占位固件就是该 DCS 固件。

因此模板可以加载，但最终结果只能是 `conditional` 或 `reject`，不能产生
`pass`。

## 三维证据坐标

```text
(证据等级, 环境保真度, 场景覆盖率)
```

- 证据等级：当前证据集合中的最强等级；没有阳性证据时为 `null`，不臆造 E1。
- 环境保真度：`static`、`stub`、`firmae`、`physical`，默认只有
  `firmae/physical` 能满足 pass。
- 场景覆盖率：P0/P1 门禁中，带合法执行回执的必需场景数 / 全部必需场景数。

## 六门槛

| 门槛 | 失败后的状态 | 核心证据 |
|---|---|---|
| 制品完整性 | conditional | 固件来源、SHA-256、制品 manifest |
| 环境保真度 | conditional | 用户态 raw、目标服务 raw、环境类型 |
| 场景覆盖 | conditional/reject | S01 结构化执行回执 |
| 行为稳定 | conditional | 至少三次独立重置、JSONL、Jaccard、关键服务 |
| 身份与策略来源 | conditional/reject | manifest 有效契约、MUD 独立复核、审批、生命周期 |
| 确定性与回滚 | conditional/reject | Critical E1/E2、not_tested、策略回放、回滚 |

## 9 项检查的 hard-only 收敛口径

只有以下项目保持为最终 pass 的硬阻断：

- `CRED_DEFAULT_ADMIN_WEB`
- `CRED_DEFAULT_SERVICE_LOGIN`
- `CRED_HARDCODED_SECRET`
- `UNAUTH_MGMT_ENDPOINT`
- `UNAUTH_COMMAND_EXEC`
- `UNAUTH_INFO_DISCLOSURE`
- `EGRESS_PLAINTEXT_CHANNEL`

`EGRESS_FIXED_CLOUD_ENDPOINT` 和 `EGRESS_UNREGISTERED_THIRD_PARTY` 允许以
`found` 参与计算，但仍计入风险敞口，并且必须全部已测试、由最小权限策略约束、
策略回放和回滚成功；任一条件失败仍降为 `conditional`。任何 `not_tested`
都不能产生 pass。

执行规则：

1. 原始 `ExposureResult` 不是 `pass` 时，Pass v2 永远不会升级判定。
2. 原始判定为 `pass` 但任一门槛失败，最终只能降为 `conditional` 或 `reject`。
3. 场景执行回执存在伪造、manifest 不匹配或证据结构非法时直接 `reject`。
4. 六个门槛都必须带可追溯文件引用；加载上下文时会重新计算 SHA-256。
5. 所有引用必须限制在 `evidence_root` 内，并拒绝绝对路径、反斜杠、`..`、
   symlink、junction 和硬链接。

## v2 证据文件

| 文件 | schema | 说明 |
|---|---|---|
| `artifact-manifest.json` | `firmware-admission.artifact-manifest/1` | 固件路径、来源 URL、SHA-256 和制品集合 |
| `environment.json` | `firmware-admission.environment-evidence/1` | 环境保真度和服务汇总，必须引用 raw |
| `userland.json` | `firmware-admission.userland-evidence/1` | 用户态是否到达的原始观察 |
| `service.json` | `firmware-admission.service-probe/1` | 单个服务的 host/port/protocol/reachable 原始观察 |
| `stability.json` | `firmware-admission.stability-evidence/1` | 三次重置的汇总，必须与每个 JSONL 逐项一致 |
| `run-*.jsonl` | `firmware-admission.stability-run/1` | 每次独立重置的端点集合和关键服务观察 |
| `identity.json` | `firmware-admission.identity-evidence/1` | 契约目录、冲突和评估时间 |
| `security.json` | `firmware-admission.security-rollback-evidence/1` | replay/rollback 汇总和 raw 引用 |
| `replay.json` | `firmware-admission.security-run/1` | 策略回放的命令、状态、观察和计数 |
| `rollback.json` | `firmware-admission.security-run/1` | 回滚的命令、状态、移除数和基线不变量 |

身份门不会信任 provenance 中自报的 `signature.verified` 或
`device_binding.verified`。加载器会验证契约 manifest，重算 MUD/ACL 制品哈希，
再调用 S02 的 `assess_mud_trust()` 独立复核 CMS、trust anchor、设备证书和
生命周期。权限扩张还要求结构化审批文件。

## 本地验证

```powershell
.\.venv\Scripts\python.exe -c "from src.contract import verify_manifest; from src.pass_gate import load_pass_gate_context; c=load_pass_gate_context('materials/pass-gate/context.template.json'); print('contract_manifest', verify_manifest('materials/pass-gate/example-evidence/contract')); print('loaded', True, 'coverage', c.scenario_coverage.coverage_satisfied, 'fidelity', c.environment_fidelity.value)"
```

预期输出包含：

```text
contract_manifest True
loaded True coverage False fidelity stub
```

`load_pass_gate_context()` 成功只表示模板通过结构化加载和哈希验证，不表示
固件通过准入。生产 verdict 必须调用 `evaluate_pass_gate_from_path()`，每次从
context 文件重新加载全部证据；不存在可由调用方构造或 `dataclasses.replace()`
保留的可信对象入口。

## 真实输入生成要求

复制模板后必须替换为当次固件的真实产物：

1. 用真实固件文件和来源 URL 重建 `artifact-manifest.json`。
2. 用当次 FirmaE/物理设备运行的 raw 结果生成 environment、stability 和
   security 文件，不得把失败状态改成成功。
3. 用 S01 执行器生成 `scenario_run_dirs` 和合法 `card-run.json`。
4. 用真实契约包和审批记录完成身份门。
5. 只有六个门槛全部通过，且原始 `ExposureResult` 本身为 `pass`，最终才可能
   保持 `pass`。

## CLI 示例

```powershell
.\.venv\Scripts\python.exe -m src.report `
  --evidence materials\shadownet\runs\dcs-runtime\evidence.json `
  --firmware-id A2 `
  --vendor D-Link `
  --model DCS-960L `
  --version 1.07.102 `
  --sha256 7cf0fbc9ba0071677fe3cf0b5e7c951e28c1709fed4c946951dd896ff48d9130 `
  --outcomes materials\runtime-probes\R3\negative-01\outcomes.json `
  --pass-gate-context <真实生成的非模板上下文> `
  --output output\pass-gate\report.md
```
