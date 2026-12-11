# P0-06 运行期策略共识

本目录从三台固件各自的 3 次独立重置证据生成运行期策略包。生成器复用
`src.shadownet.stability` 的稳定性门禁和 `src.policy.build_consensus_policy`
的端点交集、短租约与扩张审批规则。

## 当前结果

| 固件 | 来源 run | 自动 permit | 观测记录 | approval |
|---|---|---:|---:|---|
| DCS-960L | `dcs-reset-360-1/2/3` | 0 | 6 | `not_requested` |
| DIR-825E | `dir825e-reset-360-1/2/3` | 0 | 3 | `not_requested` |
| DIR-868L | `dir868l-reset-360-1/2/3` | 0 | 9 | `not_requested` |

三台设备在 360 秒稳定性窗口中稳定的都是网络发现流量，例如 NBNS、SSDP、
mDNS 和广播；这些流量没有成功响应、目标是私有/广播/多播地址，或命中测试
基础设施地址。因此本轮外部 permit 集合为空，策略选择 fail-closed，不把测试
探针和多播发现误写成最小权限放行。

每个目录包含：

- `consensus.json`：策略、观测、来源 run 哈希、稳定性摘要、租约和限制；
- `policy.json`：可直接消费的 ACL 策略摘要；
- `rollback.json`：回滚引用和未执行状态；
- `manifest.sha256`：上述文件的 SHA-256；发生撤销后增加 `revocation.json`。

## 关键口径

- 只有“设备源 + 成功响应 + FQDN/全球单播目的”的稳定端点才会自动进入
  permit。
- 测试宿主、probe、sink、私有地址、广播、多播、无响应地址只进入观测记录。
- 策略租约最长 24 小时；未在全部三轮出现的端点默认不自动放行，扩张必须
  人工批准。
- `consume_policy_consensus_bundle()` 在消费前校验 manifest、fingerprint、
  租约和撤销状态；过期或撤销后拒绝返回策略。
- `rollback.json` 必须绑定策略 fingerprint、来源 run 和完整规则列表；
  空规则策略没有回滚命令，非空规则策略必须包含回滚引用。
- 当前三份策略均未下发到真实交换机或物理网络，`network_application.status`
  明确为 `not_applied`。
- 本轮没有发生真实人工扩张审批；审批与无审批拒绝行为由定向测试覆盖，不得
  写成“真实人工审批已完成”。
- 撤销操作会写本地 `revocation.json` 并更新 manifest，属于包内审计证据；
  真正网络撤销还需由外部执行器完成，当前未验证。

## 复现

```powershell
.\.venv\Scripts\python.exe -m src.shadownet.stability `
  --run materials/shadownet/runs/dir868l-reset-360-1 `
  --run materials/shadownet/runs/dir868l-reset-360-2 `
  --run materials/shadownet/runs/dir868l-reset-360-3 `
  --out materials/shadownet/policy-consensus/dir-868l-p0-06 `
  --policy-consensus `
  --firmware-id DIR-868L `
  --rollback-ref "nft delete table inet admission_p0_06_dir868l"
```

验证：

```powershell
.\.venv\Scripts\python.exe -m pytest -q tests/test_policy.py tests/test_shadownet_stability.py
```

该产物只证明三道运行期门禁、来源绑定、fail-closed 策略生成、消费时租约/
撤销校验和回滚计划绑定；不代表固件安全，也不代表物理网络下发、真实网络
回滚、跨设备泛化或真实人工审批完成。
