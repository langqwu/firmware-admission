# 准入契约样例

本目录保存由 `src.contract` 生成的准入契约包。契约包把判定、证据、最小权限策略、MUD、回滚引用和文件哈希放进同一目录，供人工复核或后续 NAC 适配器消费。

## 契约结构

```text
admission.json      判定、场景、固件身份、有效期和审批状态
evidence.json       原始证据列表与 raw_ref
policy.mud.json     RFC 8520 v1 MUD JSON
policy.acl.json     规范化 ACL 策略意图
policy.provenance.json  策略来源、CMS 签名、设备绑定、生命周期与扩张许可
rollback.json       回滚引用
manifest.sha256     除自身外全部文件的 SHA-256
```

MUD 使用 RFC 8520 v1 的两个根对象：`ietf-mud:mud` 与
`ietf-access-control-list:acls`。`validate_mud_structure` 会校验必需头字段、
HTTPS MUD URL、ACL/ACE 名称与引用、ACL 类型、TCP/UDP 协议、端口、
DNS/IP 远端方向及 `direction-initiated` 的使用位置。

该实现是本项目 MUD 输出契约的严格校验器，不是可加载任意 YANG 扩展模块的
通用编译器。`src.mud_signature` 额外校验 detached CMS 的 RFC 8520
`id-ct-mud` 内容类型、trust anchor、`digitalSignature` Key Usage、
可信设备证书中的 `id-pe-mudsigner` 绑定以及 `last-update/cache-validity`；
第三方扩展和真实网络设备下发仍需单独完成。

## 策略来源

`policy.provenance.json` 明确区分：

1. `manufacturer-mud`：厂商 MUD，必须有 `id-ct-mud` CMS、可信证书链、
   经 trust anchor 验证的设备证书绑定、有效生命周期和人工批准，才允许权限扩张。
2. `organization-policy`：组织内部策略，只有 `approval_status=approved`
   且 `last-update/cache-validity` 未进入 `refresh_due` 时才允许权限扩张。
3. `observed-recommendation`：由本项目观测流量生成的推荐策略，即使人工
   批准也只用于准入决策，MUD 仍保持推荐性质，不自动扩张权限。

未签名、签名失败、错误签发者、错误 `id-pe-mudsigner`、过期 MUD 或缺失设备
绑定均记录为不可扩张。默认生成的本项目 MUD 归类为观测推荐策略，不暗示厂商背书。
任何带 `permit` 的契约规则都必须先获得 `may_expand_permissions=true`；否则
契约生成直接拒绝，不会把待审批推荐规则写成 effective permit。`permit/deny`
ACL 规则会先经过严格语法解析；无法解析的 nft 片段、大小写或空白变体不会
被静默忽略。

`policy.provenance.json` 的 `artifacts` 记录 MUD URL、MUD、签名、trust anchor、
设备证书、ACL 和策略意图的 SHA-256，并记录验签使用的是原始字节还是规范化 JSON，
便于逐项复核。`cache-validity` 到期记录为 `refresh_due=true`，这是项目采用更严格
扩张门禁的结果，不等同于 RFC 要求立即删除全部策略。

## 生成

```bash
python -m src.contract \
  --evidence materials/shadownet/runs/dcs-runtime/evidence.json \
  --out materials/contracts/dcs-runtime \
  --firmware-id A2 \
  --vendor D-Link \
  --model DCS-960L \
  --version 1.07.102 \
  --sha256 7cf0fbc9ba0071677fe3cf0b5e7c951e28c1709fed4c946951dd896ff48d9130 \
  --source-url https://legacyfiles.us.dlink.com/DCS-960L/REVA/FIRMWARE/DCS-960L_REVA_FIRMWARE_1.07.102.zip \
  --scenario campus \
  --generated-at 2026-12-08T12:00:00+08:00 \
  --ttl-hours 24
```

如输入厂商 detached CMS，可追加：

```text
--mud-signature-url https://vendor.example/policy.p7s
--mud-signature-file <本地 policy.p7s>
--mud-trust-anchor <受控 CA PEM>
--mud-device-cert <含 id-pe-mudsigner 的设备证书 PEM>
--mud-original-file <厂商下载的原始 MUD JSON>
--mud-last-update 2026-12-08T12:00:00+08:00
--mud-policy-origin manufacturer-mud
--approval-status approved
```

`--mud-original-file` 用于保留厂商 MUD 的原始缩进和空白。提供该参数时，程序先
校验原始 JSON 与本次期望的 MUD 语义一致，再直接对原始字节验签并写入契约包；
不会在验签前重新序列化。

## 校验

```python
from src.contract import verify_manifest

assert verify_manifest("materials/contracts/dcs-runtime")
```

`verify_manifest` 不只逐行核对已出现文件，还要求契约目录与固定文件集合完全一致：

```text
admission.json
evidence.json
policy.acl.json
policy.mud.json
policy.provenance.json
rollback.json
manifest.sha256
```

缺失任一契约文件、manifest 行缺失/重复、额外文件、绝对路径或越界路径、
内容哈希变化都会返回 `False`。

## 边界

- MUD 只包含已发现的出向端点和协议，不把未知行为自动放行。
- `decision.verdict=reject` 时，契约不得携带任何 `permit`；ACL 输出 `deny`，
  MUD ACE 输出 `forwarding=drop`，且实际准入动作以 admission 的 reject 为准。
- IP 端点按 `/32` 输出；RFC 8520 对本地相关 IP 保持谨慎，网络管理员仍应人工 review。
- `admission.json` 中的审批状态默认是 `pending`，不得写成已批准。
- 标准输出不等于自动下发；实际下发、回放和回滚仍需按场景配置执行。
- 写入器采用 fail-closed：目标目录存在额外文件、子目录、symlink 或硬链接时
  直接报错，不会删除或覆盖用户文件；契约文件通过同目录临时文件加原子替换写入，
  写完后立即重新执行 `verify_manifest`，自校验失败则本次生成报错。发布包必须
  恰好包含上述 6 个契约文件和 `manifest.sha256`，且每个文件都是单链接普通文件。
