# 准入契约样例

本目录保存由 `src.contract` 生成的准入契约包。契约包把判定、证据、最小权限策略、MUD、回滚引用和文件哈希放进同一目录，供人工复核或后续 NAC 适配器消费。

## 契约结构

```text
admission.json      判定、场景、固件身份、有效期和审批状态
evidence.json       原始证据列表与 raw_ref
policy.mud.json     RFC 8520 v1 MUD JSON
policy.acl.json     规范化 ACL 策略意图
rollback.json       回滚引用
manifest.sha256     除自身外全部文件的 SHA-256
```

MUD 顶层结构参考 RFC 8520：`ietf-mud:mud` 与 `ietf-access-control-list:acls`。当前生成器实现的是最小结构校验，正式对外提交前仍应使用 YANG validator 做完整一致性校验。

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

## 校验

```python
from src.contract import verify_manifest

assert verify_manifest("materials/contracts/dcs-runtime")
```

## 边界

- MUD 只包含已发现的出向端点和协议，不把未知行为自动放行。
- IP 端点按 `/32` 输出；RFC 8520 对本地相关 IP 保持谨慎，网络管理员仍应人工 review。
- `admission.json` 中的审批状态默认是 `pending`，不得写成已批准。
- 标准输出不等于自动下发；实际下发、回放和回滚仍需按场景配置执行。
