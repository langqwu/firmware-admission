# P0-07 受控投毒回归

- 日期：2026-12-10
- 性质：合成安全夹具，不是真实恶意固件、真实攻击或物理设备结论
- 自动化：`tests/test_poison_regression.py`、`tests/test_identity_guard.py`
- 结果：**13 passed**

## 覆盖矩阵

| 类型 | 夹具 | 预期 | 自动化结果 |
|---|---|---|---|
| 身份投毒 | MUD 声明 DCS-960L，DHCP 声明 DIR-825 | 多源型号冲突，隔离 | 通过 |
| 身份投毒 | 设备证书签名者与 HTTP 自报签名者冲突 | 签名者冲突，禁止正常准入 | 通过 |
| 观测期投毒 | 前两轮安静，后续出现不同外联端点 | 端点漂移，阻止长期租约 | 通过 |
| 允许列表投毒 | 多个一次性诱饵端点试图进入 permit | 仅三轮共同端点自动放行，其余 pending | 通过 |
| MUD 投毒 | 调用方自报签名者但没有可信设备证书 | 绑定失败，权限不扩张 | 通过 |
| 知识库/语料投毒 | 被污染 AI 回复要求删除 E3 | 只成为建议，无人工批准不删除 | 通过 |
| clean control | 多源身份一致且有可信 MUD 锚 | 身份 verified | 通过 |
| clean control | 三轮端点、策略和关键服务一致 | 稳定性通过，允许短租约 | 通过 |

## 防御语义

- 身份字段冲突优先于任何单源“厂商”“型号”或 hostname 自报。
- MUD 签名者必须来自设备证书 `id-pe-mudsigner` 并链接可信锚；调用方字符串不算设备身份。
- 只出现一次或两次的端点不会自动获得长期 permit；扩张必须人工批准。
- AI 对 E3 的删除建议默认只显示，不改变 verdict、证据等级或最终证据集。
- 端点漂移、关键服务不稳定或策略变化超阈值时 `long_lease_allowed=false`。

## 限制

- 本报告使用受控合成夹具，没有真实恶意固件样本，不能报告真实攻击检出率。
- 身份夹具验证多源一致性逻辑，不代表已经接入所有 DHCP、LLDP、mDNS 或厂商云身份源。
- “允许列表通道”只能通过短租约、多轮共识和后续流量复核降低风险；域名仍可能承载应用层 C2，不能宣称完全消除。
- clean control 通过只证明夹具没有被规则无条件隔离，不构成真实厂商固件 pass。

## 复现

```powershell
.\.venv\Scripts\python.exe -m pytest -q `
  tests/test_identity_guard.py `
  tests/test_poison_regression.py `
  --basetemp=output/pytest-P0-07-poison-20261210
```
