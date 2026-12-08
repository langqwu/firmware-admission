# R3 静态 E3 的 MaaS 复核

- 模型：`deepseek-v4.1-flash-1017`
- 提示词版本：`evidence-audit-v1`
- 候选数：1
- 接受复核结果数：1
- 结果：`support`
- 耗时：3,054 ms
- token：523（prompt 209 / completion 314）
- 请求 ID：`9746213c45fdd4bc1376e334383ed181`

被复核的 `E-R3-0001` 是 `CRED_DEFAULT_SERVICE_LOGIN` 的 E3 候选，原文为
`root::0:0:root:/root:/bin/sh`。模型判断该空口令字段支持候选风险，引用可在输入
snippet 中逐字定位。

该结果不修改 E1/E2，也不参与最终 verdict 计算；本次最终判定仍由
`outcomes.json` 和 `src.exposure` 计算。脱敏调用留痕见
`ai-review-trace.jsonl`，其中不含 API Key、原始 snippet、引用原文或理由正文。
