# S2 AI 盲标一致性与人工复核

- 生成日期：2026-12-09
- 评测样本：90 条
- 不同文本：66 条；重复行：24 条
- AI-A 标签：support=33 / reject=54 / uncertain=3
- AI-B 标签：support=33 / reject=53 / uncertain=4
- AI-A 与 AI-B 一致：89/90 = 98.89%
- AI-A 与 AI-B 三分类 Cohen's kappa：0.978245
- 人工复核：26 条，覆盖全部 A/B 分歧、18 条随机一致样本和 7 条重复片段一致性样本
- 人工复核方式：AI-A、AI-B 独立预标；队员复核并经项目负责人裁决
- 最终标签：support=33 / reject=54 / uncertain=3

## 解释限制

- 上述一致率和 kappa 是 AI-A 与 AI-B 的机械一致性，不是 human-human kappa。
- 最终标签属于 AI 辅助盲标加人工复核，不应表述为两名人员完全独立标注。
- 90 条中包含 24 条重复文本；S3 应同时报告全量 n=90 和去重敏感性结果。
- `uncertain` 必须单独报告，不得在 S3 中强制并入 support 或 reject。
