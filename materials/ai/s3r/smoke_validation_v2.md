# S3R-C5 v2 接口冒烟验证

- 验证日期：2026-12-09
- 输入：`smoke_input_v2.jsonl`，5 条明确标注“不计入正式指标”的构造片段
- 模型：`deepseek-v4.1-flash-1017`
- Prompt：`evidence-audit-v2`

## 结果

- 5/5 请求返回并完成协议解析。
- 4/5 通过严格 Schema；4/5 的 support/reject 引用可逐字回查。
- `S3R-SMOKE-0005` 返回的 `confidence` 不是数值，按设计降级为
  `uncertain`，未被接受，也未用于任何指标。
- 原始结果：`smoke_reviews_v2.json`
- 脱敏留痕：`smoke_review_trace_v2.jsonl`

本冒烟只验证接口、五字段 Schema、逐字引用和失败降级；样本、调用、延迟和
token 均不进入 S3R 正式评测指标。
