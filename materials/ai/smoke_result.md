# MaaS 烟雾调用结果

- 日期：2026-12-08
- 模型：`deepseek-v4.1-flash-1017`
- 接口：OpenAI 兼容 `https://api.modelarts-maas.com/openai/v1/chat/completions`
- 输入：R3 统一错误页片段 `ng-app="error404"`
- 输出：`reject`，引用 `ng-app="error404"`，置信度 0.95
- 请求 ID：`688f10d9878e9b16fa2a0abddb1d31dd`
- 延迟：8,797 ms
- token：prompt 228 / completion 156 / total 384
- JSON 与逐字引用校验：通过
- 泄漏检查：输出文件不含 API Key；trace 不含 Key、原始片段、引用原文或理由正文，
  只保留对应 SHA-256

产物：

- `materials/ai/smoke_output.json`
- `materials/ai/smoke_trace.jsonl`

注意：这是一条接口烟雾验证，不是 80–100 条评测集，不得据此声称准确率。
