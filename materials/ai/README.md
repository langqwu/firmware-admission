# MaaS E3 证据仲裁

API Key 只从仓库外 env 文件或进程环境读取，禁止写入本目录。

环境文件建议路径：

```text
C:\Users\user\.config\firmware-admission\maas.env
```

2026-12-08 实际文件位于拼写少了 `i` 的目录：

```text
C:\Users\user\.config\firmware-admisson\maas.env
```

建议下次将目录改为正确拼写；临时运行时通过 `--env-file` 显式指定即可。

从 evidence + rootfs 自动提取 E3 原文行：

```bash
python -m src.ai_review prepare \
  --evidence materials/firmae/evidence_sample_A1.json \
  --rootfs /path/to/squashfs-root \
  --output materials/ai/review_input.jsonl \
  --skipped materials/ai/review_skipped.json
```

烟雾调用：

```bash
python -m src.ai_review review \
  --input materials/ai/smoke_input.jsonl \
  --output materials/ai/smoke_output.json \
  --trace materials/ai/smoke_trace.jsonl \
  --env-file "C:\Users\user\.config\firmware-admission\maas.env"
```

通过条件：

- 输出字段恰好为 `evidence_id / decision / grounded_quote / reason / confidence`；
- `grounded_quote` 必须逐字出现在输入 snippet；
- AI 不得输出 verdict、status 或证据等级；
- trace 不包含 API Key、原始 snippet、引用原文或理由正文，只保存这些文本的 SHA-256。

真实模型调用未发生前，不写准确率、延迟或成本数字。

批量评测与统计：

```powershell
.\.venv\Scripts\python.exe -m src.ai_eval `
  --env-file "C:\Users\user\.config\firmware-admisson\maas.env" `
  --output materials\ai\predictions.jsonl `
  --result materials\ai\eval_result.json `
  --report materials\ai\eval_result.md `
  --trace materials\ai\review_trace.jsonl `
  --calls materials\ai\maas_calls.jsonl `
  --cache materials\ai\maas_cache.jsonl `
  --max-total-tokens 200000
```

`maas_cache.jsonl` 记录每次真实调用的完整复核结果，重跑时按
`model + prompt_version + evidence_id + snippet_sha256` 命中；`--retry-failed`
只重跑未通过严格校验的缓存项。`maas_calls.jsonl` 保留全部失败与重试留痕，
但不含 API Key、原文片段、引用正文或理由正文。

2026-12-09 的 S3 结果见 `materials/ai/eval_result.md`：90 条唯一请求共观察 4 次
初始严格校验失败并单独重试，最终 90/90 通过 Schema；规则+AI F1 未优于规则基线，
材料中不得表述为“AI 已证明有效”。当前 env 未提供可核验单价，金额只能记为
`TODO(verify)`，token 用量按实际调用记录统计。

影子流水线消费预计算复核结果：

```bash
python -m src.shadownet run \
  --scenario configs/scenarios/campus.yaml \
  --run-id R3-ai-01 \
  --mode netns \
  --tap tap4_0 \
  --firmware R3 \
  --static-evidence path/to/static-evidence.json \
  --ai-reviews materials/ai/reviews.json \
  --outcomes materials/runtime-probes/R3/negative-01/outcomes.json
```

AI 的 `reject` 只删除对应 E3；删除后若没有证据，状态回落 `not_tested`。
`outcomes.json` 只有 9 项全部为结构化 `clear` 时才可能得到 pass。
