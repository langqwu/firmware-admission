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
初始严格校验失败并单独重试，最终 90/90 通过 Schema，89/90 引用逐字可验证。
按实际部署口径（`uncertain` 保留规则 E3），规则+AI F1 为 0.561，低于规则基线
0.789；三分类记录 F1 为 0.455。材料中不得表述为“AI 已证明有效”。当前 env
未提供可核验单价，金额只能记为 `TODO(verify)`，token 用量按实际调用记录统计。

影子流水线消费预计算复核结果；默认只生成删除建议，不改变证据：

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

人工复核建议后，把批准删除的 evidence ID 写入仓库内批准文件：

```json
{"approved_evidence_ids": ["E-A1-0002"]}
```

再次运行时显式增加：

```text
--ai-approvals materials/ai/reviews-approved.json
```

只有同时满足“AI 明确 reject、引用逐字验证、人工批准文件列出”时才删除 E3；
其余结果一律保留。`ai_review.json` 分开记录 `suggested_evidence_ids`、
`approved_evidence_ids` 和 `removed_evidence_ids`。删除后若没有证据，状态回落
`not_tested`。`outcomes.json` 只有 9 项全部为结构化 `clear` 时才可能得到 pass。

## S3R-C5 两阶段复验

`configs/ai_review.yaml` 仍固定为 `evidence-audit-v1`；
`configs/ai_review_v2.yaml` 仅供受控复验。正式流程必须先生成并锁定预测，
再读取 `labels_final.csv`：

```powershell
.\.venv\Scripts\python.exe -m src.ai_eval --predict-only `
  --eval-set materials\ai\s3r\eval_set.jsonl `
  --manifest materials\ai\s3r\eval_skipped.json `
  --output materials\ai\s3r\predictions_v2.jsonl `
  --reviews materials\ai\s3r\reviews_v2.json `
  --trace materials\ai\s3r\review_trace_v2.jsonl `
  --cache materials\ai\s3r\maas_cache_v2.jsonl `
  --calls materials\ai\s3r\maas_calls_v2.jsonl `
  --lock materials\ai\s3r\prediction_lock_v2.json `
  --config configs\ai_review_v2.yaml `
  --env-file "C:\Users\user\.config\firmware-admisson\maas.env"
```

`--predict-only` 不接受 labels 参数，且拒绝覆盖已有锁产物。预测完成后先核对
`prediction_lock_v2.json` 内的预测、复核、trace、cache 哈希，再运行：

```powershell
.\.venv\Scripts\python.exe -m src.ai_eval --evaluate-locked `
  --eval-set materials\ai\s3r\eval_set.jsonl `
  --labels materials\ai\s3r\labels_final.csv `
  --manifest materials\ai\s3r\eval_skipped.json `
  --output materials\ai\s3r\predictions_v2.jsonl `
  --reviews materials\ai\s3r\reviews_v2.json `
  --trace materials\ai\s3r\review_trace_v2.jsonl `
  --lock materials\ai\s3r\prediction_lock_v2.json `
  --result materials\ai\s3r\eval_result_v2.json `
  --report materials\ai\s3r\eval_result_v2.md
```

2026-12-09 的 C5 结果未通过成功门槛，详见
`materials/ai/s3r/eval_result_v2.md`；不得在同一冻结集合上继续调参后重报。
