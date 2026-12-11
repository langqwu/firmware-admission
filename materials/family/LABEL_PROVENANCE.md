# 同族标签来源与审批规范（P1-06）

当前 `labels.csv` 只有 `id,family_id,model`，可用于现有离线评测追溯，但**不满足发布级人工真值要求**。`python -m src.family audit` 会如实报告：

- 64 条标签缺少 `label_source`、`source_version`、`labeled_at`、`reviewer` 和 `approval_status`；
- 发布级标签就绪为 `false`；
- 语料重复簇和跨族共享文件只输出复核线索，不自动改变同族归属或固件 verdict。

## 必填字段

| 字段 | 要求 |
|---|---|
| `id` | 与固件特征文件、语料清单一致，不得重复 |
| `family_id` | 统一族标识 |
| `label_source` | 公开页面、人工手册、实验室验证等可追溯来源 |
| `source_version` | 来源版本或抓取批次 |
| `labeled_at` | 带时区的 ISO-8601 时间 |
| `reviewer` | 真实复核人或匿名编号，不得写 AI 模型冒充真人 |
| `approval_status` | `pending`、`approved` 或 `rejected` |
| `approval_sha256` | `approved` 时必填，绑定审批记录内容 |

## 重新审计

```powershell
.\.venv\Scripts\python.exe -m src.family audit `
  --features materials/family/features `
  --labels materials/family/labels.csv `
  --out materials/family/integrity.json `
  --report materials/family/integrity.md
```

审批哈希应由团队保存的审批记录生成，例如：

```powershell
Get-FileHash -Algorithm SHA256 -LiteralPath .\path\to\approval-record.json
```

没有真实复核人时保持 `pending`；合成审批只能测试机制，不能写入正式标签真值。
