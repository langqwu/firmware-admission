# S3R-C4 A/B 三分类一致性

- 日期：2026-12-09
- 数据：`eval_set.jsonl` 全量 30 条
- 标注：`labels_A.csv` 与 `labels_B.csv`
- 类别：`support`、`reject`、`uncertain`

## 计算方法

一致率使用逐条完全相同的比例。Cohen's kappa 使用未加权名义三分类：

```text
Po = 29 / 30 = 0.966667
Pe = (16/30)(16/30) + (13/30)(12/30) + (1/30)(2/30) = 0.460000
kappa = (Po - Pe) / (1 - Pe) = 0.938272
```

实现复用 `src.metrics.agreement_rate` 和 `src.metrics.cohen_kappa`。

## 总体结果

| 指标 | 结果 |
|---|---:|
| n | 30 |
| 一致条数 | 29 |
| 一致率 | 0.9667 |
| Cohen's kappa | 0.9383 |
| 分歧数 | 1 |

## 混淆矩阵

| AI-A \ AI-B | support | reject | uncertain |
|---|---:|---:|---:|
| support | 16 | 0 | 0 |
| reject | 0 | 12 | 1 |
| uncertain | 0 | 0 | 1 |

唯一分歧是 `S3R-0021`：AI-A 为 `reject`，AI-B 为 `uncertain`。

## 分检查项

| check_code | n | 一致 | 一致率 | AI-A 分布 | AI-B 分布 |
|---|---:|---:|---:|---|---|
| `UNAUTH_MGMT_ENDPOINT` | 10 | 10 | 1.0000 | support 7 / reject 2 / uncertain 1 | support 7 / reject 2 / uncertain 1 |
| `CRED_DEFAULT_SERVICE_LOGIN` | 10 | 9 | 0.9000 | support 7 / reject 3 / uncertain 0 | support 7 / reject 2 / uncertain 1 |
| `EGRESS_FIXED_CLOUD_ENDPOINT` | 10 | 10 | 1.0000 | support 2 / reject 8 / uncertain 0 | support 2 / reject 8 / uncertain 0 |

本结果仅描述冻结的 3 个检查项诊断集。该集不含
`CRED_DEFAULT_ADMIN_WEB` 与 `CRED_HARDCODED_SECRET` 样本，且来源集中于
A1、A3、OPENWRT；不能外推为五检查项总体或跨厂商结论，也不代表任何 v2
模型效果。
