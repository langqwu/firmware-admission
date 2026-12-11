# S3R 全新 E3 盲测集

- 样本数：30；目标 15 对；检查项：5；固定随机种子：20261209。
- candidate：15；control：15；两者各 50%。
- `candidate` 表示来源 evidence 中的静态 E3 候选；`control` 表示同一文件相邻非空文本或同一二进制邻近可打印串。control 不是人工阴性真值。
- 本数据集不含标签、预测或模型输出。`source_file` 与 `raw_ref` 可追溯到原始 evidence 和 rootfs 文件。

## 每检查项数量

| check_code | 条数 | 配对数 |
|---|---:|---:|
| `UNAUTH_MGMT_ENDPOINT` | 10 | 5 |
| `CRED_DEFAULT_SERVICE_LOGIN` | 10 | 5 |
| `CRED_DEFAULT_ADMIN_WEB` | 0 | 0 |
| `CRED_HARDCODED_SECRET` | 0 | 0 |
| `EGRESS_FIXED_CLOUD_ENDPOINT` | 10 | 5 |

## 排除与唯一性

- 已按旧集 `evidence_id`、`raw_ref` 和规范化 snippet 排除。
- 新旧规范化 snippet 重叠数：0；集合内部规范化 snippet 重复数：0。
- `selection_audit.json` 记录原 rootfs 声明、实际本地映射和选择理由。
