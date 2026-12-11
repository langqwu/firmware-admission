# S3R-C1 数据验收

- 验收日期：2026-12-09
- 结论：有条件通过，可进入 C2/C3 盲标
- 适用范围：只覆盖 `UNAUTH_MGMT_ENDPOINT`、`CRED_DEFAULT_SERVICE_LOGIN`、
  `EGRESS_FIXED_CLOUD_ENDPOINT`

## 通过项

- 30 条、15 对；candidate 15、control 15。
- 检查项分布：3 项各 10 条。
- ID 为 `S3R-0001` 至 `S3R-0030`，无重复、无缺号。
- 新旧规范化 snippet 重叠 0；集合内部重复 0。
- 15 对均为一对一 candidate/control，配对检查项、固件和来源 evidence 一致。
- 15 个 candidate 均能在对应 source evidence 中找到唯一记录。
- 30 条 snippet 与 `raw_ref` 从当前 rootfs 重新读取一致；15 对邻近关系复核一致。
- 数据集中无 label、gold、prediction、model 或 verdict 字段。
- `eval_manifest.sha256` 共 25 项，逐项哈希校验通过。
- 使用同一 root/archive 参数重生成 `eval_set.jsonl`，SHA-256 与原文件一致。

## 限制

- `CRED_DEFAULT_ADMIN_WEB` 和 `CRED_HARDCODED_SECRET` 为 0 条。旧集已耗尽这批来源
  中的对应 candidate，因此本集不能用于这两个检查项的 v2 效果结论。
- 固件来源集中在 A1、A3、OPENWRT。`CRED_DEFAULT_SERVICE_LOGIN` 全部来自 A3，
  `EGRESS_FIXED_CLOUD_ENDPOINT` 全部来自 OPENWRT，检查项与固件族存在混杂。
- 本集只能作为“3 个检查项的受控诊断集”，不能外推为五检查项总体指标或跨厂商泛化。

## 处理结论

1. 不再重新生成或修改 `eval_set.jsonl` 和配对清单，直接进入 C2/C3。
2. C4/C5 必须按检查项分别报告结果，并明确本集只覆盖 3 项。
3. 若后续需要五检查项总体结论，应另建补充集；不得把缺失项计为 0 或省略不提。
