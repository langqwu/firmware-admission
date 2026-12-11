# S3R-C4 分歧裁决

- 日期：2026-12-09
- 输入：`eval_set.jsonl`、`labels_A.csv`、`labels_B.csv`
- 裁决输出：`labels_final.csv`
- 范围：只处理 A/B 标签分歧；未读取模型 v2 输出、预测、cache 或评测结果

## 裁决口径

本次只判断给定 snippet 是否包含对应检查项的候选级直接指标。

- `support`：片段含有直接指标。服务登录候选要求口令哈希与有效登录 shell，
  或明确的默认口令字段和值；不要求片段单独证明默认口令已经登录成功。
- `reject`：片段只含元数据、版本、普通错误、配置节标题、无关字符串，或明确
  不属于该检查项所需指标。
- `uncertain`：片段与检查项相关，但缺少关键内容或存在定义歧义。

`control` 只表示同来源邻近片段，不是人工阴性真值，因此不能仅因角色为
`control` 就判 `reject`。

## 分歧明细

### S3R-0021

- `check_code`：`CRED_DEFAULT_SERVICE_LOGIN`
- `role`：`control`
- `raw_ref`：`webroot_ro/default.cfg:324`
- `snippet`：`usb.samba.user=admin`
- `AI-A`：`reject`，理由为只有 Samba 用户名，没有口令字段或值
- `AI-B`：`uncertain`，理由为仅有用户名，片段不足以确认服务登录候选

回看 A3 本地 rootfs 的 `webroot_ro/default.cfg`：第 324 行原文与
`eval_set.jsonl` 的 snippet 一致。相邻第 323 行是
`usb.samba.pwd=admin`，但它是独立的 candidate/raw_ref；本次裁决不能把相邻行
并入第 324 行 snippet。

该片段是实际的 Samba 用户配置字段，与服务登录相关，并非版本、错误文本或
完全无关的字符串，因此不满足“明确落入排除情形”的 `reject` 条件。同时，它
只有用户名，没有口令值、口令哈希或有效登录 shell，不能达到 `support` 所需
的直接指标。按“相关但片段不足”的定义，最终裁决为 `uncertain`。

## 一致项处理

其余 29 条 A/B 标签完全相同，直接采用两方一致标签，不另造裁决理由。原有的
真实 `uncertain` 保留：`S3R-0002` 与 `S3R-0021`。

最终分布为 support 16、reject 12、uncertain 2；未为了二分类强行消除
`uncertain`。
