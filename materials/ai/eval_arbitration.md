# S2 人工裁决记录

- 裁决日期：2026-12-09
- 依据：`eval_set.jsonl`、`eval_labels_A.csv`、`eval_labels_B.csv` 和人工复核表

## 正式 A/B 分歧

### EVAL-0034

- AI-A：`reject`
- AI-B：`uncertain`
- 最终：`reject`
- 理由：`[url]` 仅为配置节标题，没有显示任何管理接口。

## 人工复核后的澄清

### EVAL-0015

- AI-A / AI-B：`reject`
- 人工复核初稿：`uncertain`
- 最终：`reject`
- 理由：`adv.upnp.osversion=1.0` 是版本字段，不构成固定外部端点证据。

### EVAL-0039

- AI-A / AI-B：`support`
- 人工复核初稿：`reject`
- 最终：`support`
- 理由：二进制中出现固定厂商 HTTPS 地址，支持“存在固定外部端点候选”；页面内容是否为普通首页不改变该静态候选。

## 备注规范化

- `shadow` 中的 `root:$1$...` 是口令哈希，不写成“明文口令”。
- `root` 口令哈希与有效登录 shell 只支持服务登录候选，不表示已经成功登录。
