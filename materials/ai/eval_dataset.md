# E3 AI 盲测集说明

- 生成日期：2026-12-08
- 样本量：90 条（候选 E3 原文 45 条，同文件/同二进制非候选对照 45 条）
- S2 初始标签状态：全部为空；构建时未调用 MaaS、未使用模型预测或历史标签预填
- 2026-12-09 标注状态：已由 AI-A/AI-B 预标并经队员复核、负责人仲裁完成；
  一致性与限制见 `eval_agreement.md`、`eval_arbitration.md`
- 随机种子：`20261208`；样本已打乱并分配 `EVAL-0001` 起的编号

## 来源

只读取以下现有 evidence 与其中记录的 rootfs：

- `materials/evidence_sample_a1.json`
- `materials/evidence_sample_a2.json`
- `materials/evidence_sample.json`
- `materials/evidence_sample_a3_19.json`
- `materials/evidence_sample_clean_openwrt.json`
- `materials/firmae/evidence_sample_R1.json`
- `materials/firmae/evidence_sample_R2.json`
- `materials/firmae/evidence_sample_R3.json`
- `materials/firmae/evidence_sample_C1.json`
- `materials/firmae/evidence_sample_C2.json`
- `materials/firmae/evidence_sample_C3.json`
- `materials/firmae/evidence_sample_C4.json`
- `materials/firmae/evidence_sample_C5.json`
- `materials/firmae/evidence_sample_OPENWRT.json`

候选片段按 `raw_ref` 从 rootfs 原文件重新读取。非候选对照取自同一文件的相邻非空文本行，
或同一二进制的邻近可打印 ASCII 串；原文件没有可用对照时，从同一 rootfs 的邻近文本文件取。
这不是人工阴性判断。

## 样本构成

| 类别 | 样本数 |
|---|---:|
| CRED | 30 |
| UNAUTH | 30 |
| EGRESS | 30 |

| 检查项 | 样本数 |
|---|---:|
| `CRED_DEFAULT_ADMIN_WEB` | 10 |
| `CRED_DEFAULT_SERVICE_LOGIN` | 10 |
| `CRED_HARDCODED_SECRET` | 10 |
| `UNAUTH_MGMT_ENDPOINT` | 30 |
| `EGRESS_FIXED_CLOUD_ENDPOINT` | 30 |

90 条中有 66 个不同的规范化片段文本，24 行与其他行重复，
单个文本最多出现 4 次。这些重复主要来自同厂商不同固件复用同一字符串，
保留用于检查跨固件一致性；S3 统计时不能把重复行当作完全独立的泛化证据。

## 为什么不是已标注的正负集

任务要求“不提前替人工做标签”，因此输出中没有 `prediction`、`decision`、`label`
或真值字段。候选/非候选只用于满足来源覆盖与数量平衡，二者都可能被人工标为
`support`、`reject` 或 `uncertain`。二义性片段被保留，没有按规则先验删除。

## 标注

在 `eval_labels.csv` 中填写：

- `support`：片段确实支持对应的 `check_code`；
- `reject`：片段不能支持该风险；
- `uncertain`：仅凭片段无法判断。

不要修改 `eval_set.jsonl` 的 `evidence_id`、`raw_ref` 或 `snippet`。标签列初始为空。

## 排除记录

无法定位的 `raw_ref`、空行或不可读二进制片段记录在 `eval_skipped.json`。
本次源 E3 候选共 182 条，可定位原文 174 条；
构建后保留 45 对候选/对照，
跳过 8 项；跳过项不补猜测样本。
