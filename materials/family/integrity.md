# P1-06 同族语料与标签完整性审计

- 语料固件：40
- 完全重复固件簇：0
- 至少两个共享文件的固件对：211
- 跨族共享复核线索：87
- 标签记录：64
- 标签字段有效：0
- 带批准哈希：0
- 特征无标签：0
- 标签无特征：24
- 发布级标签就绪：否

## 标签审批缺口

| 行 | ID | 问题 |
|---:|---|---|
| 2 | `AS01` | 缺少字段: label_source,source_version,labeled_at,reviewer,approval_status |
| 3 | `AS02` | 缺少字段: label_source,source_version,labeled_at,reviewer,approval_status |
| 4 | `AS03` | 缺少字段: label_source,source_version,labeled_at,reviewer,approval_status |
| 5 | `AS04` | 缺少字段: label_source,source_version,labeled_at,reviewer,approval_status |
| 6 | `AS05` | 缺少字段: label_source,source_version,labeled_at,reviewer,approval_status |
| 7 | `AS06` | 缺少字段: label_source,source_version,labeled_at,reviewer,approval_status |
| 8 | `AS07` | 缺少字段: label_source,source_version,labeled_at,reviewer,approval_status |
| 9 | `DC01` | 缺少字段: label_source,source_version,labeled_at,reviewer,approval_status |
| 10 | `DC02` | 缺少字段: label_source,source_version,labeled_at,reviewer,approval_status |
| 11 | `DC03` | 缺少字段: label_source,source_version,labeled_at,reviewer,approval_status |
| 12 | `DC04` | 缺少字段: label_source,source_version,labeled_at,reviewer,approval_status |
| 13 | `DC05` | 缺少字段: label_source,source_version,labeled_at,reviewer,approval_status |
| 14 | `DC06` | 缺少字段: label_source,source_version,labeled_at,reviewer,approval_status |
| 15 | `DC07` | 缺少字段: label_source,source_version,labeled_at,reviewer,approval_status |
| 16 | `DC08` | 缺少字段: label_source,source_version,labeled_at,reviewer,approval_status |
| 17 | `DR01` | 缺少字段: label_source,source_version,labeled_at,reviewer,approval_status |
| 18 | `DR02` | 缺少字段: label_source,source_version,labeled_at,reviewer,approval_status |
| 19 | `DR03` | 缺少字段: label_source,source_version,labeled_at,reviewer,approval_status |
| 20 | `DR04` | 缺少字段: label_source,source_version,labeled_at,reviewer,approval_status |
| 21 | `DR05` | 缺少字段: label_source,source_version,labeled_at,reviewer,approval_status |
| 22 | `DR06` | 缺少字段: label_source,source_version,labeled_at,reviewer,approval_status |
| 23 | `DR07` | 缺少字段: label_source,source_version,labeled_at,reviewer,approval_status |
| 24 | `DR08` | 缺少字段: label_source,source_version,labeled_at,reviewer,approval_status |
| 25 | `NEG01` | 缺少字段: label_source,source_version,labeled_at,reviewer,approval_status |
| 26 | `NEG02` | 缺少字段: label_source,source_version,labeled_at,reviewer,approval_status |
| 27 | `NEG03` | 缺少字段: label_source,source_version,labeled_at,reviewer,approval_status |
| 28 | `NEG04` | 缺少字段: label_source,source_version,labeled_at,reviewer,approval_status |
| 29 | `NEG05` | 缺少字段: label_source,source_version,labeled_at,reviewer,approval_status |
| 30 | `NEG06` | 缺少字段: label_source,source_version,labeled_at,reviewer,approval_status |
| 31 | `NEG07` | 缺少字段: label_source,source_version,labeled_at,reviewer,approval_status |
| 32 | `NEG08` | 缺少字段: label_source,source_version,labeled_at,reviewer,approval_status |
| 33 | `NEG09` | 缺少字段: label_source,source_version,labeled_at,reviewer,approval_status |
| 34 | `NEG10` | 缺少字段: label_source,source_version,labeled_at,reviewer,approval_status |
| 35 | `NEG11` | 缺少字段: label_source,source_version,labeled_at,reviewer,approval_status |
| 36 | `NEG12` | 缺少字段: label_source,source_version,labeled_at,reviewer,approval_status |
| 37 | `NEG13` | 缺少字段: label_source,source_version,labeled_at,reviewer,approval_status |
| 38 | `TD01` | 缺少字段: label_source,source_version,labeled_at,reviewer,approval_status |
| 39 | `TD02` | 缺少字段: label_source,source_version,labeled_at,reviewer,approval_status |
| 40 | `TD03` | 缺少字段: label_source,source_version,labeled_at,reviewer,approval_status |
| 41 | `TD04` | 缺少字段: label_source,source_version,labeled_at,reviewer,approval_status |
| 42 | `TD05` | 缺少字段: label_source,source_version,labeled_at,reviewer,approval_status |
| 43 | `TP01` | 缺少字段: label_source,source_version,labeled_at,reviewer,approval_status |
| 44 | `TP02` | 缺少字段: label_source,source_version,labeled_at,reviewer,approval_status |
| 45 | `TP03` | 缺少字段: label_source,source_version,labeled_at,reviewer,approval_status |
| 46 | `TP04` | 缺少字段: label_source,source_version,labeled_at,reviewer,approval_status |
| 47 | `TP05` | 缺少字段: label_source,source_version,labeled_at,reviewer,approval_status |
| 48 | `TV01` | 缺少字段: label_source,source_version,labeled_at,reviewer,approval_status |
| 49 | `TV02` | 缺少字段: label_source,source_version,labeled_at,reviewer,approval_status |
| 50 | `TV03` | 缺少字段: label_source,source_version,labeled_at,reviewer,approval_status |
| 51 | `TV04` | 缺少字段: label_source,source_version,labeled_at,reviewer,approval_status |

## 解释边界

- 重复簇与跨族共享只生成复核线索，不改变同族归属或固件 verdict。
- 缺少来源、版本、时间和审批链的现有标签不得作为发布级人工真值。
- 合成夹具审批不能冒充真实人工审批。

