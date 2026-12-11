# 入网体检（工作名）

> 上传设备固件 → 创建影子设备并受控实测 → 输出“能不能进网 + 进来放行什么 + 同族还有多少同类问题”。
>
> 参赛：第十一届华为 ICT 大赛 2026-2027 · 中国创新赛 · 赛题一。

## 新会话最小读取

```text
AGENTS.md
.codeartsdoer/rules/00-project.md
.codeartsdoer/rules/01-llm-coding-rules.md
docs/02-推行计划.md
docs/05-新会话环境与工具手册.md
materials/README.md
```

不要默认全量扫描 `docs/`、`materials/` 或 `output/`。需要定位时只查
`materials/目录索引.md` 的对应条目；历史实验只按日期查，不复读整份记录。

## 当前阶段

- 初赛 S0–S7 材料和 P0-01～P0-08 工程实现已收口；当前允许的全量测试为
  `480 passed / 3 skipped`。
- 当前没有厂商固件 pass 样例；12 台判定分布仍为 11 conditional + 1 reject。
- P0 运行期门禁尚未全部满足：设备级场景回执 `0/3`，真实“3 台固件 × 3 次独立重置”
  未执行，物理设备和真实交换机未验证。
- MaaS E3 复核已真实接入，但效果评测已冻结；没有明确授权不产生新调用，
  不重跑 C1/C3/C5，也不把 AI 建议直接升级为自动删除或 verdict。
- 按当前指令停在 P0，不启动 P1；已先完成材料低风险归档和最小读取入口整理。

## 目录

| 路径 | 用途 |
|---|---|
| `docs/02-推行计划.md` | 当前阶段、任务卡与验收门 |
| `docs/05-新会话环境与工具手册.md` | PowerShell、固定 Python、权限与 pytest 规则 |
| `docs/06-项目提升路线图-P0P1P2.md` | P0/P1/P2 完整目标和任务拆分 |
| `src/`、`tests/`、`configs/` | 实现、测试和可复现配置 |
| `materials/README.md` | 材料最小入口、保留范围与归档位置 |
| `data/` | 固件原始数据，只读且不入库 |

## 约定

- 可改 `src/`、`tests/`、`configs/`、`materials/`、`docs/`；`data/` 只读且不入库。
- 提交信息带 `[codearts]` 表示该改动由码道生成。
- 不提交固件二进制、密钥或未脱敏样本。
- 归档优先于裸删；原始证据目录和冻结的 `materials/初赛提交/` 不因“旧”而清理。
