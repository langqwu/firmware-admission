# 批次入网体检报告：example-two-firmware-batch-not-procurement

## 汇总

- 候选设备：2
- 覆盖台数：15
- 判定分布：{'pass': 0, 'conditional': 0, 'reject': 2}
- 建议抽检：2
- 同族复测候选：2
- 采购数据状态：synthetic-example

## 逐台结论

| 顺序 | 设备 | 型号族 | 判定 | 证据等级 | 抽检 | 优先分 |
|---:|---|---|---|---|---|---:|
| 1 | runtime-a2-dcs960l | D-Link_DCS | reject | E1 | 是 | 0.919333 |
| 2 | runtime-r3-dir825e | D-Link_DIR | reject | E1 | 是 | 0.494507 |

## 同族复测候选

- runtime-a2-dcs960l → DC07 / DCS-960L：confirmed，block
- runtime-a2-dcs960l → DR02 / DIR-816L：confirmed，block

## 实物抽样

- 状态：not_provided
- 已提供：0
- 尚缺：runtime-a2-dcs960l, runtime-r3-dir825e

## 口径限制

- 批次报告复用单台 verdict 和同族候选，不替代逐台运行验证。
- 采样品排序不是统计抽样引擎，不报告置信区间或总体检出率。
- physical_sampling 只汇总显式提供的实物结果，不推断未执行项目。
- 采购批次规模或单台成本不是 actual 实测来源，不能写成真实批次成本。
- 本批次尚未提供任何实物抽样结果。
