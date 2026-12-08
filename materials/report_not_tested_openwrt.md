# 入网体检报告：OPENWRT-CLEAN（历史样例重分类）

## 1. 结论

| 项 | 值 |
|---|---|
| 厂商 / 型号 | OpenWrt（lab control） / Xiaomi Mi Router 4A Gigabit（cleaned） |
| 固件版本 | 23.05.5 |
| 判定 | **conditional** |
| 置信度 | 0.000 |
| 风险敞口 | 1.000 |
| 加权保障度 | 0.000 |

**判定理由**

- 9 项均没有负向探针、执行命令和原始响应，只能记 `not_tested`。
- 2026-12-08 前的 pass 由手写 9 个 `clear` 生成，不符合现行严格判据，已作废。

## 2. 证据与限制

该样例只能说明“裁剪后的静态扫描没有命中”，不能说明设备在运行期通过了 9 项检查。
后续执行 `python -m src.probe_runner all` 并产出完整 `outcomes.json` 后，才可能重判。
