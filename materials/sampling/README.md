# 批次适配与实物抽检优先级

该目录提供两个可组合入口：

- `src.batch`：把多份 `decision.json`、`evidence.json`、可选 `outcomes.json`、
  同族查询结果和显式实物抽检结果聚合成一份批次报告。
- `src.sampling`：单独生成确定性实物抽检顺序、理由、覆盖范围、累计成本、
  不确定性和来源文件 SHA-256。

批次入口会重新调用现有 `assess_exposure` 复算 verdict；decision 与证据复算不一致时
直接失败，不建立第二套判定逻辑。

```powershell
.\.venv\Scripts\python.exe -m src.batch `
  materials\sampling\example-batch-input.json `
  --output materials\sampling\example-batch-report.json `
  --markdown-output materials\sampling\example-batch-report.md
```

`example-batch-input.json` 引用两份真实历史判定（R3、A2）和真实同族查询结果，
但 `batch_size=10/5`、`unit_cost=2.5` 与场景敏感度仍明确标为
`synthetic-example`，不是采购实测。`procurement_data.status=actual` 时必须提供
存在且会被 SHA-256 校验的来源文件。

实物抽检结果通过 `physical_samples` 显式提供；未提供时报告保持
`physical_sampling.status=not_provided`，不会从固件结论推断“已抽检”或“已到货”。

```powershell
.\.venv\Scripts\python.exe -m src.sampling `
  materials\sampling\example-input.json `
  --output materials\sampling\example-plan.json
```

`example-input.json` 中的 `batch_size=1` 与 `unit_cost=1.0` 只是展示输入契约，
不是采购批次或现场成本实测。实际使用时必须替换为批次数据。

该方法按固定权重排序，并在抽样容量内优先覆盖不同型号族。它只服务于实物抽检
和同族复测优先级，不替代逐台运行验证，也不报告统计抽样置信区间或总体检出率。
