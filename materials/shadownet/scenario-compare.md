# 场景对比：同一固件，两种接入环境

| 维度 | campus | enterprise | 是否不同 | 说明 |
|---|---|---|---|---|
| 场景 | campus | enterprise | **是** |  |
| 配置档位 | campus_guest | enterprise_intranet | **是** |  |
| 出向默认动作 | allow | deny | **是** | 校园宽松、企业收敛 |
| 入向默认动作 | deny | deny | 否 |  |
| 入向放行条数 | 2 | 1 | **是** |  |
| 出向允许清单 | 1 | 2 | **是** |  |
| 出向拒绝清单 | 1 | 2 | **是** |  |
| 未登记域名处置 | accept | drop | **是** | 同一条未知外联，两种场景结论不同 |
| 保障度下限 | 0.6 | 0.7 | **是** |  |
| 必检项 | EGRESS_FIXED_CLOUD_ENDPOINT、UNAUTH_MGMT_ENDPOINT | EGRESS_FIXED_CLOUD_ENDPOINT、EGRESS_PLAINTEXT_CHANNEL、UNAUTH_MGMT_ENDPOINT | **是** |  |
| 判定 | conditional | conditional | 否 |  |
| 置信度 | 0.9 | 0.9 | 否 |  |
| 敞口 | 1.0 | 1.0 | 否 |  |
| 运行时证据条数 | 2 | 4 | **是** |  |
| 判定依据 | stub-self-test | stub-self-test | 否 | stub 自测流量不作设备结论 |
| 放行规则 | permit tcp any host api.vendor.example eq 80 | permit tcp any host api.vendor.example eq 443；permit tcp any host update.vendor.example eq 80 | **是** | 同一固件，两场景可放行的端点不同 |
| 策略规则条数 | 1 | 2 | **是** | 条数随场景放行清单变化 |

共 17 个维度，其中 **12** 个不同。

> 口径：本表只读两次运行的 `run.json`，不含时间戳；输入相同则输出逐字一致。
