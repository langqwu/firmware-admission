# 材料目录

本目录只用于存放当前事实、可追溯证据、正式提交物和必要历史追溯材料。新会话不要默认遍历或整篇读取本目录；先读本文件，再只打开任务直接关联的路径。

## 1. 新会话默认入口

```text
AGENTS.md
.codeartsdoer/rules/00-project.md
.codeartsdoer/rules/01-llm-coding-rules.md
docs/02-推行计划.md
docs/05-新会话环境与工具手册.md
materials/README.md
```

按需读取：

| 场景 | 只读对应内容 |
|---|---|
| 查材料位置 | `materials/目录索引.md` 中与任务同名的一节 |
| 查当前数字与限制 | `materials/指标表.md`、`materials/判定分布-12固件.md` |
| 查历史实验 | `materials/实验记录.md`，通常只读最后 20 条或按日期搜索 |
| 编辑初赛源稿 | `信息表-初赛-v2.md`、`设计文件-入网体检.md`、`视频脚本.md`、`ppt/入网体检-作品介绍-v2/` 中直接相关文件 |
| 执行 P0/P1/P2 | `docs/06-项目提升路线图-P0P1P2.md` 及任务对应的 `scenarios/`、`pass-gate/`、`shadownet/`、`poison/` 等目录 |

`docs/00-总体框架.md`、`docs/03`、`docs/04`、`docs/07` 不是默认必读；仅在任务明确涉及架构背景、历史任务分割、S3R 或多人分派时读取。

## 2. 当前权威材料

| 路径 | 用途 |
|---|---|
| `初赛提交/` | 当前初赛正式提交源：官方信息表、设计文件、PPT、视频和提交说明；仅在用户明确要求更新材料时修改 |
| `contracts/` | RFC 8520 MUD、准入、策略与回滚黄金契约 |
| `scenarios/`、`pass-gate/` | P0 场景卡、严格 pass 门禁及当前结果 |
| `shadownet/` | 影子网络、路由 VLAN、稳定性、三轮共识与 P1 故障注入；P0-06 见 `shadownet/policy-consensus/`，P1-02 见 `shadownet/p1-fault-smoke/`、`p1-fault-plans/` 和 `runs/dcs-p1-ntp-faults-*`，P1-03 见 `shadownet/p1-service-fault-smoke/`、`p1-service-fault-plans/` 和 `runs/dcs-p1-tls-observe-20261210e/` |
| `runtime-probes/`、`firmae/` | 厂商固件运行期探针、FirmAE 日志与原始证据 |
| `family/` | 同族影响面特征、语料和评测输入 |
| `sampling/` | 批次判定/同族/实物结果聚合入口、确定性抽检计划和方法边界 |
| `k230-physical/` | K230 物理体检口、Zephyr QEMU 扩展源码及 PCAP/日志/录屏证据；仅代表团队可控测试程序 |
| `ai/` | MaaS E3 复核、S3/S3R 冻结评测与原始调用留痕 |
| `材料承诺-能力-证据对照表.md` | 正式材料承诺逐项映射到代码、测试和证据，并记录 P0/P1/P2 缺口 |
| `poison/` | 设备投毒检测回归结果 |
| `annotations/` | 双人标注、仲裁、核验脚本与历史一致性记录 |
| `decisions/` | 12 台固件当前判定样例 |
| `指标表.md`、`实验记录.md`、`数据集说明.md`、`需求验证报告.md` | 当前事实、实验、数据与需求材料 |

## 3. 必须保留的原始证据

以下目录包含报文、日志、哈希、运行结果或实验输入，不因“文件旧”而删除：

```text
contracts/
scenarios/
pass-gate/
shadownet/
runtime-probes/
firmae/
family/
ai/
poison/
annotations/
初赛提交/
视频素材/
ppt/入网体检-作品介绍-v2/
```

当前已知事实：产品面向“批次固件全量检测 + 高风险实物抽样复核”两个入口。固件包用于建立发布行为基线，不能证明到货实物未被人为替换、改配或植入额外行为；实物经独立体检口接入后比较身份、配置、证书/MUD 签名者和外联行为是否偏离基线。厂商黑盒固件 pass 仍为 0；P0 必需场景回执覆盖为 3/3，P0-06 三台设备的三轮策略共识已生成且外部自动 permit 为 0；策略消费会拒绝过期/撤销策略，回滚计划与策略指纹/规则绑定已测试，但 P0-06 产物尚未下发到真实网络，真实网络回滚未执行。2026-12-13 CanMV-K230 物理终端实验完成了真实百兆网口、E1 默认口令命中、nftables 放行/阻断和三步撤回归零；运行对象是团队可控摄像头程序，不能冒充商用黑盒真机结论，拦截计数口径本轮未调整。P1-01 入网引导控制面为 **8/8**，但设备实际 DHCP/RA 行为未验证。P1-02 控制面为 **9/9**，DCS-960L 正常 NTP 基线为 **16/16**，并完成 NXDOMAIN/错误 A/rebinding/drop 四类 DNS 设备源窗口；WAN pre/outage/post 窗口为 **47/55/68 s**，恢复后五类扩张均为 **0**，nft 表删除且 manifest **20/20** 通过。NTP 四阶段请求/响应为 **28/28、16/16、2/0、18/18**，静默丢包 **2**，恢复后五类扩张均为 **0**，manifest **45/45**；设备系统时钟未偏移，固件内 `ntpclient` 在默认 CPU 下 **115** 次 `signal 4`，`24Kf` 下仍 **62** 次，故不能写成时间跳变成功。P1-03 控制面为 **8/8**，DCS-960L 503 自签证书窗口和 reset 窗口均观察到设备主动 443 重试且无 TCP/80 回退；受控 CA 下进一步出现 **2** 个 443 SYN、**6** 个设备侧 payload 包，并在 `dcs-p1-tls-observe-20261210e` 记录 **82** 字节 `ba be fe fa` 私有二进制应用帧（含 UUID `407edfb0-...` 和 `525400123456`），服务请求仍为 **0**。该端点不是 HTTP，4xx/5xx 解析仍未证明，不能声称 fail-open。P1-04 RTSP/ONVIF/MQTT 控制面 **5/5**，隔离 netns/VLAN 两轮 **26/26** 检查通过；P1-06 完整性审计覆盖 40 台特征，但 64 条旧标签仍全部缺少来源和审批链，发布级标签未就绪。MaaS 评测已冻结，没有新任务授权时不得产生新调用，也不得重跑 C1/C3/C5。

## 4. 本次整理结果

2026-12-10 P0 完成后做了一次低风险归档。归档是可恢复的移动，不是裸删除：

```text
output/archive/materials-cleanup-20261210-p0/
```

本次移出的 10 项为：6 个零引用旧样例/报告、过期的
`验收报告-影子网络-2026-12-01.md`、已完成使命的 `口径审计-P0-3.md`、早期
`锚点候选调研.md`，以及状态已过时、不能代表当前 WSL 2 / Ubuntu-22.04 设备实验
能力的历史环境报告 `env/wsl-firmae-status.md`。归档目录包含 `README.md` 与 `MANIFEST.sha256`，
记录原路径、原因和恢复方式。

早期样例仍保留在 `materials/` 根目录的部分只有：代码或当前文档仍在引用的 JSON/Markdown。它们属于追溯材料，不需要默认读取。

## 5. 2026-12-11 目录整理结果

本轮把 `output/` 中约 300 个一次性 pytest、Office 渲染、模型/流程调试目录和
早期提交副本移出默认工作视图。可重建测试目录直接删除；旧提交副本和 14 个
无引用的根级样例/报告移动到：

```text
output/archive/materials-cleanup-20261211/
```

归档目录包含 `README.md` 和 `MANIFEST.sha256`，可恢复追溯。当前 `output/`
只保留最终材料构建目录 `s6-s7-p1-03-material-20261210/` 与 `archive/`。

同日又移出 `materials/shadownet/runs/` 下 20 个过期试验批次，包含早期设备/
拓扑试跑和被正式批次替代的失败中间尝试，归档见
`output/archive/materials-cleanup-20261211-runs/`。这些目录移出后，默认材料视图
减少 9 个 Markdown、119 个 JSON 和 70 个 LOG 文件。

仓库根部的 `pytest-of-user/`、`.pytest_cache/` 以及当前 PPT 的 `.slidep/`、
`.cache/` 已确认均为可重建缓存，并已直接删除。

日常查找正式材料只看 `materials/初赛提交/`；查找可追溯证据按第 2 节进入对应
证据目录，不要再遍历 `output/`。
