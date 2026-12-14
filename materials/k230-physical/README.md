# 物理终端隔离体检原型与 RTOS 扩展验证

本目录保留 CanMV-K230 物理网口三阶段验证和 Zephyr QEMU RTOS 扩展的源码与原始证据。
相关文件从 PR #3 提交 `fd51abbdbfb2ea0223d2ec099cdf42309bf9aca6`
独立提取并校正。PR #3 已于 2026-12-14 以“适配录用”方式合并，旧 v2 冲突材料未导入。
运行对象是团队可控测试程序，不是商用黑盒固件。

## 2026-12-13 K230 物理终端结果

- **默认口令探测**：运行脚本用 `admin:` 空密码请求管理口并取得 HTTP 200；原始响应体、
  结构化命令记录和录屏截图见 `k230_physical/evidence/`。脚本标准输出没有单独保存状态行，
  该限制已在 `admin_probe.json` 的 `observed.status_evidence` 中注明。
- **Phase 1 观察取证**：`k230_phase1_observe.pcap` 共 **362 包 / 16.139 秒**，独立解析得到
  NTP **9**、业务 API **9**、TCP 9090 明文遥测 **9**、TCP 8443 无 SNI 外联 **9** 个会话。
  抓包开始时程序已运行若干秒，不能把该 PCAP 的 9/9/9/9 当成整个观察窗口的总次数。
- **完整日志口径**：`gateway.log` 覆盖观察与执行两个阶段，合计 NTP **14**、API **15**、
  明文遥测 **11**、无 SNI 外联 **11**。该合计不能单独归入 Phase 1。
- **Phase 2 策略执行**：`k230_phase2_enforce.pcap` 共 **74 包（72 IPv4 + 2 ARP） /
  15.067 秒**。端口 9090 与 8443 各有 **6 个 SYN、0 个 SYN-ACK**；合法 NTP/API 继续有流量。
- **Phase 3 撤回**：录屏与脚本显示独立 `nftables` 表和临时网口地址均归零。该结果证明
  团队可控终端的真实网口与撤回链路可执行，不构成商用设备检出率。

`k230_physical/evidence/admin_probe.body.json` 是原始响应体，
`admin_probe.json` 是保留 `probe/command/raw_ref/observed` 的结构化派生记录；
`outcomes.json` 使用项目统一的 `firmware-admission.outcomes/1` 契约，可区分固件包
与采购实物的输入边界，但共用同一条证据字段链。

## 复现入口

```bash
# 终端 1：启动录屏实时看板镜像（http://127.0.0.1:18999）
python3 materials/k230-physical/k230_physical/k230_live_mirror.py

# 终端 2：执行三阶段物理真机入网体检（网口和 K230 Python 可按环境覆盖）
sudo IFACE=enp8s0 K230_PY=python3 OBSERVE_SECS=20 ENFORCE_SECS=20 \
  materials/k230-physical/k230_physical/run_k230_physical_test.sh
```

`zephyr_qemu/` 保存 Zephyr RTOS 源码和 QEMU 串口/假服务日志，用于验证无文件系统终端
接入隔离影子网络的扩展路径；它不改变本项目 E1/E2/E3 定义，也不外推为物理真机结论。
复现脚本从自身目录解析路径，QEMU 默认从 `PATH` 查找；如构建产物或 QEMU 不在默认位置，
分别通过 `ZEPHYR_ELF` 和 `ZEPHYR_QEMU` 覆盖，不依赖原作者的绝对路径。
