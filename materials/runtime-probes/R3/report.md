# DIR-825E 影子设备 pass 尝试记录

- 日期：2026-12-08
- 固件：`2021.07.21-16.18_DIR_825E_RT8197F_3.0.3_release.bin`
- SHA-256：`6dcec8ef3f552c7c1c95b71463e2c80f3f586003124030df349c15f4a64487bd`
- 架构：`mipsel`
- FirmAE IID：4
- 影子设备地址：`192.168.0.1/24`
- host tap 地址：`192.168.0.2/24`

## 运行结果

FirmAE 完成解包、架构识别、网络推断和最终启动：

- ping：`true`
- Web：`true`
- 根路径：HTTP 303 → `/wizard/index-wizard.html`
- 内核：Linux 3.10.90+
- 本次结束后已停止 QEMU，并删除遗留 `tap4_0`

## 已探测项

| 检查 | 观察 | 结论 |
|---|---|---|
| SSH 22 | closed | 服务不存在 |
| Telnet 23 | closed；默认配置也写 `telnet.enable=false` | 服务不存在 |
| FTP 21 | closed | 服务不存在 |
| DNS 53 | open | 预期网络服务 |
| HTTP/HTTPS 80/443 | open，根路径进入初始化向导 | 管理面存在 |
| 8080/8443 | closed | 服务不存在 |
| 9000 | closed | 未监听 |
| 9999 | open；HTTP/HTTPS 请求均被重置 | 疑似 TR-069 Connection Request 端口，待专项验证 |

未知的典型 CGI/HNAP 路径都返回同一个错误页：

- `/HNAP1/`
- `/cgi-bin/`
- `/goform/`
- `/setup.cgi`
- `/apply.cgi`

这些响应均为 1676 字节、同一 SHA-256，页面 `ng-app="error404"`，不能把 HTTP 200 当作未授权接口命中。

## 外联观察

25 秒被动抓包只看到设备发出的 IPv6 路由公告，没有看到 DNS、NTP 或第三方 TCP/UDP 连接。

FirmAE 最终只把设备的 LAN 接口接到 `tap4_0`；默认配置中的 NTP 和 TR-069 外联路径没有可观测的 WAN 出口。因此本次只能写“当前 tap 上未观察到外联”，不能把 3 项 EGRESS 检查判为 clear。

## 为什么没有得到 pass

当前运行时证据映射只从正向 flow 生成 `found`，没有为全部 9 项检查生成可审计的 `clear` 负向证据：

- 默认口令和未授权接口只有部分人工探针；
- 命令注入与信息泄露没有产品化负向测试；
- WAN 没有接入，外联检查不存在可判定的测试路径；
- 端口 9999 仍是 `TODO(measure)`，不能忽略。

因此本轮状态是 **`not_passed / instrumentation_blocked`**，不是产品 pass，也不是固件失败。

## 产物

- `http_endpoints.tsv`：接口状态、Location、长度和 SHA-256
- `ports.txt`：常见端口
- `tcpdump_25s.txt`：被动流量
- `*.headers` / `*.body`：关键响应原文
- `firmae/`：FirmAE 结果、网络日志和 `qemu.final.serial.tail.txt`（最后 200 行）
- `negative-preflight/outcomes.json`：执行器缺输入时的保守结果，9 项全部
  `not_tested`，证明系统不会把“未执行”误写成 `clear`

## 2026-12-08 判据升级

负向检查执行器已落地为 `src.probe_runner`。本轮不再允许手写 `clear`：

```bash
python -m src.probe_runner all \
  --firmware-id R3 \
  --run-id R3-negative-01 \
  --base-url http://192.168.0.1 \
  --rootfs /path/to/squashfs-root \
  --flows materials/shadownet/runs/R3-negative-01/flows.jsonl \
  --capture-meta materials/shadownet/runs/R3-negative-01/capture-meta.json \
  --out-dir materials/runtime-probes/R3/negative-01
```

每个 `clear` 必须同时有 probe、command、raw_ref、observed；缺少 WAN 采集门禁时，
3 项 EGRESS 会保持 `not_tested`。

## 下一步

要实现可信 pass，需要新增“负向检查执行器”，为每一项输出 `probe / command / evidence / clear|found|not_tested`。至少在以下条件全部满足后才能生成 pass：

1. 默认 Web/服务口令字典探测完成且失败；
2. 已知未授权接口与命令注入探针完成且未命中；
3. 敏感信息接口完成负向测试；
4. WAN 第二接口接入受控网络并完成采集；
5. 端口 9999 的服务身份和鉴权状态确认；
6. 9 项检查均有可追溯 clear 证据。

## 2026-12-08 严格重跑结果（R3-negative-01，当时口径）

本轮重启 DIR-825E 影子设备并补上第二张受控 WAN tap，结果仍是
**`not_passed` / instrumentation blocked**，不是产品 pass：

- strict outcomes 恰好 9 项：**7 clear / 1 found / 1 not_tested**；
- `CRED_DEFAULT_ADMIN_WEB=not_tested`：设备停在初始化向导，公开路径没有登录表单；
  已知默认凭据请求只得到 303/200 向导页，服务端没有下发 401/Digest challenge，
  因而不能把“未出现表单”写成默认口令 clear；
- `EGRESS_UNREGISTERED_THIRD_PARTY=found`：受控 WAN 在 208.811 秒内观察到设备
  发帧 120、回帧 129，并捕获到 108 次 `pool.ntp.org` DNS 查询；
- 严格计算得到 `decision=conditional`，`U=0.1704`、`A=0.8465`、`conf=0.8465`；
- 端口 9999 已确认是 TR-069 Connection Request 的 HTTP/TCP 服务：TCP 可连接，
  裸 GET、空 Basic 和 HTTP/1.0 GET 均被读入后以 RST 结束，没有 HTTP 响应或
  authentication challenge；
- 静态 E3 `E-R3-0001` 已完成一次真实 MaaS 复核，结论 `support`，未修改 E1/E2
  或最终 verdict。

## 2026-12-09 默认口令补测与最终口径

后续核对公开 rootfs 的 `autoconf.js` 后定位到设备默认管理凭据，并对
`POST /jsonrpc` 执行了往返认证探针：

- 未认证请求返回 HTTP 401；
- `admin:admin` 通过 Digest challenge，响应 HTTP 200 并设置 `user_login=admin`；
- 同端点使用错误口令仍返回 HTTP 401。

因此 `CRED_DEFAULT_ADMIN_WEB` 的真实状态是 **`found`（E1）**，不能继续记为
`not_tested`。最终 strict outcomes 为 **7 clear / 2 found / 0 not_tested**，
`instrumentation_blocked=false`；Critical E1 触发硬拒绝，最终判定为
**`reject`**，`U=0.1704`、`A=0.9873`、`conf=0.9873`。

同一轮仍保留 `EGRESS_UNREGISTERED_THIRD_PARTY=found`（E2，
`pool.ntp.org`）。最终契约中的 ACL/MUD 规则为阻断，不含 `permit`；
`pool.ntp.org` 的原始报文和证据均保留。该结果完成了“厂商固件运行期检测”
目标，但**没有获得厂商固件 pass 样例**。

完整产物：

- `negative-01/S1-status.json`
- `negative-01/outcomes.json` / `evidence.json`
- `negative-01/decision.json`
- `negative-01/contract.json` / `rollback.json`
- `negative-01/contract/manifest.sha256`
- `negative-01/report.md`
- `negative-01/ai-review.json` / `ai-review-trace.jsonl`
- `negative-01/wan/r3wan0.pcap` / `wan-capture.txt` / `capture-meta.json`
