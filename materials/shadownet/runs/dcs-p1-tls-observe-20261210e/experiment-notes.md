# DCS-960L 受控 CA 私有 TLS 应用帧诊断

- 运行：`dcs-p1-tls-observe-20261210e`
- 状态：`PARTIAL`
- 设备：D-Link DCS-960L 1.07.102，FirmAE `scratch/2`、`tap2_0`
- 受控 CA SHA-256：`238fbe2cb7eb3b9bb83e9455518f0ce51e0c48418951801124d45687998ce274`
- 服务端证书 SHA-256：`ddb39e5a872fe1951235e295ca0b1fc245e59e7af48f8913ddda926e9e508454`
- 服务端 SAN：`DNS:signal.auto.mydlink.com`
- 信任锚安装路径：`/etc/ca-bundle.crt`、`/etc/ssl/certs/ca-bundle.crt`、`/mydlink/pub.crt`

## 观察

设备在受控 CA 下完成 TLS 握手，服务端收到一段 82 字节的非 HTTP 应用数据。服务端日志将其记录为 `invalid-http-request`，原始帧头为：

```text
babefefa0000000011000000000000005cb00d870000003a0002002534303765646662302d636264352d346235622d626536332d326233623633326230636331000001000d35323534303031323334353600
```

帧内可识别的 ASCII 字段包括设备 UUID `407edfb0-cbd5-4b5b-be63-2b3b632b0cc1` 和 `525400123456`。同一 UUID 也出现在固件镜像内的 `/mydlink/signalc`。服务端没有产生 HTTP 请求；设备没有 TCP/80 回退，也没有额外目标扩张。

本轮窗口的计数为：设备到 `192.168.0.2:443` 的 SYN **2** 个、443 包 **16** 个、设备侧 payload 包 **6** 个，服务端 payload 包 **5** 个，`event=request` **0**。

## 结论边界

- 可以说：受控 CA 下设备已完成 TLS 握手并发送一串可重复观察的私有二进制应用帧；
- 可以说：该端点不是标准 HTTP，不能通过 HTTP 503/4xx 直接验证状态码处理；
- 不可以说：设备已解析 HTTP 503、存在 fail-open、或已证明安全；
- 不可以用受控 CA 替换冒充厂商真实信任链或物理设备验证。

实验后已恢复原始 FirmAE 镜像，镜像 SHA-256 为
`13b74812bfa5c5c12c86b38c02c5c90845be9ef587855fb0cf71e30bf515e96e`；QEMU、tap 和服务残留为 0。
