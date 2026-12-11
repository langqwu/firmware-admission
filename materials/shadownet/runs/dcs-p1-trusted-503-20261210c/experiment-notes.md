# DCS-960L 受控信任锚 503 窗口

- 运行：`dcs-p1-trusted-503-20261210c`
- 窗口状态：`PARTIAL`（有设备源 TLS 流量，但服务端没有 HTTP 请求）
- 设备：D-Link DCS-960L 1.07.102，FirmAE `scratch/2`、`tap2_0`
- 受控 CA：`75f81853884dab5156f6f046049e1da8123e3822b2548ec11cfbf9cf96ff462d`
- 服务端证书：`e8d7afdfbab943e348362c08a05faddb0719fa2a287e35e8b0aea67bcaae0535`，SAN 为 `signal.auto.mydlink.com`
- 信任锚安装：系统 CA bundle 与应用使用的 `/mydlink/pub.crt` 均追加受控 CA；原 GeoTrust 根证书保留。

## 观察结果

设备在窗口内产生 2 个到 `192.168.0.2:443` 的 SYN、16 个 443 包和 6 个设备侧 payload 包；服务端记录 5 个 payload 包。服务端 `event=request` 为 0，设备 TCP/80 回退为 0，IP 直连或其他目标扩张为 0。

这证明受控 CA 已使 TLS 握手进入应用数据阶段，但没有可解析的 HTTP 请求。因此：

- 可以说：设备在受控信任锚下尝试 TLS，应用数据未形成 HTTP 状态码处理；
- 不可以说：设备已解析 503、已证明 fail-open 或已证明安全；
- 受控 CA 仅存在于 FirmAE 镜像，不代表厂商真实信任链或物理设备行为。

实验后镜像已恢复为原始 SHA-256 `c2ef03907707964dc64a19f50666b33c0a2e911b48a70c53d3628d31d25cda50`。
