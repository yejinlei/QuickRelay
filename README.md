# QuickRelay

基于 **Rust (edition 2021)** 的超高性能 WebRTC STUN/TURN 服务器，全面对标 `coturn` 且零 GPL 依赖。

* **项目主页**：https://yejinlei.github.io/QuickRelay/
* **在线测试 Demo**：https://yejinlei.github.io/QuickRelay/demo.html
* **用户手册**：https://yejinlei.github.io/QuickRelay/user-manual.html
* **架构手册**：https://yejinlei.github.io/QuickRelay/architecture-manual.html

## 核心特性与实测指标

* **超高性能数据面**：每核无锁 `mio` 事件循环 + Relay Socket 复用池 + `ChannelData` 零每包堆分配，实测 Allocate UDP **P50 = 351 µs / P99 = 821 µs（< 1 ms）**，单机容量按 **500 路视频 / 2 Gbps 双向** 设计（~5,000 allocation / < 16 MB 状态表）。
* **全协议与安全防护**：STUN/TURN over UDP & TCP/TLS（RFC 7635 / 8326）、ICE-TCP、IPv4/IPv6 双栈、TLS 证书无损热重载（`TlsReloader`）、SSRF 目标地址防护（默认阻断 `169.254.0.0/16` 与组播）。
* **多实例横向扩展（Share-Nothing）**：互斥 `--relay-range` 启动冲突自检、`instance_id` Nonce 隔离、满载/优雅排空自动返回 `300 Try Alternate`、`/readyz` 摘流。
* **内置控制面与管理台**：`GET /admin` 零依赖 Web 管理与性能测试控制台、Prometheus `/metrics`、IP 黑白名单（`/api/v1/acl`）、双鉴权（Bearer + HMAC-SHA256）动态配置。
* **全量验证**：8 个 crate 共 **309+ 项测试全绿**；本机 `ffmpeg` 真实 H.264 RTP 媒体流经 TURN `ChannelData` 中继零损坏通过；已与 [QuickMeet](https://github.com/yejinlei/QuickMeet) 完成真实 `webrtc-rs` 端到端联调。

## 快速开始

```bash
cargo build --release --bin quickrelay
./target/release/quickrelay --config config.example.toml
# 打开管理与性能测试控制台: http://127.0.0.1:9090/admin
```

多实例横向扩容部署：
```bash
docker-compose -f docker-compose.multi-instance.yml up -d --build
```
