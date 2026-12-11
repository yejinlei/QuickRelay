# 协议与消息格式矩阵

状态：定稿。本矩阵是 Stage 2/3 实现 issue 的裁剪依据，也是与 coturn 默认行为对齐的验收清单。

标记说明：**M = 必须支持**（coturn 默认启用，WebRTC 客户端普遍使用，或 RFC 强制）；**O = 可选支持**（RFC 定义但服务端可忽略，或不影响 WebRTC 主流链路）；**X = 不支持**（注明理由，并给出客户端可见行为）。

所有 `M` 项必须有 round-trip 测试 + 至少一条畸形输入测试；所有 `X` 项必须验证「不崩溃、不响应、客户端可优雅降级」。

> **编码号来源**：attribute code 以 IANA "STUN Codes" 注册表为准。本文档中的 RFC 章节号是设计期标注，实现阶段（YEJ-140）必须用 IANA 注册表交叉核对一次，发现偏差以注册表为准并回填本文档。

---

## 1. STUN / TURN Message Types

> **编码号来源（修正）**：message type 编码与 `Method` 编号以 IANA "STUN Methods" 注册表为准，本项目实现以 `crates/quickrelay-protocol/src/message_type.rs` 为权威（RFC 8489 §18.2 / RFC 8656 §17 / RFC 6062 §6.1）。下表「Code」为**线上一整个 16 位 STUN 消息类型字段**（class 位 + method 位），Method 列给出其 method 编号。

| Code | Method | 名称 | RFC | 支持 | 说明 |
| --- | --- | --- | --- | --- | --- |
| `0x0001` | `0x001` | Binding Request | 8489 §6.2 | **M** | ICE 核心；每个 STUN 客户端都会发 |
| `0x0101` | `0x001` | Binding Success Response | 8489 §6.2 | **M** | 应答 `XOR-MAPPED-ADDRESS` + `SOFTWARE` |
| `0x0111` | `0x001` | Binding Error Response | 8489 §6.2 | **M** | 通用错误响应载体，与 `ERROR-CODE` 属性配对 |
| `0x0003` | `0x003` | Allocate Request | 8656 §6.2 | **M** | TURN 核心 |
| `0x0103` | `0x003` | Allocate Success Response | 8656 §6.2 | **M** | 应答 `XOR-RELAYED-ADDRESS` + `LIFETIME` + `XOR-MAPPED-ADDRESS` |
| `0x0113` | `0x003` | Allocate Error Response | 8656 §6.2 | **M** | 应答 `ERROR-CODE`（400/401/437/440/441/442/486/508 等） |
| `0x0004` | `0x004` | Refresh Request | 8656 §8.1 | **M** | 含 Lifetime 为 0 的「Stop」语义 |
| `0x0104` | `0x004` | Refresh Success Response | 8656 §8.1 | **M** | 应答 `LIFETIME` |
| `0x0006` | `0x006` | Send Indication | 8656 §10.2 | **M** | 客户端→服务器的 Data Indication 载体 |
| `0x0007` | `0x007` | Data Indication | 8656 §10.3 | **M** | 服务器→客户端的 relayed 载体 |
| `0x0008` | `0x008` | CreatePermission Request | 8656 §9.1 | **M** | `XOR-PEER-ADDRESS` |
| `0x0108` | `0x008` | CreatePermission Success Response | 8656 §9.1 | **M** | |
| `0x0009` | `0x009` | ChannelBind Request | 8656 §11.2 | **M** | 前置 permission 检查 |
| `0x0109` | `0x009` | ChannelBind Success Response | 8656 §11.2 | **M** | |
| `0x000A` | `0x00A` | Connect Request | 6062 §6.1 | **O** | TURN TCP 连接（RFC 6062），仅识别 |
| `0x010A` | `0x00A` | Connect Success Response | 6062 §6.1 | **O** | |
| `0x000B` | `0x00B` | ConnectionBind Request | 6062 §6.1 | **O** | |
| `0x010B` | `0x00B` | ConnectionBind Success Response | 6062 §6.1 | **O** | |
| `0x000C` | `0x00C` | ConnectionAttempt Indication | 6062 §6.1 | **O** | 服务器→客户端 |
| `0x0010` | — | **ChannelData**（非 STUN 方法） | 8656 §12.4 | **M** | 拥有独立 4 字节 `channel number + length` 头，**不含 STUN method 字段**（`message_type.rs` 明确说明）；承载 Data / 权限内的通道数据，`0x4000..=0x7FFF` |
| `0x0002` | — | Reserved（原 Shared Secret） | 8489 §18.2 | **X** | 服务端不响应；收到按未知类型丢弃 |
| — | `0x000` | Reserved | 8489 §18.2 | **X** | 不产生、不响应 |
| — | 任何未知 Message Type | — | **X** | 收到后**丢弃不响应**（RFC 8489 §6.2.1 规定服务端只响应它能处理的类型）；计数到 `quickrelay_packets_total{kind="unknown_type"}` |

---

## 2. STUN Attributes（RFC 5389 / RFC 8489）

> **编码号来源（修正）**：attribute code 以 IANA "STUN Attributes" 注册表为准，本项目实现以 `crates/quickrelay-protocol/src/attribute.rs` 的 `AttrCode` 为权威（`as_u16()`，339-436 行）。**高位置位（≥ 0x8000）是 comprehension-optional 区；comprehension-required 属性一律 < 0x8000。** 下表与旧版（曾错误地把 M 类写成 0x80xx）不同——所有 M 类（comprehension-required）属性使用其真实注册码点。

| Code | 名称 | RFC | 支持 | 方向 | 说明 |
| --- | --- | --- | --- | --- | --- |
| `0x0001` | MAPPED-ADDRESS | 5389 §15.1 | **M** | 应答 | RFC 5769/5389 兼容路径保留；coturn 默认应答同时带 `XOR-MAPPED-ADDRESS` |
| `0x0002` | RESPONSE-ADDRESS | 8489 §18.3 | **X** | — | **已保留**（RFC 8489 §18.3：Reserved; was RESPONSE-ADDRESS prior to RFC 5389），不构建变体 |
| `0x0003` | CHANGE-REQUEST | 8489 §15.11 / 5780 §2.1 | **M** | 请求 | ICE 候选探测，`--listening-ip` 多地址场景关键；`binding::change_request` 判定 A/B 两位 |
| `0x0006` | USERNAME | 5389 §15.5 | **M** | 请求 | 认证必需 |
| `0x0008` | MESSAGE-INTEGRITY | 5389 §15.4 | **M** | 请求/应答 | HMAC-SHA1 |
| `0x0009` | ERROR-CODE | 5389 §12 | **M** | 应答 | 全部错误响应必须携带 |
| `0x000A` | UNKNOWN-ATTRIBUTES | 5389 §15.9 | **M** | 请求/应答 | RFC 5389 §15.9 强制：客户端收到未知 attribute 时必须上报；服务端响应中回显已识别的未知项。coturn 默认启用 |
| `0x000C` | CHANNEL-NUMBER | 8656 §12.4 | **M** | 请求 | `0x4000..=0x7FFF` 有效区间（`channel.rs` `CHANNEL_MIN/MAX`） |
| `0x000D` | LIFETIME | 8656 §6.2 | **M** | 请求/应答 | 默认 600s、上限 3600s（`shard.rs` `DEFAULT_LIFETIME_SECS`/`MAX_LIFETIME_SECS`） |
| `0x0012` | XOR-PEER-ADDRESS | 8656 §6.2 | **M** | 请求 | CreatePermission / ChannelBind / Send 指示 |
| `0x0013` | DATA | 8656 §10.3 | **M** | 请求/应答 | 数据载荷，上限 511 字节（`attribute.rs` `DATA_MAX_LEN`） |
| `0x0014` | REALM | 8489 §15.7 | **M** | 应答 | 认证必需（`nonce.rs` 生成/校验） |
| `0x0015` | NONCE | 8489 §15.8 | **M** | 应答 | 600s TTL、防重放（`nonce.rs` `NONCE_TTL_SECS`） |
| `0x0016` | XOR-RELAYED-ADDRESS | 8656 §6.2 | **M** | 应答 | Allocate 应答核心 |
| `0x0017` | REQUESTED-ADDRESS-FAMILY | 6156 §4.2 | **O** | 请求 | RFC 6156 双栈 |
| `0x0018` | EVEN-PORT | 8656 §6.2 | **O** | 请求 | `R` 位（reserve） |
| `0x0019` | REQUESTED-TRANSPORT | 8656 §6.2 | **M** | 请求 | 仅支持 UDP=17（`shard.rs` `TRANSPORT_UDP`） |
| `0x001A` | DONT-FRAGMENT | 8656 §6.2 | **O** | 请求 | IP-DF 位 |
| `0x001B` | ACCESS-TOKEN | 7635 §4 | **O** | 请求 | 仅识别；本设计认证走 `USERNAME`/`NONCE`/`REALM` |
| `0x001C` | MESSAGE-INTEGRITY-SHA256 | 8489 §11 | **O** | 请求/应答 | SHA-256 变体，配置项 `--alt-hmac-sha1` 开启；客户端默认不发。文档必须明确：不启用时该 attribute 按未知 attribute 上报 |
| `0x001D` | PASSWORD-ALGORITHM | 8489 §15.7 | **O** | 请求/应答 | 单数形式，与 `0x8002`（PASSWORD-ALGORITHMS）区分 |
| `0x001E` | USERHASH | 8489 §15.6 | **O** | 请求 | USERHASH 值（SHA-256 of username），与 `MESSAGE-INTEGRITY-SHA256` 配合 |
| `0x0020` | XOR-MAPPED-ADDRESS | 5389 §15.2 | **M** | 应答 | ICE 核心 |
| `0x8000` | ADDITIONAL-ADDRESS-FAMILY | 8489 §16 | **O** | 请求/应答 | 双栈（RFC 6156 扩展） |
| `0x8001` | ADDRESS-ERROR-CODE | 8489 §16 | **O** | 请求/应答 | 双栈错误编码 |
| `0x8002` | PASSWORD-ALGORITHMS | 8489 §15.5 | **O** | 请求/应答 | 复数形式；与 `0x001D`（单数）区分 |
| `0x8003` | ALTERNATE-DOMAIN | 8489 §15.9 | **O** | 请求/应答 | **注意：不是 CHANGE-REQUEST**（`attribute.rs` 明确纠正） |
| `0x8004` | ICMP | 8489 §16 | **O** | 请求/应答 | 双栈 ICMP 错误 |
| `0x8022` | SOFTWARE | 5389 §15.10 | **M** | 应答 | 客户端调试刚需，coturn 默认在 Binding/Allocate 应答中附带 |
| `0x8023` | ALTERNATE-SERVER | 5389 §15.11 | **O** | 应答 | 多实例/高可用配置时启用；本设计预留 `--alternate-server` 配置项 |
| `0x8028` | FINGERPRINT | 5389 §15.5 | **M** | 请求/应答 | `--fingerprint` 对齐 coturn；校验失败 → `400 BAD_REQUEST`（`INTEGRITY_CHECK` 类） |
| `0x8029` | ICE-CONTROLLED | 8445 §17.1 | **O** | 请求 | 仅识别与透传；QuickRelay 是中间件不是 ICE agent |
| `0x802A` | ICE-CONTROLLING | 8445 §17.1 | **O** | 请求 | 同上 |
| `0x802C` | OTHER-ADDRESS | 8445 §17.1 | **O** | 请求 | 仅识别 |
| `0x802E` | THIRD-PARTY-AUTHORIZATION | 5389 §15.12 | **O** | 请求 | 仅识别与透传；本设计的认证实现用 `401 UNAUTHENTICATED` + `ERROR-CODE` 表达凭证问题（对齐 coturn 默认），不主动产生该 attribute |
| `0x8038` | EXTENDED-CANDIDATE | 8445 | **O** | 请求 | 仅识别 |
| `0x8039` | EXTENDED-CANDIDATE-UFRAG | 8445 | **O** | 请求 | 仅识别 |

### ICE 相关属性（RFC 8445 §17，从 RFC 5245 迁移）

> ICE 候选/角色属性在 RFC 8445 §17 中注册。QuickRelay 是 TURN 中间件而非 ICE agent，下列属性**仅识别与透传，不主动产生**。

| Code | 名称 | RFC | 支持 | 方向 | 说明 |
| --- | --- | --- | --- | --- | --- |
| `0x0022` | RESERVATION-TOKEN | 8445 §17.1 | **O** | 请求 | 仅识别 |
| `0x0024` | ICE-PRIORITY | 8445 §17.1 | **O** | 请求 | 仅识别；`MissingPriority` 时上报 |
| `0x0025` | USE-CANDIDATE | 8445 §17.1 | **O** | 请求 | 仅识别 |
| `0x0026` | PADDING | 8445 §17.1 | **O** | 请求/应答 | 仅识别 |
| `0x0027` | RESPONSE-PORT | 8445 §17.1 | **O** | 请求 | 仅识别 |
| `0x8029` | ICE-CONTROLLED | 8445 §17.1 | **O** | 请求 | 已在 §2 主表列出 |
| `0x802A` | ICE-CONTROLLING | 8445 §17.1 | **O** | 请求 | 已在 §2 主表列出 |
| `0x802C` | OTHER-ADDRESS | 8445 §17.1 | **O** | 请求 | 已在 §2 主表列出 |

---

## 3. TURN 专用属性（RFC 8656 / RFC 6062）

> **编码号来源（修正）**：TURN 属性与 STUN 共用同一 IANA 注册表；所有 `comprehension-required` 属性 < 0x8000。下表仅列 TURN 上下文特有的属性，与 §2 不重复（同码点已在上节按同一权威列出）。

| Code | 名称 | RFC | 支持 | 方向 | 说明 |
| --- | --- | --- | --- | --- | --- |
| `0x0016` | XOR-RELAYED-ADDRESS | 8656 §6.2 | **M** | 应答 | `Allocate Success` 必带 |
| `0x0017` | REQUESTED-ADDRESS-FAMILY | 6156 §4.2 | **O** | 请求 | IPv4(0x01)/IPv6(0x02) 选择（`attribute.rs` `AddressFamily`） |
| `0x0018` | EVEN-PORT | 8656 §6.2 | **O** | 请求 | `R` 位（reserve） |
| `0x0019` | REQUESTED-TRANSPORT | 8656 §6.2 | **M** | 请求 | 仅支持 UDP=17（`shard.rs` `TRANSPORT_UDP`） |
| `0x001A` | DONT-FRAGMENT | 8656 §6.2 | **O** | 请求 | IP-DF 位 |
| `0x002A` | CONNECTION-ID | 6062 §6.1 | **O** | 请求/应答 | TURN TCP 连接；长度限 1/4/8/16（`attribute.rs` `CONNECTION_ID_LENGTHS`） |
| `0x8023` | ALTERNATE-SERVER | 5389 §15.11 | **O** | 应答 | 多实例/高可用配置时启用；本设计预留 `--alternate-server` 配置项（`300 Try Alternate`） |

### 明确不支持的 attribute（含理由）

| Code | 名称 | 理由 |
| --- | --- | --- |
| `0x0002` | RESPONSE-ADDRESS | RFC 8489 §18.3 已保留 |
| `0x0003` 之外的 CHANGE-REQUEST 变体 | CHANGE-IP/CHANGE-PORT | 已并入 `0x0003` CHANGE-REQUEST（RFC 5780）；本设计无独立变体 |
| 非 `default-cipher` 值 | 加密 ChannelData | CPU 成本 + 与 TURN over TLS 功能重叠；本设计只支持 `default-cipher` |

---

## 4. TURN 错误码（RFC 8656 §19 + RFC 8489 §6.3.2）

> **编码号来源（修正）**：项目实际实现对齐 **RFC 8656**（TURN 当前规范），以 `crates/quickrelay-core/src/error.rs` 的 `TurnError` 为权威。旧版此处曾列 RFC 6051 时代的 370/371/372/373/384/385/443/444/451/487 等，均已被 RFC 8656 重新编号或废弃，需按下表修正。

服务端必须能产生的错误码全集（`TurnError::stun_error_code()`）：

| Code | 名称 | 触发条件 |
| --- | --- | --- |
| `300` | Try Alternate | 多实例过载或优雅排空重定向（`TurnError::TryAlternate`） |
| `400` | Bad Request | 消息格式错误、attribute 长度非法、channel number 非法 |
| `403` | Forbidden | 权限不足或策略违规（SSRF/loopback 拒绝、ACL 拒绝） |
| `437` | Allocation Mismatch | allocation 已存在或不存在时执行不匹配操作 |
| `440` | Address Family Not Supported | `REQUESTED-ADDRESS-FAMILY` 与配置不符（RFC 6156） |
| `441` | Wrong Credentials | USERNAME 与 allocation 所有者不匹配 |
| `442` | Unsupported Transport Protocol | 仅支持 UDP=17，其它 transport 拒绝 |
| `486` | Allocation Quota Reached | 每用户配额上限（`max_allocations_per_user`） |
| `508` | Insufficient Capacity | `max_allocations` 达上限或 relay 端口池耗尽 |
| `429` | Rate Limited | 数据面限速命中，包静默丢弃（不发送错误响应） |

注：
- **401 Unauthenticated**（RFC 8489 §6.3.2）在首次分配/凭证缺失时由认证层产生（`error_code::unauthenticated()`），与上表（`TurnError` 状态机）不同——前者是协议层错误，后者是状态机错误。
- **487 Role Conflict**（RFC 8445 §16.2）仅由 binding crate 的 ICE 角色冲突路径产生（`decision.rs` 使用独立错误码空间），不在此表。
- 370/372/373/385/386/388/430/443/444/451/487（旧 RFC 6051 编码）已不再由本项目产生：437 已改用于 Allocation Mismatch，508 用于容量不足，486 用于配额；370/385/430 等在 RFC 8656 中无对应行。

---

## 5. 与 coturn 默认行为的对齐清单

以下是 coturn `turnserver` **默认启用**的行为，QuickRelay 必须对齐：

| coturn 默认行为 | QuickRelay 对应 |
| --- | --- |
| UDP relaying 开启 | `quickrelay` 默认开启 |
| TCP relaying 开启 | 默认开启（WebRTC TURN over TCP 需要） |
| TLS relaying 需 `--use-tls` 显式启用 | 本设计：**TURN over TLS 是需求方确认的必须项，因此默认开启**，且支持 `--no-tls` 关闭。文档中明确标注此与 coturn 默认的差异 |
| peer relaying 默认开启 | 默认开启，`--no-peer` 关闭 |
| data relaying 默认开启 | 默认开启，`--no-data` 关闭 |
| channel relaying 默认开启 | 默认开启，`--no-channel` 关闭 |
| 不启用加密 ChannelData | 本设计仅支持 `default-cipher` |
| 不启用 multicast peer | 默认禁用，`--multicast-peers` 启用 |
| SHA-1 作为 Message Integrity 默认算法 | 本设计默认 SHA-1；`--hmac-sha256` 可选启用 `MESSAGE-INTEGRITY-256`（RFC 5769 §3.14 扩展，**coturn 不实现**，故默认关闭以保兼容） |
| 应答附带 `SOFTWARE` | 本设计默认附带 `quickrelay/<version>-<sha>` |
| `--min-timeout` 默认 60s、`--max-timeout` 默认 600s | 本设计同值默认 |
| `--max-alloc-lifetime` 默认 300s（RFC 6051 建议默认） | **本设计无此参数**（`main.rs` CLI 不含 `--max-alloc-lifetime`）；Allocation LIFETIME 由 RFC 8656 默认 `600s`、上限 `3600s` 决定（`shard.rs` `DEFAULT_LIFETIME_SECS`/`MAX_LIFETIME_SECS`） |
| `--max-bps` 默认 0（不限速） | 本设计同值默认；启用时用 `D4-LIMIT` 响应 |
| `--no-quic-relaying` 默认 | 本设计不做 QUIC |
| Fingerprint 默认启用 | 本设计默认启用 |
| `--no-auth` 关闭认证 | 本设计同值 flag 保留，但生产配置默认 `--use-auth` |
| `--min-nonce-age` 默认 0、`--max-nonce-age` 默认 3600 | 本设计默认 nonce TTL 600s（`nonce.rs` `DEFAULT_NONCE_TTL_SECS`，与 `config.example.toml` 一致），文档中标注差异 |

---

## 6. 时序规则（RFC 5389 §11）

Message Integrity 与 Fingerprint 的相对位置规则是硬约束：

1. `MESSAGE-INTEGRITY` 必须是消息中**除 `UNKNOWN-ATTRIBUTES` 外**的最后一个 attribute。
2. `FINGERPRINT` 必须是消息中的**最后一个** attribute。
3. 因此顺序为：`...业务 attribute... [MESSAGE-INTEGRITY] [UNKNOWN-ATTRIBUTES] [FINGERPRINT]`。
4. 服务端在计算 HMAC 时，必须**临时清零** `MESSAGE-INTEGRITY` 与 `FINGERPRINT` 的长度字段再计算，且计算的是清零后的字节流。

本设计的编解码器在写入路径上必须固化上述顺序，测试用例需断言字节序列。

---

## 7. 与 TLS 组合 / REST 口径的一致性复查（v2，[YEJ-167]）

本节是本矩阵与已确认口径的逐节对照结论，实现 issue 若发现不一致以本节为准并回填：

| 项 | 口径 | 本矩阵中的落点 |
| --- | --- | --- |
| **UDP-over-TLS / RFC 7635** | **必须**（WebRTC 客户端唯一实际使用的 TURN over TLS 路径，对齐 coturn `--use-tls`） | §5 的 `--use-tls` 行 |
| **TLS over TCP / RFC 8326** | **必须** | §5 的 `--use-tls` + TCP 行 |
| **RFC 6061（TURN over TLS over UDP）** | **仅接收兼容**，不作为主路径；已被 RFC 9263 标记 obsoleted | 架构文档 §0.1 勘误、§8.1 |
| **TURN over TCP（明文）** | **必须** | §1 的 `0x0008` / `0x0009` / `0x0014`（Send Request / Data Indication / Send Indication） |
| **ICE-TCP 协商** | **必须** | §1 / §3 的完整 attribute 支持面 |
| **REST 双鉴权头名** | Bearer token = `Authorization: Bearer <token>`；HMAC 签名 = `X-QuickRelay-Date` + `X-QuickRelay-Signature`；可各自开关、可同时启用，同时启用时 **Bearer 优先** | 架构文档 §9.5 |
| **REST HTTP 错误码** | `401` / `403` / `400` / `404` / `409`（含凭证类键 DELETE 与需重启项） | 架构文档 §9.5 |

**错误码命名空间区分（防止混淆）**：本矩阵 §4 的 `401` / `437` / `440` / `441` / `442` / `486` / `508` 等是 **TURN / STUN 协议错误码**（`ERROR-CODE` attribute，RFC 8656 §19 + RFC 5389 §15.6），出现在 STUN/TURN 消息体内；架构文档 §9.5 的 `401` / `403` / `409` 等是 **REST 端点的 HTTP 状态码**。两者编号相同但**不属于同一命名空间**，测试断言必须明确是哪种（协议码断言 `ERROR-CODE` 属性值，HTTP 码断言响应状态行）。
