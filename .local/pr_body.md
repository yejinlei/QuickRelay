## 补上 workspace 最后一批 clippy warning

140 里我标出的那条尾巴（`quickrelay-binding` 8 条 warning）在这里清掉，workspace 现在整体 clippy 干净。

### 结果

- `cargo clippy --workspace --all-targets`：**0 warning**（原来 binding 有 8 条，其余 crate 已在上一个 PR 清过）
- `cargo test --workspace`：**280 passed / 0 failed**（binding 73、protocol 122、server 33、transport 35、binding_e2e 12、ice_tcp_loopback 5）
- 2 个文件，+9 / −8 行，无语义变更

### 改了什么

1. `change_request.rs:63` `ChangeRequest::to_value` 里的 `<< 0` 是恒等操作（identity_op），去掉。位布局不变：`change_ip` 在 bit0、`change_port` 在 bit1。
2. `decision.rs` 6 处 `ice: ice` → `ice`（field shorthand）。
3. `decision.rs` 一处 `let mut ice = IceAttributes::default(); ice.priority = Some(...)` 改成复用已有的 `ice_value` helper + struct update 语法，取值完全一样（`role = IceRole::default()`、`tiebreaker = None`、`use_candidate = false`、`priority = Some(0x6e00_01ff)`）。

都是 style，没有改任何 RFC 语义、没有放宽断言，也没跑 `cargo fmt`（这个仓库没有 `rustfmt.toml`，全量格式化会产生上千行无关 churn）。

🤖 Generated with [Claude Code](https://claude.com/claude-code)
