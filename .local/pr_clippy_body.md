## 收口补充：`quickrelay-protocol` clippy 归零

YEJ-140 的最后一个未闭环项：之前本环境没装 clippy，只跑了 `cargo check --all-targets` 作替代验证。现在装上 clippy 0.1.98 后跑了一遍，本 crate 有 23 条 warning，全部清掉。

### 结果

- `cargo clippy -p quickrelay-protocol --all-targets`：**0 warning**（原 14 lib + 9 test）
- `cargo test -p quickrelay-protocol`：**122 passed / 0 failed**
- 纯 style 改动，5 个文件，+24 / −29 行，无语义变更、没有放宽任何断言

### 改了什么（全是机械等价替换）

1. RFC 8489 §14.7 的 SHA-256 tag 长度规则（16–32 且 4 的倍数）在 4 处手写 `>= && <= && % 4 == 0`，统一成 `(MIN..=MAX).contains(&n) && n.is_multiple_of(4)` —— 顺带把 message.rs 里那个被 clippy 折叠过的双层 `if` 恢复成可读的多行条件。
2. `is_multiple_of` 替换 `% N == 0 / != 0`（3 处）。
3. `.then(|| x)` → `.then_some(x)`、省略多余 lifetime、去掉 `&str` 上冗余的 `.as_bytes()` 与整段切片、`assert_eq!(x, true)` → `assert!(x)`、`== false` → 直接取反、去掉一次恒等 `TransactionId::from` 转换。

### 没做的事

- **没有跑 `cargo fmt`。** 这个 crate 在合入前本来就不是 rustfmt-clean（没有 `rustfmt.toml`，crate 是超过 100 列的宽度写的），`cargo fmt -p quickrelay-protocol` 会产生 +1247 行的纯格式 churn，会把实质改动淹没掉。本 PR 只留 clippy 那一处 diff。如果后面想统一格式，单开一个 PR 专门做。
- `quickrelay-binding` 还剩 7 条 clippy warning（`decision.rs` 6 处 `redundant_field_names`、`change_request.rs:63` 1 处 `identity_op` 的 `<< 0`），那是 YEJ-142 的 crate，没有动它，避免踩在 142 的进行中改动上。要清的话说一声。

### 为什么是新分支

`agent/claude-01/yej-140` 已经通过 PR #4 合进 `main`（merge commit `079480d`），在它上面继续追加提交会让已合 PR 的状态变模糊，所以从 `origin/main` 切了 `agent/claude-01/yej-140-clippy`。

### push

按你说的多试了几次：前 10 次全部失败（`Failed to connect to github.com port 443` / `Recv failure: Connection was reset` 交替），第 11 次成功。提交是 `b4b21f2`，本地和远端一致。

🤖 Generated with [Claude Code](https://claude.com/claude-code)
