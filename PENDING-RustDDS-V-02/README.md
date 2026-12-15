# PENDING: RustDDS 0.14.3 (0.15.1 master verified) — GAP large range materializes per-sequence entries (V-02)

| Item | Details |
|---|---|
| CVE ID | Pending (not assigned) |
| Application form | `new_vul/rustdds/disclosure/V-02-cveform.md` |
| Application status | Prepared; submission pending (form marked 待提交) |
| Findings covered | V-02 |
| Affected product | RustDDS 0.14.3 (0.15.1 master verified) |
| Vulnerability details | `Detail.md` |
| Proof of concept | `POC/` |

> Placeholder entry for a pending CVE application: the directory name deliberately carries no CVE ID.
> The original form is copied to `CVE-request.md`; PoC artifacts are under `POC/`. Paths inside the reproduction commands refer to the audit tree.

RustDDS's RTPS GAP handling materializes the irrelevant sequence-number range declared in the submessage one number at a time. When the declared gap_start is above the reader's current base, RtpsWriterProxy::irrelevant_changes_range inserts a not-available marker into a BTreeMap for every sequence number in the declared range, and the map-size cap runs only after the loop finishes. Both range endpoints are attacker-controlled 64-bit values accepted without a width check, so a single 52-byte GAP submessage with a large declared range drives the single-threaded event loop into a synchronously unbounded loop while memory grows per iteration until allocation fails and the process aborts.

## Reproduction

### 环境

- 平台：Linux（实测 ARM64 Ubuntu 24.04，rustc 1.99.1；要求 1.88+，需 ~/.cargo/bin 在 PATH）
- 对象：RustDDS 0.14.3（crates.io 固定版本，零依赖零修改）
- 隔离：domain 87 + 仅 127.0.0.1；victim 以 ulimit -v 2GiB 与 timeout 包裹
- 本整理不改变复现口径，命令均出自原始摘要与 repro.sh

### 构建

cd harness && cargo build --release        # 绝大多数模式
cd harness && cargo build                 # 需 debug 受害者的模式（v4panic）
## 或直接 bash repro.sh <mode>，脚本会自动构建并起 victim

### 复现

**复现步骤**
```bash
cd /root/dds-audit/rustdds/harness
(ulimit -v 8388608; ./target/release/victim 40 > /tmp/v.log 2>&1 &)
./target/release/attack v2          # 默认 gap_start=10000, base=2^40, num_bits=0
# 参数化: ./target/release/attack v2 <base> <gap_start>
```
前置：attack 以真实 rustdds 参与者入域（domain 87），SPDP/SEDP 自动完成（builtin proxy + user endpoint 匹配）。

### 预期输出

**证据（2026-10-24 实测，ARM64 Ubuntu 24.04，release 构建，ulimit -v 8GB）**
victim RSS 轨迹（TICK 每 1s）：
```
tick=17 rss_kb=10928          ← GAP 到达前
tick=18 rss_kb=3899988        ← 大循环开始，BTreeMap 疯长
tick=20 rss_kb=5073372
tick=23 rss_kb=6862308        ← 每 tick ~600MB 线性增长
tick=25 rss_kb=8032912        ← 逼近 8GB 上限
memory allocation of 232 bytes failed   ← 进程 abort（连 232B 都分配不出）
```
探针计数冻结在 7（事件循环被循环占死，正常 500ms 周期探针流不再被处理）→ **阻塞 + 内存耗尽双重效应**。
**对照组**：合法小 GAP（gap_start=2 ≤ ack_base）走 if 分支 O(1) split_off，无任何异常（此对照同时说明 `gap_start ≤ ack_base` 时不受影响）。

## Files

| File | Purpose |
|---|---|
| `CVE-request.md` | Copy of the CVE application form |
| `POC/Cargo.lock` | artifact |
| `POC/Cargo.toml` | configuration |
| `POC/src/lib.rs` | injector / reproduction script |
| `POC/src/bin/attack.rs` | injector / reproduction script |
| `POC/src/bin/victim.rs` | injector / reproduction script |
