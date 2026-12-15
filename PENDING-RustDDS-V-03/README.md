# PENDING: RustDDS 0.14.3 (0.15.1 master verified) — HEARTBEAT range unbounded iteration and iterator wrap (V-03)

| Item | Details |
|---|---|
| CVE ID | Pending (not assigned) |
| Application form | `new_vul/rustdds/disclosure/V-03-cveform.md` |
| Application status | Prepared; submission pending (form marked 待提交) |
| Findings covered | V-03 |
| Affected product | RustDDS 0.14.3 (0.15.1 master verified) |
| Vulnerability details | `Detail.md` |
| Proof of concept | `POC/` |

> Placeholder entry for a pending CVE application: the directory name deliberately carries no CVE ID.
> The original form is copied to `CVE-request.md`; PoC artifacts are under `POC/`. Paths inside the reproduction commands refer to the audit tree.

RustDDS's RTPS HEARTBEAT handling materializes the full sequence-number range that a heartbeat advertises. RtpsWriterProxy::missing_seqnums iterates from max(firstSN, base) to lastSN and pushes every number into a vector; the entry checks reject only firstSN below one, and the range width is unbounded. A single 52-byte HEARTBEAT with lastSN near the 64-bit maximum makes the single-threaded event loop iterate on the order of 10^18 times while the vector consumes memory until allocation fails and the process aborts, with every entity in the process unserved meanwhile.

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
./target/release/attack v3        # HEARTBEAT(first=2, last=i64::MAX-1, count=1e9) 到内置 SEDP reader
```

### 预期输出

**证据（2026-10-24 实测，ARM64 Ubuntu 24.04，release 构建，ulimit -v 8GB）**
victim RSS 轨迹 + 探针：
```
tick=6..11  probe=0→6         ← SPDP/SEDP 正常，attack 探针流被处理
tick=11     rss_kb=10980      ← 恶意 HEARTBEAT 到达前
tick=12     rss_kb=51928      probe=7   ← missing_seqnums Vec 开始暴涨，探针流停止被处理
tick=13     rss_kb=3736512    probe=7   ← 1 秒内 RSS 冲到 3.7GB
memory allocation of 8589934592 bytes failed   ← Vec 扩容请求 8GB 撞 ulimit，进程 abort
```
**阻塞证据**: probe 计数冻结在 7（正常探针 500ms/条）；**内存证据**: RSS 10.9MB → 3.7GB（单 tick）→ abort。
**debug 构建实测**（同 PoC，`target/debug/victim`，`last=i64::MAX`）: RSS 同样线性涨至 8GB cap 后 abort（`memory allocation of 8589934592 bytes failed`）——`sequence_number.rs:127` 的理论溢出 panic 点（`begin+1` 于 begin=i64::MAX 处）在到达前被 OOM 抢先（循环体逐项 push，10^9 项即耗尽 8GB，而溢出需迭代 9.2×10^18 项）。两构建的**实际可用攻击效果一致**：阻塞 + OOM abort。

## Files

| File | Purpose |
|---|---|
| `CVE-request.md` | Copy of the CVE application form |
| `POC/Cargo.lock` | artifact |
| `POC/Cargo.toml` | configuration |
| `POC/src/lib.rs` | injector / reproduction script |
| `POC/src/bin/attack.rs` | injector / reproduction script |
| `POC/src/bin/victim.rs` | injector / reproduction script |
