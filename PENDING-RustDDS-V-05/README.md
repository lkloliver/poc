# PENDING: RustDDS 0.14.3 (0.15.1 master verified) — HEARTBEAT firstSN poisons the receive watermark (silent stall) (V-05)

| Item | Details |
|---|---|
| CVE ID | Pending (not assigned) |
| Application form | `new_vul/rustdds/disclosure/V-05-cveform.md` |
| Application status | Prepared; submission pending (form marked 待提交) |
| Findings covered | V-05 |
| Affected product | RustDDS 0.14.3 (0.15.1 master verified) |
| Vulnerability details | `Detail.md` |
| Proof of concept | `POC/` |

> Placeholder entry for a pending CVE application: the directory name deliberately carries no CVE ID.
> The original form is copied to `CVE-request.md`; PoC artifacts are under `POC/`. Paths inside the reproduction commands refer to the audit tree.

RustDDS's RTPS HEARTBEAT handling advances the reader's reliable progress markers to whatever firstSN a heartbeat declares. The handler passes the unvalidated firstSN to the writer proxy, which moves its acknowledged base and the topic cache's reliably-received marker to the declared value. A single forged heartbeat with firstSN at the 64-bit maximum therefore marks everything as already received: subsequent data on the reliable stream is silently discarded as already handled, the missing-sequence computation stays permanently empty so no repair is ever requested, and the writer stops retransmitting.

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
(ulimit -v 2097152; ./target/release/victim 55 > /tmp/v.log 2>&1 &)
# victim 启动后打印 VICTIM_READER_ENTITY（hex 4 字节）
VICTIM_READER_ENTITY=<victim 打印的 hex> ./target/release/attack v5
# attack 流程: 真实写 10 条 phase-A → 伪造 HEARTBEAT(first=i64::MAX) → 真实写 10 条 phase-B
```

### 预期输出

**证据（2026-10-24 实测，ARM64 Ubuntu 24.04，release 构建）**
victim 收数轨迹（TICK 行 data 列）：
```
tick=11  data=1
tick=12  data=7      ← phase-A（benign #0..9）陆续到达
tick=13  data=10     ← phase-A 10/10 全部到达
tick=14  data=10     ← 恶意 HB 后 phase-B（id 2000..2009）开始发送
tick=15  data=10     ← …
（直至结束 data 恒为 10 —— phase-B 10/10 全部静默丢失，victim 无任何异常输出）
```
**对照组**（同链路、无恶意心跳）：`./target/release/attack baseline 20` → data=20/20 全部到达 → 证明 phase-B 丢失完全由恶意 HEARTBEAT 造成，链路本身可靠。
攻击日志：`V5 forged HB first=i64::MAX last=i64::MAX reader_entity=[00,00,00,07] writer_entity=[00,00,00,02]`（victim user reader/writer 的真实 entity，匹配 victim 打印值）。

## Files

| File | Purpose |
|---|---|
| `CVE-request.md` | Copy of the CVE application form |
| `POC/Cargo.lock` | artifact |
| `POC/Cargo.toml` | configuration |
| `POC/src/lib.rs` | injector / reproduction script |
| `POC/src/bin/attack.rs` | injector / reproduction script |
| `POC/src/bin/victim.rs` | injector / reproduction script |
