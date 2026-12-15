# PENDING: RustDDS 0.14.3 (0.15.1 master verified) — NACK_FRAG base has no lower bound (512 MiB / underflow panic) (V-04)

| Item | Details |
|---|---|
| CVE ID | Pending (not assigned) |
| Application form | `new_vul/rustdds/disclosure/V-04-cveform.md` |
| Application status | Prepared; submission pending (form marked 待提交) |
| Findings covered | V-04 |
| Affected product | RustDDS 0.14.3 (0.15.1 master verified) |
| Vulnerability details | `Detail.md` |
| Proof of concept | `POC/` |

> Placeholder entry for a pending CVE application: the directory name deliberately carries no CVE ID.
> The original form is copied to `CVE-request.md`; PoC artifacts are under `POC/`. Paths inside the reproduction commands refer to the audit tree.

RustDDS's RTPS NACK_FRAG handling trusts the submessage's fragment-number-set base without validating that it is at least one. NumberSet deserialization bounds only the bitmap bit count, and the writer forwards the set to RtpsReaderProxy::mark_frags_requested, which subtracts one from each fragment number to index a bit vector and grows the vector to cover the resulting index. A base of zero underflows the index computation and panics the event-loop thread in debug builds, while a large base such as 0xFFFFFFFF grows the bit vector to 512 MiB of resident memory from a single 56-byte packet, repeatable per sequence number.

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

**复现（2026-10-24 实测）**
```bash
cd harness
(ulimit -v 2097152; ./target/release/victim 35 &)
VICTIM_WRITER_ENTITY_HEX=<victim打印> ./target/release/attack v4 4294967295   # base=0xFFFFFFFF
VICTIM_WRITER_ENTITY_HEX=<...> ./target/release/attack v4 0                    # base=0 (debug victim)
```

### 预期输出

**证据**
- **放大变体（release，v4_f3 全程轨迹）**: RSS `10,980 KB → 86,840 KB (tick13) → 1,059,564 KB (tick14 峰值≈1.01GB, grow 的瞬时双倍) → 稳态 535,272 KB (512MiB 常驻)`；同时 `handle_repair_frags_send_worker: SequenceNumber(1) missing` ERROR 证明 frags_requested 条目已建立。**56 字节单包 → 512MiB 常驻（放大 ~10^7）**。
- **bit-vec 0.10 独立验证**: `grow(4_294_967_295,false)` 后 RSS=526,244KB——分配立即发生，非常驻预留。
- **panic 变体（debug victim, base=0）**:
  ```
  thread 'RustDDS Participant 0 event loop' panicked at rtps_reader_proxy.rs:555:17:
  attempt to subtract with overflow
  ```
  事件循环线程死亡（probe 冻结在 7），56 字节单包。
- **对照**: ACKNACK 同链路 sanity 检查 10/10 触发（"Request for SN zero"），证明链路通畅且仅 NACKFRAG 的 base 语义缺失。

## Files

| File | Purpose |
|---|---|
| `CVE-request.md` | Copy of the CVE application form |
| `POC/Cargo.lock` | artifact |
| `POC/Cargo.toml` | configuration |
| `POC/src/lib.rs` | injector / reproduction script |
| `POC/src/bin/attack.rs` | injector / reproduction script |
| `POC/src/bin/victim.rs` | injector / reproduction script |
