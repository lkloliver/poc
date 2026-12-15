# PENDING: RustDDS 0.14.3 (0.15.1 master verified) — DATAFRAG fragment_size inconsistency leads to wrong offset/OOB write (V-08)

| Item | Details |
|---|---|
| CVE ID | Pending (not assigned) |
| Application form | `new_vul/rustdds/disclosure/V-08-cveform.md` |
| Application status | Prepared; submission pending (form marked 待提交) |
| Findings covered | V-08 |
| Affected product | RustDDS 0.14.3 (0.15.1 master verified) |
| Vulnerability details | `Detail.md` |
| Proof of concept | `POC/` |

> Placeholder entry for a pending CVE application: the directory name deliberately carries no CVE ID.
> The original form is copied to `CVE-request.md`; PoC artifacts are under `POC/`. Paths inside the reproduction commands refer to the audit tree.

RustDDS's RTPS DATAFRAG reassembly does not enforce that the fragment_size declared by later fragments equals the value adopted from the writer's first fragment. Per-submessage validation computes all span and payload bounds with the submessage's own declared fragment_size, while the reassembly write offset is computed with the assembler's fixed value, so a fragment that declares a different fragment_size passes validation and is written at an offset derived from the fixed value.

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

### 复现
```bash
VICTIM_READER_ENTITY=<hex> ./target/release/attack v8 b      # 攻击组
VICTIM_READER_ENTITY=<hex> ./target/release/attack v8 ctrl   # 对照组
```
载荷同 V-7（text="B"×16）；攻击组第 3 片声明 `fragment_size=4`（校验按 32/4=8 通过）、payload=4B `"EFGH"` → assembler（固定 8）把 4 字节写到偏移 (3-1)×8=16..20，同时正常第 3 片被跳过（20..24 保持零）。

### 预期输出

**证据（2026-10-24 实测，release）**
- **对照组**: `text=BBBBBBBBBBBBBBBB`
- **攻击组**: `text=BBBBEFGH^@^@^@^@BBBB`——攻击字节 "EFGH" 落在第 5-8 字符位（偏移 16..20），原 text[8..12] 变零
- 通过选择 `fragment_starting_num`，攻击者可把 4 字节粒度的任意内容写到样本的**任意 8 字节对齐偏移**（受限于片段跨度校验的组合）

## Files

| File | Purpose |
|---|---|
| `CVE-request.md` | Copy of the CVE application form |
| `POC/Cargo.lock` | artifact |
| `POC/Cargo.toml` | configuration |
| `POC/src/lib.rs` | injector / reproduction script |
| `POC/src/bin/attack.rs` | injector / reproduction script |
| `POC/src/bin/victim.rs` | injector / reproduction script |
