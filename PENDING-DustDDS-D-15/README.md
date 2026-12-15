# PENDING: Dust DDS 0.16.0 — ACKNACK base has no lower bound (underflow crash / silent stall) (D-15)

| Item | Details |
|---|---|
| CVE ID | Pending (not assigned) |
| Application form | `new_vul/dustdds/disclosure/D-15-cveform.md` |
| Application status | Prepared; submission pending (form marked 待提交) |
| Findings covered | D-15 |
| Affected product | Dust DDS 0.16.0 |
| Vulnerability details | `Detail.md` |
| Proof of concept | `POC/` |

> Placeholder entry for a pending CVE application: the directory name deliberately carries no CVE ID.
> The original form is copied to `CVE-request.md`; PoC artifacts are under `POC/`. Paths inside the reproduction commands refer to the audit tree.

Dust DDS's RTPS ACKNACK handling subtracts one from the declared sequence-number base without a lower bound. The writer computes the acknowledged frontier as base minus one from the submessage field and stores it into a marker that only advances. A forged ACKNACK declaring the 64-bit minimum base therefore underflows the subtraction: in debug builds it panics the executor thread that runs every participant in the process; in release builds it wraps to the 64-bit maximum, after which the unacknowledged-changes test compares every real sequence number against the poisoned marker, is always false, and the writer permanently stops retransmitting unacknowledged samples with no error surfaced.

## Reproduction

### 环境

- 平台：Linux（实测 ARM64 Ubuntu 24.04，rustc 1.99.1）
- 对象：dust_dds 0.16.0（crates.io 固定版本，与 tag v0.16.0 一致）
- 隔离：domain 88 + 仅 127.0.0.1；victim 以 ulimit -v 2GiB 与 timeout 包裹
- 单播端口随机分配，run.sh 用 ss 按 pid 动态解析
- 本整理不改变复现口径，命令均出自原始摘要与 run.sh

### 构建

cd harness && cargo build --release && cargo build
## cargo build 供 DBG=1 模式（D-15）使用

### 复现

### 复现
```bash
DBG=1 bash /tmp/drun.sh d15    # ACKNACK base=i64::MIN, numBits=0 (debug victim)
```

### 预期输出

**证据（debug victim）**
```
thread 'Dust DDS Executor' panicked at .../rtps/stateful_writer.rs:175:41:
attempt to subtract with overflow
```

## Files

| File | Purpose |
|---|---|
| `CVE-request.md` | Copy of the CVE application form |
| `POC/Cargo.lock` | artifact |
| `POC/Cargo.toml` | configuration |
| `POC/run.sh` | injector / reproduction script |
| `POC/src/lib.rs` | injector / reproduction script |
| `POC/src/bin/attack.rs` | injector / reproduction script |
| `POC/src/bin/victim.rs` | injector / reproduction script |
