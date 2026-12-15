# PENDING: Dust DDS 0.16.0 — Discovery parameter string length 0 underflow (D-03)

| Item | Details |
|---|---|
| CVE ID | Pending (not assigned) |
| Application form | `new_vul/dustdds/disclosure/D-03-cveform.md` |
| Application status | Prepared; submission pending (form marked 待提交) |
| Findings covered | D-03 |
| Affected product | Dust DDS 0.16.0 |
| Vulnerability details | `Detail.md` |
| Proof of concept | `POC/` |

> Placeholder entry for a pending CVE application: the directory name deliberately carries no CVE ID.
> The original form is copied to `CVE-request.md`; PoC artifacts are under `POC/`. Paths inside the reproduction commands refer to the audit tree.

Dust DDS's CDR deserialization of discovery-parameter strings subtracts one from the declared length without checking that it is positive. For a declared length of zero the subtraction underflows: in debug builds it panics immediately, and in release builds it wraps to the unsigned maximum so that the following bounds check, which adds the length to the current position, wraps as well and passes, after which the slice index panics.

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
bash /tmp/drun.sh d3     # SPDP DATA 携带 PID_DOMAIN_TAG(0x4014) 字符串 len=0
```

### 预期输出

**证据（release victim）**
```
thread 'Dust DDS Executor' panicked at .../rtps_data_representation.rs:351:31
thread 'main' panicked at .../executor.rs:133:49
```
（release 下 0-1 回绕为 usize::MAX → `pos+length` 再回绕绕过 :348 边界检查 → :351 切片越界；比侦察预测的 :284 深一层，同样致命。）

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
