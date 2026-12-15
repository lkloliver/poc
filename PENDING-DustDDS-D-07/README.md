# PENDING: Dust DDS 0.16.0 — DATAFRAG fragment_size=0 divide-by-zero (D-07)

| Item | Details |
|---|---|
| CVE ID | Pending (not assigned) |
| Application form | `new_vul/dustdds/disclosure/D-07-cveform.md` |
| Application status | Prepared; submission pending (form marked 待提交) |
| Findings covered | D-07 |
| Affected product | Dust DDS 0.16.0 |
| Vulnerability details | `Detail.md` |
| Proof of concept | `POC/` |

> Placeholder entry for a pending CVE application: the directory name deliberately carries no CVE ID.
> The original form is copied to `CVE-request.md`; PoC artifacts are under `POC/`. Paths inside the reproduction commands refer to the audit tree.

Dust DDS's RTPS DATAFRAG handling uses the submessage's declared fragment_size as a divisor without rejecting zero. The deserializer applies no range check to the field, and the reconstruction attempt that runs after every DATAFRAG submessage computes the expected fragment count by testing divisibility and dividing the declared data_size by the declared fragment_size. A single DATAFRAG submessage declaring fragment_size zero therefore causes a division by zero, which panics unconditionally in both debug and release builds, killing the executor thread that runs every participant in the process.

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
bash /tmp/drun.sh d7     # 40× fs=0 DATAFRAG sn-scan
```

### 预期输出

**证据（release victim）**
```
thread 'Dust DDS Executor' panicked at .../rtps/writer_proxy.rs:28:5:
attempt to divide by zero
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
