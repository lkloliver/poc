# PENDING: Dust DDS 0.16.0 — Forged fragment completion triggers full data_size preallocation (D-06)

| Item | Details |
|---|---|
| CVE ID | Pending (not assigned) |
| Application form | `new_vul/dustdds/disclosure/D-06-cveform.md` |
| Application status | Prepared; submission pending (form marked 待提交) |
| Findings covered | D-06 |
| Affected product | Dust DDS 0.16.0 |
| Vulnerability details | `Detail.md` |
| Proof of concept | `POC/` |

> Placeholder entry for a pending CVE application: the directory name deliberately carries no CVE ID.
> The original form is copied to `CVE-request.md`; PoC artifacts are under `POC/`. Paths inside the reproduction commands refer to the audit tree.

Dust DDS's RTPS DATAFRAG reassembly decides completion and sizes its buffer from the submessage's declared header values alone. A sample is declared complete when the sum of the buffered submessages' declared fragment counts equals the declared total fragment count derived from data_size and fragment_size, without checking that real payload bytes cover the span, and upon completion the reconstruction allocates a buffer with the declared data_size as capacity before copying any payload.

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
bash /tmp/drun.sh d6     # 每个候选 sn 发 (start=1,count=65535)+(start=65536,count=2)，fs=65535, data_size=0xFFFFFFFF → Σ=65537==expected
```

### 预期输出

**证据（release victim, ulimit -v 2GiB）**
```
memory allocation of 4294967295 bytes failed
```
进程 abort。4180 字节包 → 4GiB 分配请求（放大 ~10^6）。与 RustDDS V-1 同类（CVE-2026-22590 家族）。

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
