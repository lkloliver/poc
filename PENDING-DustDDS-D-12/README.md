# PENDING: Dust DDS 0.16.0 — SPDP participant injection uncapped accounting + 68-year lease (D-12)

| Item | Details |
|---|---|
| CVE ID | Pending (not assigned) |
| Application form | `new_vul/dustdds/disclosure/D-12-cveform.md` |
| Application status | Prepared; submission pending (form marked 待提交) |
| Findings covered | D-12 |
| Affected product | Dust DDS 0.16.0 |
| Vulnerability details | `Detail.md` |
| Proof of concept | `POC/` |

> Placeholder entry for a pending CVE application: the directory name deliberately carries no CVE ID.
> The original form is copied to `CVE-request.md`; PoC artifacts are under `POC/`. Paths inside the reproduction commands refer to the audit tree.

Dust DDS's SPDP participant discovery admits an unlimited number of announced participants. Every newly announced GUID prefix is appended to the discovered-participant list without a count limit, with its lease duration taken from the announcement payload, and each new participant additionally installs matched-endpoint detectors and announcers. Removal happens only when the elapsed time since the last announcement exceeds the announced lease, so an announcement declaring i32::MAX seconds disables cleanup for about 68 years.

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
bash /tmp/drun.sh d12 8000
bash /tmp/drun.sh d12 20000
```

### 预期输出

**证据（release victim）**
- 8000 包: RSS 4,484 → 6,860 KB（+2.4MB，注入后永久驻留）
- 20000 包: RSS 4,488 → 7,036 → 7,580 KB（线性增长后**稳定驻留不回收**）
- 对照（同 victim 闲置）: RSS 恒定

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
