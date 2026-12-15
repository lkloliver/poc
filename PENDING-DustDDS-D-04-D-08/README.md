# PENDING: Dust DDS 0.16.0 — GAP range/set unbounded state + ACKNACK bitmap OOB (D-04 + D-08)

| Item | Details |
|---|---|
| CVE ID | Pending (not assigned) |
| Application form | `new_vul/dustdds/disclosure/D-04-D-08-cveform.md` |
| Application status | Prepared; submission pending (form marked 待提交) |
| Findings covered | D-04, D-08 |
| Affected product | Dust DDS 0.16.0 |
| Vulnerability details | `Detail.md` |
| Proof of concept | `POC/` |

> Placeholder entry for a pending CVE application: the directory name deliberately carries no CVE ID.
> The original form is copied to `CVE-request.md`; PoC artifacts are under `POC/`. Paths inside the reproduction commands refer to the audit tree.

Dust DDS's RTPS GAP handling feeds both declared parts of the submessage into the reader's sequence-number state without bounds. The range loop iterates from the declared gap_start to the declared base, both attacker-controlled 64-bit values with no width limit, so a single GAP submessage can occupy the executor thread indefinitely, hanging every participant in the process without crashing.

## Reproduction

### D-04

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
bash /tmp/drun.sh d4     # GAP [1, i64::MAX) numBits=0
```

### 预期输出

**证据（release victim）**
victim 仅输出 6 个 TICK 后**永久冻结**（70 秒寿命僵死在第 6 秒）：
```
TICK tick=4..6 data=3..5   ← 此后 64 秒零输出
victim 进程存在但僵死（主线程阻塞在 read RPC，等待挂死的执行器）
```
`irrelevant_change_set` 为 O(1) 但迭代次数 ~9.2×10^18 —— 不可完成。

---

### D-08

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
bash /tmp/drun.sh d8     # GAP(gap_start=MAX-1, base=MAX, set={MAX}) → HEARTBEAT(count=2e9)
```

### 预期输出

**证据（release victim）**
```
thread 'Dust DDS Executor' panicked at .../submessage_elements.rs:30:13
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
