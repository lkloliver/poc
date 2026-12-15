# PENDING: Dust DDS 0.16.0 — INFO_REPLY placeholder todo!() crashes on an unauthenticated packet (D-01)

| Item | Details |
|---|---|
| CVE ID | Pending (not assigned) |
| Application form | `new_vul/dustdds/disclosure/D-01-cveform.md` |
| Application status | Prepared; submission pending (form marked 待提交) |
| Findings covered | D-01 |
| Affected product | Dust DDS 0.16.0 |
| Vulnerability details | `Detail.md` |
| Proof of concept | `POC/` |

> Placeholder entry for a pending CVE application: the directory name deliberately carries no CVE ID.
> The original form is copied to `CVE-request.md`; PoC artifacts are under `POC/`. Paths inside the reproduction commands refer to the audit tree.

Dust DDS's RTPS submessage dispatch contains an unimplemented placeholder on the receive path. The overall-message parser accepts INFO_REPLY submessages and keeps them, while the receiver's per-submessage consumption handles every other kind but maps INFO_REPLY to a not-yet-implemented panic macro. A single unauthenticated 28-byte UDP packet containing an INFO_REPLY submessage with a zero locator count therefore panics the executor thread that runs every participant in the process; on the affected release the process dies outright or becomes unresponsive with no recovery. The panic is unconditional in both debug and release builds, and no discovery or matching is required to reach the arm.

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
bash /tmp/drun.sh d1     # attack 模式 d1: INFO_REPLY(numLocators=0)
```

### 预期输出

**证据（2026-10-25 实测，release victim）**
```
thread 'Dust DDS Executor' panicked at dust_dds-0.16.0/src/rtps/message_receiver.rs:41:57:
thread 'main' panicked at .../std_runtime/executor.rs:133:49:   ← 级联
```
28 字节包（RTPS 头 + 4B 子消息头 + 4B numLocators=0）→ 执行器线程死亡 → **该进程全部参与者停摆且无重启**。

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
