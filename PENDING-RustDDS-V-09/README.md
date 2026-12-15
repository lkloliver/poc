# PENDING: RustDDS 0.14.3 (0.15.1 master verified) — Forged SPDP dispose evicts an arbitrary participant (V-09)

| Item | Details |
|---|---|
| CVE ID | Pending (not assigned) |
| Application form | `new_vul/rustdds/disclosure/V-09-cveform.md` |
| Application status | Prepared; submission pending (form marked 待提交) |
| Findings covered | V-09 |
| Affected product | RustDDS 0.14.3 (0.15.1 master verified) |
| Vulnerability details | `Detail.md` |
| Proof of concept | `POC/` |

> Placeholder entry for a pending CVE application: the directory name deliberately carries no CVE ID.
> The original form is copied to `CVE-request.md`; PoC artifacts are under `POC/`. Paths inside the reproduction commands refer to the audit tree.

RustDDS's SPDP participant discovery removes discovered participants on the strength of the participant GUID carried in the dispose message payload, without checking that it matches the RTPS message header's source prefix. A forged 72-byte SPDP dispose whose payload names any known participant makes the discovery database delete that participant and every discovered reader and writer under its prefix, silently tearing down all matching and data flow between the victim and the target while the application sees no error.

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
(ulimit -v 2097152; RUST_LOG=rustdds=info ./target/release/victim 35 &)
./target/release/attack v9 real    # 驱逐真实已匹配参与者（本演示以攻击者自身 participant 为目标，源前缀为伪造）
./target/release/attack v9 ctrl    # 对照：驱逐不存在的 GUID
```
攻击包: 72 字节。RTPS 头 prefix=伪造（0xAABB…BEEF）+ DATA(readerId=000100.c7, writerId=000100.c2, **Key 标志**, writerSN=1) + PL_CDR(仅 PID_PARTICIPANT_GUID=目标 16B GUID + SENTINEL)。

### 预期输出

**证据（2026-10-24 实测，release）**
- **实验组**: 发包时刻（18:58:26，攻击进程 15 秒后才退出——排除退出清理混淆）victim **立即**打印 11 条拆除：
  `Removed reader proxy. topic="VulnEcho"/"DCPSParticipant"/"DCPSPublication"/… reader=GUID {目标参与者…}`；存活探针计数自该秒起**冻结**（数据流被静默切断，victim 应用层无任何错误）。
- **对照组**（同构包、GUID 指向不存在参与者）: 发包时刻零拆除；victim 的拆除事件仅出现在攻击进程正常退出时刻（合法 SEDP dispose），数据流持续到运行结束。

## Files

| File | Purpose |
|---|---|
| `CVE-request.md` | Copy of the CVE application form |
| `POC/Cargo.lock` | artifact |
| `POC/Cargo.toml` | configuration |
| `POC/src/lib.rs` | injector / reproduction script |
| `POC/src/bin/attack.rs` | injector / reproduction script |
| `POC/src/bin/victim.rs` | injector / reproduction script |
