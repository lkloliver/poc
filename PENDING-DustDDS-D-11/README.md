# PENDING: Dust DDS 0.16.0 — Forged SPDP dispose evicts an arbitrary participant (D-11)

| Item | Details |
|---|---|
| CVE ID | Pending (not assigned) |
| Application form | `new_vul/dustdds/disclosure/D-11-cveform.md` |
| Application status | Prepared; submission pending (form marked 待提交) |
| Findings covered | D-11 |
| Affected product | Dust DDS 0.16.0 |
| Vulnerability details | `Detail.md` |
| Proof of concept | `POC/` |

> Placeholder entry for a pending CVE application: the directory name deliberately carries no CVE ID.
> The original form is copied to `CVE-request.md`; PoC artifacts are under `POC/`. Paths inside the reproduction commands refer to the audit tree.

Dust DDS's SPDP participant discovery deletes discovered participants based on a key taken from the incoming message with no binding to the message's source. For a non-alive participant DATA change, the instance handle is taken from the PID_KEY_HASH inline QoS parameter, sixteen attacker-chosen bytes, and passed to the participant removal, which deletes the named participant and every matched publication and subscription under its prefix. A forged 76-byte packet with a fabricated source prefix and a key hash naming any participant therefore silently stops the victim's data flow with that participant while the application sees no error.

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
bash /tmp/drun.sh d11       # 实验组：KEY_HASH = 真实已匹配参与者
bash /tmp/drun.sh d11ctrl   # 对照组：KEY_HASH = 不存在的 GUID
```

### 预期输出

**证据（release victim，探针流计数）**
- **实验组**: 攻击发包瞬间 data 计数**冻结在 5**（此后 20+ 秒零增长，攻击进程仍在运行发探针——流量被静默丢弃）
- **对照组**: 同构包指向不存在 GUID → data 持续增长至 21（攻击进程存活期间探针正常）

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
