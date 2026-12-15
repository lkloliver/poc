# PENDING: RustDDS 0.14.3 (0.15.1 master verified) — DATAFRAG short payload zero-fills a false complete sample (V-07)

| Item | Details |
|---|---|
| CVE ID | Pending (not assigned) |
| Application form | `new_vul/rustdds/disclosure/V-07-cveform.md` |
| Application status | Prepared; submission pending (form marked 待提交) |
| Findings covered | V-07 |
| Affected product | RustDDS 0.14.3 (0.15.1 master verified) |
| Vulnerability details | `Detail.md` |
| Proof of concept | `POC/` |

> Placeholder entry for a pending CVE application: the directory name deliberately carries no CVE ID.
> The original form is copied to `CVE-request.md`; PoC artifacts are under `POC/`. Paths inside the reproduction commands refer to the audit tree.

RustDDS's RTPS DATAFRAG reassembly accepts fragments whose payload is shorter than the bytes they claim to cover. For a non-final fragment carrying fewer bytes than its declared fragment count times the fragment size, the reassembly path only logs an error, copies the bytes that did arrive, and marks all declared fragments as received. The buffer was zero-filled when allocated, so the missing bytes are delivered to the application as zeros inside a sample the reader treats as complete and acknowledges to the writer.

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
cd harness
(ulimit -v 2097152; ./target/release/victim 26 &)
VICTIM_READER_ENTITY=<hex> ./target/release/attack v8 a      # 攻击组
VICTIM_READER_ENTITY=<hex> ./target/release/attack v8 ctrl   # 对照组
```
载荷: Msg{id=0x41414141, text="B"×16}，CDR body 28B（id + strlen + text），payload 32B（含 4B 封装头），fragment_size=8，4 片。攻击组第 2 片（非末片）只携带 4/8 字节。

### 预期输出

**证据（2026-10-24 实测，release，victim 应用层输出）**
- **对照组**: `VICTIM_DATA id=1094795585 text=BBBBBBBBBBBBBBBB`（16×B，无损）
- **攻击组**: `VICTIM_DATA id=1094795585 text=^@^@^@^@BBBBBBBBBBBB`（cat -v 显示）——**前 4 字符被零字节顶替**，样本仍被标记完整并正常递交，应用层无任何异常提示
- victim 日志仅一条 `Received DATAFRAG too small ... payload length = 4`（error 级），数据照常入库

## Files

| File | Purpose |
|---|---|
| `CVE-request.md` | Copy of the CVE application form |
| `POC/Cargo.lock` | artifact |
| `POC/Cargo.toml` | configuration |
| `POC/src/lib.rs` | injector / reproduction script |
| `POC/src/bin/attack.rs` | injector / reproduction script |
| `POC/src/bin/victim.rs` | injector / reproduction script |
