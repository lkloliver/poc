# PENDING: RustDDS 0.14.3 (0.15.1 master verified) — SPDP participant injection leaks memory without bound (68-year lease) (V-10)

| Item | Details |
|---|---|
| CVE ID | Pending (not assigned) |
| Application form | `new_vul/rustdds/disclosure/V-10-cveform.md` |
| Application status | Prepared; submission pending (form marked 待提交) |
| Findings covered | V-10 |
| Affected product | RustDDS 0.14.3 (0.15.1 master verified) |
| Vulnerability details | `Detail.md` |
| Proof of concept | `POC/` |

> Placeholder entry for a pending CVE application: the directory name deliberately carries no CVE ID.
> The original form is copied to `CVE-request.md`; PoC artifacts are under `POC/`. Paths inside the reproduction commands refer to the audit tree.

RustDDS's SPDP participant discovery admits an unlimited number of announced participants. The discovery database inserts every newly announced GUID prefix unconditionally, with no participant-count bound, and the event loop additionally creates reader and writer proxies for the endpoints each announcement advertises. Cleanup removes a participant only after its announced lease duration elapses, and the lease is taken from the payload, where a value of i32::MAX seconds disables removal for about 68 years.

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
(ulimit -v 2097152; ./target/release/victim 140 &)
./target/release/attack v10 20000 100     # 2 万伪参与者, ~250/s
# 对照: victim 闲置运行相同时长
```

### 预期输出

**证据（2026-10-24 实测，release）**
- **注入期 RSS 线性增长**: `11,024 KB (tick15) → 13,464 → 18,144 → 22,620 → 27,116 → 31,780 → 35,072 → 38,852 KB (tick43)`——每秒 ~+1.1MB，与注入速率线性对应；
- **注入结束**: 稳定 `50,196 KB`（**+39.3MB / 2 万包 ≈ 2KB 每伪参与者**，因 68 年租约**永不回收**）；
- **对照组**（同 victim 闲置 60s）: RSS 恒定 `10,944 KB`（零增长）；
- 小样本验证: 200 包 → `New remote participant` 日志 202 条（200/200 全部入库）；
- 宿主机安全: 实验全程 ulimit 2GB，系统 free 余量正常。

## Files

| File | Purpose |
|---|---|
| `CVE-request.md` | Copy of the CVE application form |
| `POC/Cargo.lock` | artifact |
| `POC/Cargo.toml` | configuration |
| `POC/src/lib.rs` | injector / reproduction script |
| `POC/src/bin/attack.rs` | injector / reproduction script |
| `POC/src/bin/victim.rs` | injector / reproduction script |
