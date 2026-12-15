# PENDING: HEARTBEAT range unbounded iteration and iterator wrap (V-03) — Vulnerability Details

RustDDS 0.14.3 (0.15.1 master verified). Application form: `new_vul/rustdds/disclosure/V-03-cveform.md`.

> CVE status: pending — no CVE ID assigned. Rename this directory when an ID is issued.

## Summary

RustDDS's RTPS HEARTBEAT handling materializes the full sequence-number range that a heartbeat advertises. RtpsWriterProxy::missing_seqnums iterates from max(firstSN, base) to lastSN and pushes every number into a vector; the entry checks reject only firstSN below one, and the range width is unbounded. A single 52-byte HEARTBEAT with lastSN near the 64-bit maximum makes the single-threaded event loop iterate on the order of 10^18 times while the vector consumes memory until allocation fails and the process aborts, with every entity in the process unserved meanwhile.

> 档案副本：内容与 ../../details-cn/V-03.md 完全一致（2026-11-07 三件套整理时纳入，未作改动；中文为原始工作语言）。


> 复核基线：0.14.3（c0769199b41a，2026-09-21 tag）逐行核实 + 上游 master
> （cde6e4fd3a58，2026-10-29）逐位核对 + git 考据。定性：单包事件循环
> 阻塞 + 内存耗尽（CWE-834），迭代器在 i64::MAX 处的回绕使 release
> 构建存在真死循环变体。

## 一、详细代码利用事件流

前置：受害者内置 SEDP reader 为 Reliable 且对每个 SPDP 发现的参与者自动
安装 proxy（L1/L2；攻击者以真实参与者入域即满足）。

事件流（0.14.3 行号）：

1. 攻击者发送 52 字节 HEARTBEAT：`firstSN = 2`，`lastSN = i64::MAX - 1`，
   count 递增，writerId 命中已匹配内置 writer。
2. `Reader::handle_heartbeat_msg`（rtps/reader.rs:864-963）门控依次通过：
   Reliable 且非 stateless（:873-885）、proxy 存在（:887-893）、count
   递增（:906-910）。唯一的数值检查是 `first_sn < 1` 打 warn 并继续
   （:895-900）；**没有 first ≤ last 之外的区间宽度上限**（callee 自己
   兜底了 first > last 的情形，见下）。
3. `RtpsWriterProxy::missing_seqnums(first, last)`（rtps/rtps_writer_proxy.rs:
   140-196）：first > last 时直接返回空 vec（:146-156，含 first == last+1
   的合法"无可用"情形），因此攻击取 first < last 规避该守卫。随后
   `relevant_interval = range_inclusive(max(first, ack_base), last)`
   （:160-163），主循环对区间**逐项** push 进 Vec（:178-193），每项 8
   字节。
4. 迭代器 `SequenceNumberRange::next`（structure/sequence_number.rs:
   119-128）：`self.begin = b + SequenceNumber::new(1)` 是普通 i64 加法
   （:125）。当 last = i64::MAX 时，begin 行进到 i64::MAX 后 +1：
   debug 构建整数溢出 panic；release 构建回绕为 i64::MIN，此后
   `begin > end` 永不成立，**迭代器永不终止**（真死循环），Vec 持续
   增长直至 OOM。
5. 实际效果两构建一致：OOM 抢在理论终点之前到来（10^9 项即 8GB），
   事件循环全程被占死（探针计数冻结）。

审计的实测证据（2026-10-24，release，ulimit 8GB）：RSS 一个 tick 内
10,980KB → 3,736,512KB，随后 `memory allocation of 8589934592 bytes
failed` abort；probe 冻结在 7。debug 构建同 PoC 同样先 OOM abort
（sequence_number.rs:127 的溢出 panic 点需迭代 9.2×10^18 项才会到达，
被 OOM 抢先）。

## 二、官方角度：代码为什么长这样

- `missing_seqnums` 的逐项物化是"把心跳声明区间与本地已知集合做差集"
  的最直白实现，自 rtps_writer_proxy.rs 文件诞生（2023-05-27）即如此；
  正常网络里 [first,last] 是真实writer的发送窗口，宽度天然有界，因此
  开发者没有为它设防。
- SequenceNumberRange 迭代器自 2020-06-15 模块化（ba87249ee7）起使用
  普通加法；SequenceNumber 的新类型包装让编译器挡住了多数混用，但
  挡不住"合法 i64 值域内部的回绕"。V-05 的溢出链（plus_1 家族）是
  同一根因在不同位点的表现。
- 入口侧 :895-900 只打 warn 的写法说明负值/零 first_sn 曾被遇到过，
  处理方式是"记日志但不拒绝"，区间宽度则从未进入校验清单。

## 三、既有 CVE / issue / 最新修复状态

- 无 CVE、GHSA、RUSTSEC 记录。
- **公开 issue #462（open，2026-10-29）**：第 2 项明确覆盖本项
  （"missing_seqnums materializes a HEARTBEAT's full [first,last] range
  ... element-by-element"，引用 rtps_writer_proxy.rs:158-193），并顺带
  记录了 plus_1 在 i64::MAX 的溢出（sequence_number.rs:47-49 等），
  口径为加固建议、无 PoC。本审计补充端到端 PoC 与 OOM/冻结证据。
- 最新修复状态：**master 未修**。rtps_writer_proxy.rs 与
  sequence_number.rs 逐字未变；master 的 handle_heartbeat_msg（:880 起）
  仍在 :929 调用 missing_seqnums(first_sn, last_sn)，无宽度校验。

## 四、定性与严重性

- 单包（52B）阻塞事件循环 + OOM abort；HEARTBEAT 是 Reliable 协议核心
  报文（响应 ACKNACK 调度都依赖它），不可在协议层剔除。release 的
  i64::MAX 回绕变体给出"永不终止循环"的理论上限，实际到达前必先 OOM，
  两构建可用性影响等价。
- 建议CVSS 草稿：AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H（7.5）。
- 修复方向：区间宽度上限（与 SequenceNumberSet 的 256 位图语义对齐）；
  missing_seqnums 改为收集有限个缺失后提前返回（其余靠后续 ACKNACK
  轮次）；SequenceNumberRange::next 改 checked_add 并在 MAX 处终止。

---

**处置（2026-11-01 修订）**：#462 已公开报告相同根因并明确表述为非安全
发现（对应 #462 item 2（无界序号区间物化，missing_seqnums））。为避免重复报告与口径冲突，本项不再单独申请
CVE，与 V-01/V-02 合并为一份 issue 报告（disclosure/V-01-V-03-issue.md），
以"补充可执行证据"的定位随 #462 的非安全口径处理。
