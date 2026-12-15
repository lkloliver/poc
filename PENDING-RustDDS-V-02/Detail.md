# PENDING: GAP large range materializes per-sequence entries (V-02) — Vulnerability Details

RustDDS 0.14.3 (0.15.1 master verified). Application form: `new_vul/rustdds/disclosure/V-02-cveform.md`.

> CVE status: pending — no CVE ID assigned. Rename this directory when an ID is issued.

## Summary

RustDDS's RTPS GAP handling materializes the irrelevant sequence-number range declared in the submessage one number at a time. When the declared gap_start is above the reader's current base, RtpsWriterProxy::irrelevant_changes_range inserts a not-available marker into a BTreeMap for every sequence number in the declared range, and the map-size cap runs only after the loop finishes. Both range endpoints are attacker-controlled 64-bit values accepted without a width check, so a single 52-byte GAP submessage with a large declared range drives the single-threaded event loop into a synchronously unbounded loop while memory grows per iteration until allocation fails and the process aborts.

> 档案副本：内容与 ../../details-cn/V-02.md 完全一致（2026-11-07 三件套整理时纳入，未作改动；中文为原始工作语言）。


> 复核基线：0.14.3（c0769199b41a，2026-09-21 tag）逐行核实 + 上游 master
> （cde6e4fd3a58，2026-10-29）逐位核对 + git 考据。定性：单包同步无界
> 循环（CWE-834/400），阻塞与内存耗尽双重打击，事件循环单线程放大为
> 整个参与者失能。

## 一、详细代码利用事件流

前置：受害者与攻击者完成普通 SPDP 发现（攻击者以真实 rustdds 参与者
入域即可）。受害者对每个已发现参与者的内置端点自动安装 writer proxy，
内置 SEDP reader 恒为 Reliable，满足 L1 前提。

事件流（0.14.3 行号）：

1. 攻击者发送一个 52 字节 GAP 子消息：`gap_start = 10000`，
   `gap_list.base = 2^40`，num_bits = 0，writerId 命中已匹配的内置
   writer。
2. `Reader::handle_gap_msg`（rtps/reader.rs:1063-1135）门控：proxy 必须
   已匹配（:1077-1085）；仅有的合法性检查是 `gap_start > 0`（:1088-1094）
   与 `gap_list.base() > 0`（:1095-1105）。**:1106 处留着一行 TODO：
   "check that maximum(gap_list) - minimum(gap_list) < 256 ?"，区间宽度
   校验从未实现**。
3. `irrelevant_changes_range(gap_start, base)`（rtps/rtps_writer_proxy.rs:
   243-292）：因 `remove_from(10000) > ack_base`，落入 else 分支
   （:283-291）：`for na in range_inclusive(remove_from, remove_until_before - 1)
   { self.changes.insert(na, None); }`，对 2^40 量级区间逐序列号向
   BTreeMap 插入 None 标记，每项约 40-50 字节。**:284 就是开发者自己写的
   `// TODO: This potentially generates a very large BTreeMap`**。
4. 容量护栏 `enforce_change_map_cap()`（:384-397，上限
   MAX_TRACKED_CHANGES_PER_WRITER = 8192，constant.rs:60）在 :290 被调用，
   但它**在循环结束之后**执行，对循环本身的执行时长与峰值内存没有任何
   止损作用。
5. 循环全程同步跑在单线程事件循环上：探针流量停止被处理，同时 RSS 按
   每次 insert 线性增长直至 OOM。

审计的实测证据（2026-10-24，release，ulimit 8GB）：GAP 到达后 RSS 每
tick 约 +600MB 线性增长，tick25 达 8GB 上限后 `memory allocation of
232 bytes failed` abort；探针计数冻结在 7。对照组（gap_start ≤ ack_base
的合法小 GAP）走 if 分支 O(1) split_off，完全无异常。

## 二、官方角度：代码为什么长这样

- TODO 注释与 else 分支同日诞生：rtps_writer_proxy.rs 自 2023-05-27 文件
  重组（15f48f28ae）起就是这个形态，开发者当时就意识到"可能生成超大
  BTreeMap"，但选择了先记账后治理。
- 治理在 2026-07-04 到来：caad7fbf44（"Bound RTPS tracking maps and
  aggregate DATA submessages"）加入 enforce_change_map_cap 与 8192 上限，
  2024-03-14 1f198b13bb 曾修过一批内存泄漏（#325）。这些治理全部针对
  **稳态占用**（防止 map 无限增长），没有任何一条针对**循环本身的
  执行成本**：把网络声明的区间宽度当作可信循环边界这一点从未被改。
- reader.rs:1106 的 TODO 是同病：宽度校验列入计划但未做。两处 TODO 说明
  上游清楚"区间不可信"，属于已知未修，而非疏忽未知。

## 三、既有 CVE / issue / 最新修复状态

- 无 CVE、GHSA、RUSTSEC 记录。
- **公开 issue #462（open，2026-10-29）**：其第 2 项"Unbounded
  sequence-number range materialization"覆盖本项与 V-03（明确引用
  rtps_writer_proxy.rs:158-193 与 :283-291 及源码 TODO），同样以"加固
  建议"口径报告、无 PoC。本审计补充端到端 PoC、阻塞与 OOM 双证据。
- 相关先例：#406（closed 2026-08-04）报告的是 UDP 洪泛饥饿事件循环
  （持续流量占用），与本项目（单包同步无限循环）机理不同但后果同族，
  引用以说明上游对"事件循环被占死"类问题已有接受史。
- 最新修复状态：**master 未修**。rtps_writer_proxy.rs 与
  sequence_number.rs 相对 0.14.3 逐字未变；reader.rs 的 handle_gap_msg
  仅新增 preemptive-acknack 等无关逻辑，:1106 TODO 原样保留（master
  :1122 附近）。

## 四、定性与严重性

- 单包（52B）触发：事件循环永久阻塞 + 内存线性耗尽至 OOM abort；由于
  rustdds 所有实体共享一个事件循环线程，等于整个参与者进程失能。GAP 是
  Reliable 协议必备报文，无法按报文类型简单封禁。
- debug/release 一致（纯循环与分配语义，无溢出参与）。
- 建议CVSS 草稿：AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H（7.5）。
- 修复方向：区间宽度上限（与 8192 cap 对齐）或改用区间集合表示
  （代码里已有 SequenceNumberInterval 型可用）；cap 检查移入循环体内；
  实现 reader.rs:1106 的 TODO。

---

**处置（2026-11-01 修订）**：#462 已公开报告相同根因并明确表述为非安全
发现（对应 #462 item 2（无界序号区间物化，GAP 分支））。为避免重复报告与口径冲突，本项不再单独申请
CVE，与 V-01/V-03 合并为一份 issue 报告（disclosure/V-01-V-03-issue.md），
以"补充可执行证据"的定位随 #462 的非安全口径处理。
