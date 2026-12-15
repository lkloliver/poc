# PENDING: GAP range/set unbounded state + ACKNACK bitmap OOB (D-04 + D-08) — Vulnerability Details

Dust DDS 0.16.0. Application form: `new_vul/dustdds/disclosure/D-04-D-08-cveform.md`.

> CVE status: pending — no CVE ID assigned. Rename this directory when an ID is issued.

## Summary

Dust DDS's RTPS GAP handling feeds both declared parts of the submessage into the reader's sequence-number state without bounds. The range loop iterates from the declared gap_start to the declared base, both attacker-controlled 64-bit values with no width limit, so a single GAP submessage can occupy the executor thread indefinitely, hanging every participant in the process without crashing.

## Finding D-04

> 档案副本：内容与 ../../details-cn/D-04.md 完全一致（2026-11-07 三件套整理时纳入，未作改动；中文为原始工作语言）。


> 复核基线：v0.16.0（9bd8b71c2560，2026-09-11 发布）逐行核实 + 上游
> main（4b382d364f99，2026-11-01）逐位核对 + git 考据。定性：网络
> 声明区间直接作循环边界（CWE-834），单包同步不可完成循环，执行器
> 单线程挂死，进程僵而不死。

### 一、详细代码利用事件流

前置：L1。攻击者以真实参与者完成常规发现，受害者的内置 SEDP 读端自动
为其安装 writer proxy（GAP 的 writer_id 需命中已匹配 proxy）。

事件流（v0.16.0 行号，dcps/dcps_domain_participant/communication_methods.rs）：

1. 攻击者发送 52 字节 GAP：`gap_start = 1`，`gap_list.base = i64::MAX`，
   numBits = 0。
2. 处理循环（:1088-1100）：先按 writer GUID 查已匹配 proxy
   （:1091-1095，查不到则忽略），随后：

   ```rust
   for seq_num in gap_submessage.gap_start()..gap_submessage.gap_list().base() {
       writer_proxy.irrelevant_change_set(seq_num)            // :1094-1096
   }
   ```

   区间两端均为线上 i64，**无宽度上限、循环前无裁剪**：从 1 迭代到
   i64::MAX，约 9.2×10^18 次。
3. 循环体 `irrelevant_change_set`（rtps/writer_proxy.rs:166-175）本身
   O(1)（一次比较加一次赋值），不分配、不膨胀内存；危害纯粹来自迭代
   次数不可完成：执行器线程被该循环永久占住。
4. dust 的参与者 actor 跑在单一 "Dust DDS Executor" 线程上：挂死即
   全部参与者停摆（定时器、RPC、收包全停）。主线程阻塞在等待执行器
   的 RPC 上，进程表现为**僵死**（不崩溃、不退出、不响应）。
5. 与 RustDDS V-02 的形态差异：rustdds 物化为 BTreeMap 条目（阻塞 +
   OOM），dust 只做 O(1) 标记（纯阻塞），因此 dust 无内存增长信号，
   只有活性冻结信号。

审计的实测证据（2026-10-25，release victim）：victim 输出 6 个 TICK
后永久冻结（70 秒寿命僵死在第 6 秒）；TICK/data 探针此后 64 秒零输出；
进程存活但主线程阻塞于 read RPC。

### 二、官方角度：代码为什么长这样

- 该循环在 2026-06-11 拆分（ac5afb9e8d "Split discovery and
  communication methods to dedicated files"）时即以现形态存在
  （拆分提交中 handle_gap_submessage :723），代码承自拆分前的参与者
  模块；GAP 语义"把 [gap_start, base) 逐个标记为无关"是最直白的
  spec 直译，正常网络里 GAP 区间就是 writer 真实跳过的序号段，宽度
  天然有界。
- 与 D-08 的关系：同一消息的第二循环（gap_list 显式集合，:1098-1100）
  是 D-08 毒化链的入口；本项是第一循环（区间循环）的独立危害。两
  循环共享"线上 i64 直接进状态机"的根因，但崩溃形态不同（挂死 vs
  位图越界），应分别修复与回归。
- 无任何宽度护栏、无 TODO 标记，说明上游从未把"区间宽度"列为风险
  维度（对比 RustDDS 至少留了 TODO）。

### 三、既有 CVE / issue / 最新修复状态

- 无 CVE、GHSA、RUSTSEC 记录；未见公开报告。
- 最新修复状态：**main 未修**。main communication_methods.rs:1102-1104
  逐字保留 `for seq_num in gap_submessage.gap_start()..
  gap_submessage.gap_list().base()` 循环。

### 四、定性与严重性

- 单包（52B）永久挂死整个参与者进程（含全部实体），不崩溃不退出，
  比崩溃更难被监管系统察觉（进程存活、端口开放）；恢复只能靠重启。
  debug/release 一致。
- 建议CVSS 草稿：AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H（7.5）。
- 修复方向：区间宽度上限（与 dust 的 ACKNACK 位图 256 或 SEDP 窗口
  对齐，如 ≤ 8192）超限截断或整体拒绝；或改区间表示（记录
  [start, end) 而非逐 SN 展开）。修复须连带处理 D-08 的第二循环与
  D-15（三个线上 i64 无界家族一并设防）。

---

## Finding D-08

> 档案副本：内容与 ../../details-cn/D-08.md 完全一致（2026-11-07 三件套整理时纳入，未作改动；中文为原始工作语言）。


> 复核基线：v0.16.0（9bd8b71c2560，2026-09-11 发布）逐行核实 + 上游
> main（4b382d364f99，2026-11-01）逐位核对 + git 考据。定性：线上
> i64 无界家族的跨函数组合（CWE-190/129），毒化序号状态后在 ACKNACK
> 构造点引爆，release 实测崩溃于位图索引。

### 一、详细代码利用事件流

前置：L1 已匹配（攻击者真实参与者的内置端点与 victim 的 SEDP 读端
互配；两包均为 52 字节级）。

事件流（v0.16.0 行号）：

1. **毒化包**：GAP(gap_start = i64::MAX - 1, base = i64::MAX,
   numBits=1, bitmap={i64::MAX})。第二循环（communication_methods.rs:
   1098-1100）对显式集合逐项调用 `irrelevant_change_set(i64::MAX)`。
2. `irrelevant_change_set`（rtps/writer_proxy.rs:166-175）无条件抬升
   水位：

   ```rust
   if a_seq_num > self.highest_received_change_sn {
       self.highest_received_change_sn = a_seq_num;   // := i64::MAX
   }
   ```

   无"相对已见最大值的前跳上限"。
3. **触发包**：HEARTBEAT（count 递增即可）。心跳处理无条件回 ACKNACK
   （communication_methods.rs 的 write_message 路径），构造时
   （writer_proxy.rs:270-285）：

   ```rust
   let acknack_submessage = AckNackSubmessage::new(
       true, ..., 
       SequenceNumberSet::new(self.available_changes_max() + 1, missing_changes),  // :285
   ```

   `available_changes_max()`（:150-165）= max(first_available_seq_num - 1,
   highest_received_change_sn) = i64::MAX；`+ 1` 在 debug 溢出 panic，
   在 release 回绕为 i64::MIN。
4. `SequenceNumberSet::new(base=i64::MIN, missing)`（rtps_messages/
   submessage_elements.rs:24-38）对每个 missing SN 计算：

   ```rust
   let delta_n = (sequence_number - base) as u32;   // 两个 i64 相减后 as u32，任意巨值
   let bitmap_num = delta_n / 32;
   bitmap[bitmap_num as usize] |= ...               // bitmap 为 [i32; 8]，索引越界
   ```

   （:28-30；:27/:28 即位点。`(sn - i64::MIN)` 本身又是一次可回绕
   i64 减法，as u32 截断后为任意 u32。）
5. release 实测崩溃于 `submessage_elements.rs:30:13`（位图索引越界
   panic）；v0.16.0 上执行器传播 + 主线程级联，全实体停摆。debug
   构建则在 :285 的 +1 处提前 panic（溢出）。

审计的实测证据（2026-10-25，release victim）：GAP 毒化包 + HEARTBEAT
触发包，两包复现 `panicked at ... submessage_elements.rs:30:13`。

### 二、官方角度：代码为什么长这样

- 三段代码各自"按 spec 直译"：GAP 集合元素标记无关（spec 8.4.10.4）、
  心跳必答 ACKNACK、ACKNACK 以 available_changes_max+1 为 base（spec
  8.4.2.3 的 reader_sn_state 语义）。任何一段单独看都合理，组合上
  恶意输入即在"i64 全域 + 定长 256 位位图"之间失去契约：SequenceNumberSet
  的构造函数对 `(sn - base)` 能否落在 256 位内不做任何检查。
- 三个 i64 无界位点（irrelevant_change_set、available_changes_max()+1、
  SNS::new 的 delta 索引）分别属于两个文件三个提交时期，是"信任线上
  序号"的家族性缺口，与 D-04（区间循环）、D-15（base-1）同根。
- 值得注意的对照：SequenceNumberSet **解析**侧有 num_bits ≤ 256 检查
  （D-02 文中 ：81-83），**构造**侧却无对偶检查，防御不对称再次出现。

### 三、既有 CVE / issue / 最新修复状态

- 无 CVE、GHSA、RUSTSEC 记录；未见公开报告。
- 最新修复状态：**main 未修**。main 上三个环节逐字保留：
  irrelevant_change_set 的无条件抬升（writer_proxy.rs:167/:211）、
  `available_changes_max() + 1`（:275）、SNS::new 的
  `(sequence_number - base) as u32` 索引（submessage_elements.rs:
  27-28）。

### 四、定性与严重性

- 两包（各 52B 级）确定崩溃，release 崩于位图索引（非溢出语义）；
  L1 前提；v0.16.0 全实体放大，main 上任务 panic 传播。比 D-04 的
  单循环多一步状态毒化，攻击成本略高但结果同为整机失能。
- 建议CVSS 草稿：AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H（7.5）。
- 修复方向（三处任一即可断链，建议全做）：① irrelevant_change_set
  对超过 `已见最大 + 窗口` 的序号拒绝/钳制；② `available_changes_max()+1`
  改 checked/饱和算术；③ SequenceNumberSet::new 对 delta ≥ 256 返回
  错误或饱和截断（与解析侧检查对偶）。修复须连同 D-04/D-15 的 i64
  家族位点一并回归。
