# PENDING: NACK_FRAG base has no lower bound (512 MiB / underflow panic) (V-04) — Vulnerability Details

RustDDS 0.14.3 (0.15.1 master verified). Application form: `new_vul/rustdds/disclosure/V-04-cveform.md`.

> CVE status: pending — no CVE ID assigned. Rename this directory when an ID is issued.

## Summary

RustDDS's RTPS NACK_FRAG handling trusts the submessage's fragment-number-set base without validating that it is at least one. NumberSet deserialization bounds only the bitmap bit count, and the writer forwards the set to RtpsReaderProxy::mark_frags_requested, which subtracts one from each fragment number to index a bit vector and grows the vector to cover the resulting index. A base of zero underflows the index computation and panics the event-loop thread in debug builds, while a large base such as 0xFFFFFFFF grows the bit vector to 512 MiB of resident memory from a single 56-byte packet, repeatable per sequence number.

> 档案副本：内容与 ../../details-cn/V-04.md 完全一致（2026-11-07 三件套整理时纳入，未作改动；中文为原始工作语言）。


> 复核基线：0.14.3（c0769199b41a，2026-09-21 tag）逐行核实 + 上游 master
> （cde6e4fd3a58，2026-10-29）逐位核对 + git 考据。定性：ACKNACK base
> 校验修复（#405）的未覆盖姊妹面，遗留同族两个缺陷：任意 base 驱动的
> 确定性巨额分配（CWE-770）与 base=0 的算术下溢 panic（CWE-191）。

## 一、详细代码利用事件流

前置：受害者 writer 侧已匹配攻击者的 reader proxy（SEDP 自动完成；
攻击者以真实参与者入域即满足）。

事件流（0.14.3 行号）：

1. `FragmentNumberSet` 反序列化经 `NumberSet::read_from`
   （structure/sequence_number.rs:448-466）：只校验 `num_bits ≤ 256`
   （:451-457，防位图字数溢出），**不校验 `bitmap_base ≥ 1`**。base 是
   任意线上 i64（此处经 FragmentNumber 包装）。
2. NACK_FRAG 分派链：message_receiver.rs:878-891（pipe 转发）→
   writer.rs:1245-1257 `AckSubmessage::NackFrag` 臂直接调用
   `reader_proxy.mark_frags_requested(nackfrag.writer_sn,
   &nackfrag.fragment_number_state)`，中间无任何 base 合理性检查。
3. `mark_frags_requested`（rtps/rtps_reader_proxy.rs:547-565）对位图逐项：
   `let idx = usize::from(f) - 1;`（f 从 base 起数）。
   - **放大变体**：base = 0xFFFFFFFF，一个置位数使 idx ≈ 4.29×10^9，
     `req_set.grow(idx + 1 - req_set.len(), false)` 把 BitVec 一次增长
     到 4.29 Gbit = **512MiB**（grow 是真实分配，非预留）。56 字节单包
     常驻 512MiB，放大约 10^7 倍。
   - **panic 变体**：base = 0 时迭代首个 f = 0，`usize::from(0) - 1`
     在 debug 构建 `attempt to subtract with overflow` panic
     （rtps_reader_proxy.rs:555 实测栈），事件循环线程死亡。
4. `frags_requested` 是 BTreeMap<SequenceNumber, BitVec>，无总容量上限；
   修复发送的调度（writer.rs:1252-1257 schedule_timed_event）会真的去
   遍历这个巨型集合（实测伴随 `handle_repair_frags_send_worker:
   SequenceNumber(1) missing` ERROR，证明条目已建立）。

审计的实测证据（2026-10-24）：release 放大变体 RSS 10,980KB → 峰值
1,059,564KB（grow 瞬时双倍）→ 稳态 535,272KB（512MiB 常驻）；bit-vec
0.10 独立验证 grow(4_294_967_295,false) 立即发生分配；debug panic 变体
`thread 'RustDDS Participant 0 event loop' panicked at
rtps_reader_proxy.rs:555:17: attempt to subtract with overflow`，事件循环
线程死亡，probe 冻结。对照组：同链路 ACKNACK 的 SN=0 被 sanity 检查拒绝
（"Request for SN zero"），证明链路通畅且缺陷为 NACKFRAG 特有。

## 二、官方角度：代码为什么长这样

- 本位点是一部修复史的"漏网半边"。**#405（2026-04-10 报告，2026-04-27
  修复 commit 78b5c3f14301，2026-08-04 关闭）**：恶意 ACKNACK 的超大
  base 把 `RtpsReaderProxy::all_acked_before` 钉死，导致 writer 永久
  误判已确认。修复后的 `handle_ack_nack`（0.14.3 即含，rtps_reader_proxy.rs:
  396-451）加入了 `max(base, 1)`、合理性钳制（:419-426，注释明言
  "a forged base would otherwise pin all_acked_before"）与防回退
  （:437-443）。
- 同一份修复**没有触及 NACK_FRAG 路径**：mark_frags_requested 与
  NumberSet 反序列化保持原样。ACKNACK 与 NACKFRAG 的 base 语义同源
  （都是"从此序号起计数的位图基点"），修复者按报告面修复，未做同族
  扫描。
- `idx - 1` 与 grow 的写法本身是正常代码（FragmentNumber 从 1 起数，
  位图按需扩张）；缺陷不在写法而在"base 可为 0/任意大"这一前置缺失。

## 三、既有 CVE / issue / 最新修复状态

- 无 CVE、GHSA、RUSTSEC 记录；本项未见任何公开报告（#405 只覆盖
  ACKNACK 语义损坏，不涉及 NACKFRAG 的分配/下溢）。
- 与 #462 的关系：#462 未覆盖本项（其两项是 DATAFRAG 分配与 SN 区间
  物化）。
- 最新修复状态：**master 未修**。mark_frags_requested 逐字未变（diff
  仅移除了未使用的 mark_all_frags_requested 并新增去重字段）；master
  writer.rs:1314 仍直接调用；NumberSet::read_from 仍无 base ≥ 1 检查。

## 四、定性与严重性

- 放大变体：56 字节未认证单包 → 512MiB 常驻，可按 reader/sn 维度重复
  施加；panic 变体：56 字节 → 事件循环线程死亡（debug 构建），release
  下 base=0 回绕后同样落入巨型 grow。
- 建议CVSS 草稿：AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H（7.5）。
- 修复方向：NumberSet/FragmentNumberSet 反序列化拒绝 base < 1；
  mark_frags_requested 对 idx 设上限（与该样本实际分片数对齐）；
  frags_requested 总容量上限。修复时应连同 ACKNACK 路径做同族断言，
  避免再次半边修复。
