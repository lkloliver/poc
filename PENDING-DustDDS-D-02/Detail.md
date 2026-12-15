# PENDING: NACKFRAG numBits out-of-bounds bitmap index (D-02) — Vulnerability Details

Dust DDS 0.16.0. Application form: `new_vul/dustdds/disclosure/D-02-cveform.md`.

> CVE status: pending — no CVE ID assigned. Rename this directory when an ID is issued.

## Summary

Dust DDS's RTPS FragmentNumberSet deserialization lacks the bitmap-size check that the adjacent SequenceNumberSet deserialization performs. The parser reads numBits, stores bitmap words in a fixed eight-element array, and expands the set by indexing the array with delta_n divided by 32 for every bit number below numBits, without rejecting numBits above 256. A single unauthenticated 84-byte NACKFRAG submessage with numBits 257 indexes past the array and panics the executor thread that runs every participant in the process, in both debug and release builds. Parsing precedes any endpoint matching, so no discovery or prior interaction is required.

> 档案副本：内容与 ../../details-cn/D-02.md 完全一致（2026-11-07 三件套整理时纳入，未作改动；中文为原始工作语言）。


> 复核基线：v0.16.0（9bd8b71c2560，2026-09-11 发布）逐行核实 + 上游
> main（4b382d364f99，2026-11-01）逐位核对 + git 考据。定性：同文件
> 同构解析器之间的防御不对称（CWE-129/1284），未认证 84 字节盲发，
> release 也崩（索引越界非溢出语义）。

## 一、详细代码利用事件流

事件流（v0.16.0 行号，rtps_messages/submessage_elements.rs）：

1. **有检查的兄弟**：SequenceNumberSet 解析（:77-95）读入 num_bits 后：

   ```rust
   if num_bits > 256 {
       return Err(RtpsMessageError::InvalidData);   // :80-82
   }
   let number_of_bitmap_elements = num_bits.div_ceil(32) as usize;
   ```

   该检查同时防住了后续位图字读取越界与集合展开越界。
2. **没检查的本体**：FragmentNumberSet 解析（:138-158）读入 base 与
   num_bits 后**直接**：

   ```rust
   let number_of_bitmap_elements = num_bits.div_ceil(32) as usize;
   let mut bitmap = [0; 8];
   for bitmap_i in bitmap.iter_mut().take(number_of_bitmap_elements) {
       *bitmap_i = i32::try_read_from_bytes(data, endianness)?;   // 读入可超 8 字
   }
   let mut set = Vec::with_capacity(256);
   for delta_n in 0..num_bits as usize {
       if (bitmap[delta_n / 32] & ...) == ... {                    // :150-151
           set.push(base + delta_n as u32);
       }
   }
   ```

   bitmap 是定长 `[i32; 8]`（恰好容纳 256 位）。numBits = 257 时：
   第一个循环 take(9) 要读第 9 个 i32（若报文不足则报错，但攻击者
   提供 8+ 个字即可通过）；第二个循环 delta_n = 256 时
   `bitmap[256 / 32]` = `bitmap[8]` 对 `[i32; 8]` **索引越界 panic**。
3. 触发点在 `RtpsMessageRead::try_from` 解析阶段，早于任何 GUID 匹配
   与 actor 逻辑，因此 L0 盲发：84 字节包（RTPS 头 + NACK_FRAG 子消息：
   readerId/writerId/writerSN/base=1 + numBits=257 + 8 位图字）。
4. v0.16.0 上 panic 沿执行器传播：`thread 'Dust DDS Executor'
   panicked at submessage_elements.rs:151:17`，主线程级联（executor.rs），
   全实体停摆（同 D-01 的单执行器放大）。

审计的实测证据（2026-10-25，release victim）：84 字节包复现上述栈；
3/3 稳定。

## 二、官方角度：代码为什么长这样

- 两个解析器是同一次拆分（2025-04-18 fbf4eb37fb "Create transport and
  rtps_message features (#374)"，代码自更早的 rtps 模块迁入）落在同一
  文件里的近亲写法；SNS 的 num_bits > 256 检查在拆分时已存在
  （jsdelivr 于 fbf4eb37fb 复核：:81 即有），FNS 自始至终没有。这类
  "两份手写解析、一份加了防御"的不对称是典型的复制粘贴漂移。
- RTPS spec 8.3.5.7 对 FragmentNumberSet 同样规定 numBits ≤ 256
  （SequenceNumberSet 的 8.3.5.5 对应检查的注释里甚至同时引用了这两
  节，见 SNS 检查上方注释），即规范依据明确，纯属实现遗漏。
- fuzz 盲区实证：fuzz/fuzz_targets/ 六个目标里有 ack_nack（含 SNS
  解析）而没有 nack_frag，恰好漏掉 FNS 路径；SNS 的检查使 fuzz 在
  SNS 上探不到同类崩溃，掩盖了 FNS 的不对称。

## 三、既有 CVE / issue / 最新修复状态

- 无 CVE、GHSA、RUSTSEC 记录；未见公开报告。
- 最新修复状态：**main 未修**。main submessage_elements.rs 中
  `num_bits > 256` 的检查仍只有一处且属于 SequenceNumberSet（:80），
  FragmentNumberSet 的展开循环仍无前置检查（main :149 起
  `for delta_n in 0..num_bits as usize`，位图索引裸写）。

## 四、定性与严重性

- 未认证单包（84B）确定崩溃，release 同崩（数组索引越界，无整数
  溢出语义参与）；v0.16.0 放大形态同 D-01（全实体），main 上按 #736
  的变化任务 panic 被捕获传播，DDS 功能仍全失。
- 建议CVSS 草稿：AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H（7.5）。
- 修复方向：FNS 解析补与 SNS 完全相同的 `num_bits > 256` 拒绝
  （三行）；顺手将两个解析器的位图读取统一为共享函数，消灭不对称
  复制；补 nack_frag fuzz 目标。
