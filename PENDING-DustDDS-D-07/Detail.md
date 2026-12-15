# PENDING: DATAFRAG fragment_size=0 divide-by-zero (D-07) — Vulnerability Details

Dust DDS 0.16.0. Application form: `new_vul/dustdds/disclosure/D-07-cveform.md`.

> CVE status: pending — no CVE ID assigned. Rename this directory when an ID is issued.

## Summary

Dust DDS's RTPS DATAFRAG handling uses the submessage's declared fragment_size as a divisor without rejecting zero. The deserializer applies no range check to the field, and the reconstruction attempt that runs after every DATAFRAG submessage computes the expected fragment count by testing divisibility and dividing the declared data_size by the declared fragment_size. A single DATAFRAG submessage declaring fragment_size zero therefore causes a division by zero, which panics unconditionally in both debug and release builds, killing the executor thread that runs every participant in the process.

> 档案副本：内容与 ../../details-cn/D-07.md 完全一致（2026-11-07 三件套整理时纳入，未作改动；中文为原始工作语言）。


> 复核基线：v0.16.0（9bd8b71c2560，2026-09-11 发布）逐行核实 + 上游
> main（4b382d364f99，2026-11-01）逐位核对 + git 考据。定性：零值
> 除数无校验（CWE-369/1284），自 2024 年分片优化引入，L1+sn 对齐
> 单包确定崩溃，Rust 的除零恒 panic，release 同崩。

## 一、详细代码利用事件流

前置：L1 + sn 对齐（同 D-06：真实参与者发现 + 对候选 sn 做 1..40
扫描命中 Reliable 读端的 expected）。

事件流（v0.16.0 行号）：

1. 攻击者发送 40 个 fs=0 的 DATAFRAG（sn 扫描），每个声明
   `fragment_size = 0`、任意 data_size > 0、fragments_in_submessage ≥ 1。
   解析层对 fragment_size=0 **无拒绝**（submessage 解析只解字段不做
   值域校验）。
2. `StatefulReader` 在每次 DATAFRAG 到达后无条件调用 reconstruct
   （rtps/stateful_reader.rs:132/:138 的 push_data_frag 之后，
   reconstruct 于 :143 区域）。
3. reconstruct 进入 `total_fragments_expected`（rtps/writer_proxy.rs:
   20-29）：

   ```rust
   let data_size = data_frag_submessage.data_size();
   let fragment_size = data_frag_submessage.fragment_size() as u32;
   let total_fragments_correction = if data_size.is_multiple_of(fragment_size) {  // :23
       0
   } else {
       1
   };
   data_size / fragment_size + total_fragments_correction               // :28
   ```

   fragment_size = 0：`is_multiple_of(0)` 与 `data_size / 0` 均为除零，
   Rust 整数除零无条件 panic（无 debug/release 区别）。
4. panic 沿执行器传播：`thread 'Dust DDS Executor' panicked at
   writer_proxy.rs:28:5: attempt to divide by zero`，主线程级联，
   v0.16.0 全实体停摆（同 D-01 形态）。

审计的实测证据（2026-10-25，release victim）：1780 字节扫描包（40 ×
fs=0）复现上述栈。

## 二、官方角度：代码为什么长这样

- 函数自 2024-06-12 82c537a473（"Performance optimization: Data frag
  optimization (#302)"）引入（当时写法为 `data_size % fragment_size`
  与 `data_size / fragment_size`，语义同今；is_multiple_of 是后来
  clippy 现代化改写）。引入即无零值防护：正常 writer 按 spec 8.4.14.1
  选正的 fragment_size，零值只在恶意/故障报文里出现。
- spec 层面的模糊地带：RTPS 规范文本未明文禁止 fragmentSize=0
  （RustDDS 的 data_frag.rs 注释专门讨论过这一点并选择拒绝，见其
  :197-202 的 "smells so fishy" 注释）；dust 选择了不加限制，把
  spec 沉默当作允许。
- 调用点的"无条件 reconstruct"放大了暴露面：每次 DATAFRAG（无论
  该 sn 是否最终可重组）都触发一次期望值计算，攻击者无需构造完整
  分片序列，任一 fs=0 报文命中 expected 即可。

## 三、既有 CVE / issue / 最新修复状态

- 无 CVE、GHSA、RUSTSEC 记录；未见公开报告。
- 最新修复状态：**main 未修**。main writer_proxy.rs:26 仍为
  `data_size.is_multiple_of(fragment_size)`，:31 仍为
  `data_size / fragment_size + ...`，解析层仍不拒绝 fs=0。

## 四、定性与严重性

- L1+sn 对齐前提下单包确定崩溃，debug/release 一致（除零恒 panic）；
  v0.16.0 全实体放大，main 上任务 panic 传播、功能全失。与 D-06 同
  函数同消息类型，一次修复（解析层拒绝 fs=0 与 fragments_in_
  submessage=0）可同时闭掉两者的入口。
- 建议CVSS 草稿：AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H（7.5）。
- 修复方向：data_frag 子消息解析层拒绝 `fragment_size == 0` 与
  `fragments_in_submessage == 0`（对齐 RustDDS 的做法）；防御纵深可
  在 total_fragments_expected 内对 fs=0 早退。回归用例直接复用本
  PoC 的扫描包。
