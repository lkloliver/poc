# PENDING: ACKNACK base has no lower bound (underflow crash / silent stall) (D-15) — Vulnerability Details

Dust DDS 0.16.0. Application form: `new_vul/dustdds/disclosure/D-15-cveform.md`.

> CVE status: pending — no CVE ID assigned. Rename this directory when an ID is issued.

## Summary

Dust DDS's RTPS ACKNACK handling subtracts one from the declared sequence-number base without a lower bound. The writer computes the acknowledged frontier as base minus one from the submessage field and stores it into a marker that only advances. A forged ACKNACK declaring the 64-bit minimum base therefore underflows the subtraction: in debug builds it panics the executor thread that runs every participant in the process; in release builds it wraps to the 64-bit maximum, after which the unacknowledged-changes test compares every real sequence number against the poisoned marker, is always false, and the writer permanently stops retransmitting unacknowledged samples with no error surfaced.

> 档案副本：内容与 ../../details-cn/D-15.md 完全一致（2026-11-07 三件套整理时纳入，未作改动；中文为原始工作语言）。


> 复核基线：v0.16.0（9bd8b71c2560，2026-09-11 发布）逐行核实 + 上游
> main（4b382d364f99，2026-11-01）逐位核对 + git 考据。定性：线上
> i64 无下界校验的减法（CWE-191/1284），debug 构建 panic 崩溃；
> release 构建回绕毒化确认水位，该 writer 对所有 reader 永不重传
> （静默 DoS，代码推导 + 局部实测）。

## 一、详细代码利用事件流

前提：L1 已匹配（攻击者的内置 reader 与 victim 的 writer 存在 proxy
关系；攻击者以真实参与者入域即满足）。

事件流（v0.16.0 行号）：

1. 攻击者发送单个 ACKNACK：`readerSNState.base = i64::MIN`，numBits=0
   （reader_id 为攻击者真实 builtin reader，count 递增）。
2. victim 的 StatefulWriter 处理链（rtps/stateful_writer.rs:165-190）：

   ```rust
   let acked_changes = acknack_submessage.reader_sn_state().base() - 1;   // :175
   reader_proxy.acked_changes_set(acked_changes);
   ```

   base 为线上 i64，无下界校验；i64::MIN - 1 在 debug 构建
   `attempt to subtract with overflow` panic（实测 :175:41）。
3. 同函数下方（:181-183）存在 preemptive 判定
   `reader_sn_state().base() <= 0`，说明**负 base 本在预期内**
   （RTPS 规定 base=1 且空集为 preemptive ACKNACK），实现者考虑过
   负值却把减法放在判定之前、且未防 i64::MIN 端点。
4. release 构建回绕路径（代码推导）：i64::MIN - 1 回绕为 i64::MAX，
   `acked_changes_set`（rtps/reader_proxy.rs:178-181）只前进不后退地
   置 `highest_acked_seq_num = i64::MAX`；此后 `unacked_changes`
   （:236-246）= `highest_available > highest_acked_seq_num` 对一切
   真实序号（远小于 i64::MAX）恒 false → **该 writer 对该 reader 的
   全部未确认样本永不重传**。受害端丢失的样本无法恢复，且无任何
   错误信号（比重传风暴更隐蔽的可用性破坏）。
5. debug 实测：执行器线程 panic，v0.16.0 上主线程级联，全实体停摆。

审计的实测证据（2026-10-25，debug victim）：
`thread 'Dust DDS Executor' panicked at ... stateful_writer.rs:175:41:
attempt to subtract with overflow`（56 字节级单包）。release 静默
停传路径为逐行代码推导（上述 :175 → reader_proxy.rs:178-181 →
:236-246 链），未做端到端 release 演示，披露口径如实区分。

## 二、官方角度：代码为什么长这样

- `base - 1` 的语义是 RTPS 8.4.2.3 的"已确认到 base-1"；真实 reader
  的 base ≥ 1，减法安全。实现自 stateful_writer.rs 现形态诞生
  （2024-11-27 faeda2d89e "Refactor Dust DDS to separate the
  transport and DDS layers"，jsdelivr 复核当时 ：184 已是
  `base() - 1`）即无防护。
- preemptive 分支（:181-183）处理 base ≤ 0 的写法是"先算减法、后判
  preemptive"，顺序本身无害（preemptive 只是重置心跳计时），有害的
  是减法在判空前执行且不 checked。修复不需要动 preemptive 语义，
  只需让减法安全并在异常 base 时走 preemptive 路径。
- 与 D-04/D-08 同属"线上 i64 直接进算术"家族；与 RustDDS #405（已修
  的 ACKNACK base 毒化，writer 侧 all_acked_before）形成跨库镜像：
  rustdds 在 2026-04 修了同族，dust 的同位点至今无人报告。

## 三、既有 CVE / issue / 最新修复状态

- 无 CVE、GHSA、RUSTSEC 记录；未见公开报告。
- 最新修复状态：**main 未修**。main stateful_writer.rs:175 逐字保留
  `acknack_submessage.reader_sn_state().base() - 1`；reader_proxy 的
  acked_changes_set/unacked_changes 逻辑未变。

## 四、定性与严重性

- debug：单包全实体崩溃（实测）；release：单包静默停传（代码推导，
  机理与实测的 rustdds #405 同构）。两形态都是确定性可用性破坏。
- 建议CVSS 草稿：AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H（7.5）。
- 修复方向：`checked_sub`（或对 base ≤ 0 直接按 preemptive 处理后
  return）；对 highest_acked 的更新加"相对当前已发最大序号的合理性
  钳制"（顺带防一切超大 base 毒化，对齐 rustdds #405 的修法）；
  回归须含 base=i64::MIN 与 base=超大正值两个用例。
