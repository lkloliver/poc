# PENDING: INFO_REPLY placeholder todo!() crashes on an unauthenticated packet (D-01) — Vulnerability Details

Dust DDS 0.16.0. Application form: `new_vul/dustdds/disclosure/D-01-cveform.md`.

> CVE status: pending — no CVE ID assigned. Rename this directory when an ID is issued.

## Summary

Dust DDS's RTPS submessage dispatch contains an unimplemented placeholder on the receive path. The overall-message parser accepts INFO_REPLY submessages and keeps them, while the receiver's per-submessage consumption handles every other kind but maps INFO_REPLY to a not-yet-implemented panic macro. A single unauthenticated 28-byte UDP packet containing an INFO_REPLY submessage with a zero locator count therefore panics the executor thread that runs every participant in the process; on the affected release the process dies outright or becomes unresponsive with no recovery. The panic is unconditional in both debug and release builds, and no discovery or matching is required to reach the arm.

> 档案副本：内容与 ../../details-cn/D-01.md 完全一致（2026-11-07 三件套整理时纳入，未作改动；中文为原始工作语言）。


> 复核基线：v0.16.0（9bd8b71c2560，2026-09-11 发布）逐行核实 + 上游
> main（4b382d364f99，2026-11-01，0.17.0 开发版）逐位核对 + git 考据。
> 定性：解析保留但消费未实现的占位符直接落在收包路径上（CWE-670），
> 未认证单包 panic，单执行器架构放大为该进程全部 DDS 实体停摆。

## 一、详细代码利用事件流

事件流（v0.16.0 行号）：

1. INFO_REPLY 子消息在组帧层被正常解析保留：rtps_messages/
   overall_structure.rs:420-423 的 `INFO_REPLY => InfoReplySubmessage::
   try_from_bytes(...).map(RtpsSubmessageReadKind::InfoReply)` 臂。
   解析成功即进入子消息列表，不因"未实现"而被丢弃。
2. 参与者 actor 循环逐个消费收到的子消息，进入
   `RtpsMessageActor::receive_submessage`（rtps/message_receiver.rs）。
   switch 中其余子消息均有处理臂，唯独：

   ```rust
   RtpsSubmessageReadKind::InfoReply(_) => todo!(),   // :41
   ```

   `todo!()` 是 panic 宏（消息 "not yet implemented"）。
3. 触发无需任何匹配/发现前提（L0 盲发）：任意 UDP 端口收到一个
   28 字节包（RTPS 头 20B + 子消息头 4B + numLocators=0 的 4B 定位器
   计数）即命中。numLocators=0 也触发，因为 todo!() 在解析任何内容
   之前。
4. panic 沿任务边界传播（v0.16.0）：执行器线程
   `thread 'Dust DDS Executor' panicked at message_receiver.rs:41:57`，
   随后主线程在等待 RPC 处连锁 panic（std_runtime/executor.rs，
   实测 `thread 'main' panicked at .../executor.rs:133:49`）。进程不
   退出即僵死：全部参与者（含所有定时器、RPC、收包）停摆且无重启。

审计的实测证据（2026-10-25，release victim）：28 字节包即得上述两条
panic 栈；domain 88 隔离环境。

## 二、官方角度：代码为什么长这样

- 该 todo!() 自 message_receiver.rs 文件诞生（2024-04-22，fb2e3d016d
  "Move RTPS module to root (#274)"，代码自更早的 RTPS 模块迁入）即
  存在：INFO_REPLY 属于 RTPS 完整规范的边角子消息（响应式定位器通告，
  dust 的传输模型用不到），实现者选择"先解析、后补语义"的占位写法。
- 问题在于占位符的位置：它不在"发送侧构造 INFO_REPLY"的死代码里，
  而在**收包消费的必然路径**上。对攻击者发送的任意 INFO_REPLY，接收
  方无从回避。
- fuzz 盲区佐证：仓库 fuzz/fuzz_targets/ 共 6 个目标
  （ack_nack/data/data_frag/gap/heartbeat_frag/heartbeat 子消息），
  没有整消息组帧目标，也没有 info_reply 目标，该 panic 面正好落在
  模糊测试的覆盖空隙。
- main 上的放大器变化：#736（PR，2026-10-28 合并）"Allow executor to
  gracefully handle panic of tasks" 为执行器加了 catch_unwind
  （main std_runtime/executor.rs:399 起，panic payload 存储并传播到
  join 方，:416/:121）。因此 main（0.17.0）上失败形态从"执行器线程
  死亡 + 主线程级联"变为"任务 panic 被捕获、传播给等待者"；但 DDS
  actor 任务本身仍然死亡，该进程的 DDS 功能同样全失。**根因 todo!()
  仍在 main :46，未修**。

## 三、既有 CVE / issue / 最新修复状态

- 无 CVE、GHSA、RUSTSEC 记录；GitHub Security Advisories 页面零通告
  （2026-11-01 复核）。
- 未见公开 issue 报告 INFO_REPLY 崩溃（panic 相关的 #699 udp_transport
  V6 定位器、#641 定时器溢出均为其他位点且已修）。
- 最新修复状态：**main 未修**。todo!() 位于 main message_receiver.rs:46
  （行号漂移因 security 占位提交），overall_structure.rs 的解析保留
  臂同样在。#736 只改了 panic 的传播方式，未触及任何 panic 根因。

## 四、定性与严重性

- 未认证、无前提、28 字节、debug/release 一致（todo!() 无条件 panic）；
  v0.16.0 上等于"一包杀死整个参与者进程的全部实体"。
- 建议CVSS 草稿：AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H（7.5）。
- 修复方向：按 spec 9.4.5.3.10 语义实现，或至少显式忽略（返回
   ignore/跳过并 debug 日志），一行级改动；补 message 级 fuzz 目标使
  组帧后全子消息枚举进入覆盖。同文件其余子消息臂应一并检查是否还有
  同类占位。
