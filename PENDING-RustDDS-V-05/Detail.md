# PENDING: HEARTBEAT firstSN poisons the receive watermark (silent stall) (V-05) — Vulnerability Details

RustDDS 0.14.3 (0.15.1 master verified). Application form: `new_vul/rustdds/disclosure/V-05-cveform.md`.

> CVE status: pending — no CVE ID assigned. Rename this directory when an ID is issued.

## Summary

RustDDS's RTPS HEARTBEAT handling advances the reader's reliable progress markers to whatever firstSN a heartbeat declares. The handler passes the unvalidated firstSN to the writer proxy, which moves its acknowledged base and the topic cache's reliably-received marker to the declared value. A single forged heartbeat with firstSN at the 64-bit maximum therefore marks everything as already received: subsequent data on the reliable stream is silently discarded as already handled, the missing-sequence computation stays permanently empty so no repair is ever requested, and the writer stops retransmitting.

> 档案副本：内容与 ../../details-cn/V-05.md 完全一致（2026-11-07 三件套整理时纳入，未作改动；中文为原始工作语言）。


> 复核基线：0.14.3（c0769199b41a，2026-09-21 tag）逐行核实 + 上游 master
> （cde6e4fd3a58，2026-10-29）逐位核对 + git 考据。定性：单包完整性/
> 可用性破坏（CWE-20），受害端对该 writer 的 Reliable 流永久静默断流，
> 无任何错误迹象；附同根因的溢出链。

## 一、详细代码利用事件流

前置：攻击者与受害者完成 SEDP 匹配（真实 DataWriter ↔ victim Reliable
DataReader）。

事件流（0.14.3 行号）：

1. 攻击者以真实 writer 发送 10 条 phase-A 样本（正常到达），随后发送
   一个伪造 HEARTBEAT：`firstSN = i64::MAX`，count 递增。
2. `Reader::handle_heartbeat_msg`（rtps/reader.rs:864-963）通过门控后，
   :913 执行 `writer_proxy.irrelevant_changes_up_to(heartbeat.first_sn)`
   **无任何上限校验**（:895-900 只检查 first_sn < 1 打 warn）。
3. `irrelevant_changes_up_to(n)`（rtps/rtps_writer_proxy.rs:297-299）转发
   `irrelevant_changes_range(0, n)`；因 0 ≤ ack_base 恒成立，走快路径
   （:265-282）：split_off 清账后 `self.ack_base = remove_until_before`
   （:271-273），即 ack_base := i64::MAX。
4. `mark_reliably_received_before(writer, all_ackable_before())`
   （reader.rs:915-917 → structure/dds_cache.rs:215-218）把主题缓存的
   可靠接收水位也推到 MAX。
5. 此后一切询问皆为空：`missing_seqnums` 的 relevant_interval 起点取
   max(hb_first, ack_base) = i64::MAX（rtps_writer_proxy.rs:160-163），
   永远为空区间 → 不再发 ACKNACK 请求重传；后续 DATA 因 SN < ack_base
   被 `should_ignore_change`（:200-202）判为已处理 → **静默丢弃**。
   writer 侧看 ACKNACK 全确认，也不再重传。

审计的实测证据（2026-10-24，release）：恶意心跳后 phase-B 的 10/10 条
样本全部静默丢失（data 计数停在 10 直至结束，无任何日志/异常）；同链路
无恶意心跳的对照组 20/20 全部到达。

附：同根因溢出链（代码级）。ack_base = i64::MAX 后，任何含 i64::MAX 的
GAP 位图经 set_irrelevant_change → advance_ack_base 的 `test_sn +
SequenceNumber::new(1)`（rtps_writer_proxy.rs:348）debug panic / release
回绕 i64::MIN；同类加法还有 :392（enforce_change_map_cap 的 oldest+1）
与 reader.rs:952（first_missing + 256）。另 DATA 子消息的 writerSN 缺
`≥ 1` 校验（messages/submessages/data.rs，对比 data_frag.rs:191-195 有），
SN=0/i64::MAX 的 DATA 可加速污染。

## 二、官方角度：代码为什么长这样

- `irrelevant_changes_up_to` 的语义实现完全符合 RTPS：HEARTBEAT.firstSN
  就是"此序号之前读者均可视为不再需要"。规范假设 writer 诚实：真实
  writer 只会宣告自己真实推进到的位置。rustdds 把协议信任直接实现为
  状态机信任，没有加"firstSN 相对当前水位的前跳幅度"护栏。
- 与 #405 的镜像关系：#405 是**writer 侧**被 ACKNACK.base 毒化
  （all_acked_before），本项是**reader 侧**被 HEARTBEAT.firstSN 毒化
  （ack_base 与缓存水位）。上游修了前者（含钳制注释），后者从未进入
  视野；两侧代码甚至都留有 max/insert 式"直接接受"的对称写法。
- dds_cache 的 mark_reliably_received_before 在 master 上重构为 max
  合并（防回退），方向正确，但仍接受任意大的前跳值。

## 三、既有 CVE / issue / 最新修复状态

- 无 CVE、GHSA、RUSTSEC 记录；未见公开报告覆盖 reader 侧水位毒化
  （#405 仅 writer 侧；#462 仅提到 plus_1 溢出家族，未提静默丢流）。
- 最新修复状态：**master 未修**。master reader.rs:929 仍原样调用
  `irrelevant_changes_up_to(heartbeat.first_sn)`；dds_cache 的重构版
  （master :217-223）仍为无条件 max 前跳；溢出链位点（plus_1 家族）
  在 #462 的 minor notes 中被点名而仍未改。

## 四、定性与严重性

- 对任意 Reliable 部署可造成**完全且不可见**的数据断流：不崩溃、不
  打日志、探针不冻结，比 crash 类 DoS 更难察觉；对遥测/控制类负载
  等价于静默数据伪造的入口（配合 V-07/V-08 更甚）。
- 建议CVSS 草稿：AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:H（8.1，完整性
  优先）；若仅计可用性则 7.5。
- 修复方向：firstSN 相对当前 ack_base 的前跳幅度上限（如 256，与
  ACKNACK 窗口对齐）并打 warn 钳制；DATA writerSN 补 ≥ 1 校验；plus_1
  家族全改 checked/饱和算术（#462 已列点位）。
