# PENDING: Forged SPDP dispose evicts an arbitrary participant (D-11) — Vulnerability Details

Dust DDS 0.16.0. Application form: `new_vul/dustdds/disclosure/D-11-cveform.md`.

> CVE status: pending — no CVE ID assigned. Rename this directory when an ID is issued.

## Summary

Dust DDS's SPDP participant discovery deletes discovered participants based on a key taken from the incoming message with no binding to the message's source. For a non-alive participant DATA change, the instance handle is taken from the PID_KEY_HASH inline QoS parameter, sixteen attacker-chosen bytes, and passed to the participant removal, which deletes the named participant and every matched publication and subscription under its prefix. A forged 76-byte packet with a fabricated source prefix and a key hash naming any participant therefore silently stops the victim's data flow with that participant while the application sees no error.

> 档案副本：内容与 ../../details-cn/D-11.md 完全一致（2026-11-07 三件套整理时纳入，未作改动；中文为原始工作语言）。


> 复核基线：v0.16.0（9bd8b71c2560，2026-09-11 发布）逐行核实 + 上游
> main（4b382d364f99，2026-11-01）逐位核对 + git 考据。定性：发现层
> 无认证的跨源删除（CWE-345/863），76 字节伪源包把任意参与者连同
> 全部端点匹配从受害端发现表抹除，数据流静默断流。

## 一、详细代码利用事件流

前提：L0 伪源。无需完成发现；需要目标参与者的 GUID 16 字节。dust 的
GuidPrefix 高度可预测（见下），目标 GUID 经 SPDP 嗅探或推算皆可。

事件流（v0.16.0 行号）：

1. SPDP DATA change 进入参与者处理循环
   （communication_methods.rs:443-491）：Alive 分支反序列化并
   add_discovered_participant；**非 Alive 分支（STATUS_INFO 宣告
   disposed/unregistered + Key 标志）走 ：476-479**：

   ```rust
   let instance_handle = InstanceHandle::new(cache_change.instance_handle.unwrap_or_default());
   self.remove_discovered_participant(&instance_handle, reception_timestamp);
   ```

2. `cache_change.instance_handle` 的来源（rtps/cache_change.rs:118-130）：

   ```rust
   let instance_handle = match data_submessage.inline_qos().parameter().iter()
       .find(|&x| x.parameter_id() == PID_KEY_HASH)   // 0x0070
   {
       Some(p) => <[u8; 16]>::try_from(p.value()).ok(),
       None => None,
   };
   ```

   即**报文内联 QoS 的 PID_KEY_HASH 原样 16 字节**，无任何与消息头
   source prefix 的一致性绑定；未提供时 unwrap_or_default() 落到全零
   句柄（亦会被送进删除路径）。
3. `remove_discovered_participant`（discovery_methods.rs:2678-2745）：
   以 handle 反推 prefix（`Guid::from(<[u8;16]>::from(*handle)).prefix()`），
   retain 移除该参与者，随后遍历全部 user reader/writer，按 prefix
   连带 `delete_matched_writer` / `delete_matched_reader` 并摘除
   matched publication/subscription（:2684-2745）。受害端对目标参与者
   的所有端点匹配一次清空。
4. 目标 GUID 可获得性：dust 的 GuidPrefix 是确定性的
   `host_id(4B) + app_id(4B) + 实例计数(4B)`
   （dds_async/domain_participant_factory.rs:377-399，host_id 取本机
   IP、app_id 进程相关、计数为原子递增），同机/同网段可推算；跨机
   经 SPDP 组播嗅探。
5. 数据面后果：被驱逐参与者的后续 DATA 因无 proxy 被静默丢弃；受害
   端应用层无任何错误。

审计的实测证据（2026-10-25，release victim，探针流计数）：实验组
（KEY_HASH = 真实已匹配参与者）发包瞬间 data 计数冻结在 5（此后
20+ 秒零增长，攻击进程持续发探针，流量被静默丢弃）；对照组
（KEY_HASH = 不存在 GUID）data 持续增长至 21。

## 二、官方角度：代码为什么长这样

- RTPS 发现层的身份语义按规范就是"报文说了算"：dispose 的目标是
  内联 KEY_HASH 指示的实例，spec 不要求与 source prefix 一致（合法
  场景里二者本应一致，规范靠"诚实参与者"假设闭合）。dust 把该假设
  原样实现，无 security 时全路径无认证。
- 与 RustDDS V-09 跨实现同型（rustdds 用 PID_PARTICIPANT_GUID 载荷键，
  dust 用 PID_KEY_HASH 内联键；两者同样缺失源一致性校验），说明这是
  实现层对 spec 信任模型的系统性沿用，非单库笔误；DDSI 系实现普遍
  需要显式补这道护栏。
- unwrap_or_default() 的存在说明作者考虑过 KEY_HASH 缺失情形，处理
  是"零句柄继续"，而非"缺失即拒绝"，进一步放宽了攻击约束。

## 三、既有 CVE / issue / 最新修复状态

- 无 CVE、GHSA、RUSTSEC 记录；未见公开报告。
- 最新修复状态：**main 未修**。main cache_change.rs 仍定义
  PID_KEY_HASH（:15）并在构造时取用（:47 附近）；communication_
  methods.rs:502 仍以报文 handle 调用 remove_discovered_participant；
  remove 的连带拆除逻辑未变。

## 四、定性与严重性

- 网络任意主机以 76 字节对任意受害者 × 任意已发现目标发起：数据流
  静默断流（无崩溃、无日志）。与 D-12 组合可构成"驱逐真身 + 注入
  假身"接管链（与 RustDDS V-09+V-10 对称）。
- 建议CVSS 草稿：AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:H（8.1）；
  保守口径（仅断流）7.5。
- 修复方向：① 非 Alive 的 SPDP change 要求 KEY_HASH/GUID prefix 与
  消息头 source prefix 一致，不一致丢弃 + warn（一行级，先断跨源）；
  ② KEY_HASH 缺失的非 Alive change 直接拒绝（去掉 unwrap_or_default
  的放行语义）；③ 根治依赖 DDS Security 认证（dust 的 security 模型
  仍在建设中，见 2026-10 系列提交）。
