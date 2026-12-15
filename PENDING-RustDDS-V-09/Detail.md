# PENDING: Forged SPDP dispose evicts an arbitrary participant (V-09) — Vulnerability Details

RustDDS 0.14.3 (0.15.1 master verified). Application form: `new_vul/rustdds/disclosure/V-09-cveform.md`.

> CVE status: pending — no CVE ID assigned. Rename this directory when an ID is issued.

## Summary

RustDDS's SPDP participant discovery removes discovered participants on the strength of the participant GUID carried in the dispose message payload, without checking that it matches the RTPS message header's source prefix. A forged 72-byte SPDP dispose whose payload names any known participant makes the discovery database delete that participant and every discovered reader and writer under its prefix, silently tearing down all matching and data flow between the victim and the target while the application sees no error.

> 档案副本：内容与 ../../details-cn/V-09.md 完全一致（2026-11-07 三件套整理时纳入，未作改动；中文为原始工作语言）。


> 复核基线：0.14.3（c0769199b41a，2026-09-21 tag）逐行核实 + 上游 master
> （cde6e4fd3a58，2026-10-29）逐位核对 + git 考据。定性：发现层无认证
> 的跨源删除（CWE-345/863），72 字节包静默拆除受害端对任意目标参与者
> 的全部端点匹配。

## 一、详细代码利用事件流

前置：L0 盲发。无需完成发现交互；仅需目标参与者的 GUID（SPDP 组播可
嗅探，且 rustdds 的 GUID 前缀含 host/app id 等规律成分，可字典化）。

事件流（0.14.3 行号）：

1. 攻击包 72 字节：RTPS 头（source prefix = 伪造值 0xAABB..BEEF，与
   目标无关）+ DATA(readerId=000100.c7 SPDP reader, writerId=000100.c2,
   Key 标志, writerSN=1) + PL_CDR 载荷只含
   `PID_PARTICIPANT_GUID = 目标 16B GUID` + SENTINEL。
2. SPDP 流量进入 reader 免 proxy 通道：`process_received_data`
   （rtps/reader.rs:713-745）对无 proxy 的报文仅当 writer 为
   user-defined 时丢弃（:739-741）；内置（发现）流量放行至
   make_cache_change。Sample 判为 Dispose（Key 标志、无 payload 数据）。
3. 键从**载荷**解析：`Participant_GUID::from_pl_cdr_bytes`
   （discovery/spdp_participant_data.rs:523-542）读 PID_PARTICIPANT_GUID。
   全程没有"载荷 GUID prefix 必须等于消息头 source prefix"的一致性
   校验。
4. 无 security 配置时 `NormalDiscoveryPermission::Allow` 恒成立
   （discovery/discovery.rs:985-988），`Sample::Dispose(participant_guid)`
   → `process_participant_dispose(prefix)`（discovery.rs:1004 与 :1091-1092）。
5. `DiscoveryDB::remove_participant(prefix, true)`
   （discovery/discovery_db.rs:228-251）：active_disposal=true 走
   :235-237，连带 `remove_topic_reader_with_prefix` /
   `remove_topic_writer_with_prefix` 删除该参与者的**全部**外部端点，
   由此级联拆除所有 user 端点的匹配与 proxy。
6. 受害端对该参与者的全部订阅/发布静默失效；应用层无任何错误。

审计的实测证据（2026-10-24，release）：发包瞬间（攻击进程 15 秒后才
退出，排除退出清理混淆）victim 打印 11 条 `Removed reader proxy`
（VulnEcho/DCPSParticipant/DCPSPublication/... reader=GUID{目标}），存活
探针计数自该秒起冻结；对照组（同构包、GUID 指向不存在参与者）发包
时刻零拆除，数据流持续到运行结束。

## 二、官方角度：代码为什么长这样

- RTPS 规范本身不提供发现层认证：SPDP 数据的"身份"按规范就是载荷
  GUID，无源绑定的实现是"按规范实现"。安全模型上这属于 DDS Security
  插件（认证）的职责；rustdds 的 security feature 默认关闭且部署稀少，
  无 security 时整条路径无任何校验。
- discovery_db.rs 自 2021-11-04 模块化以来 remove_participant 的
  active_disposal 语义未变：dispose 就该删，信任上游已验证身份。缺陷
  位于"上游从不验证"与"下游无条件信任"的接缝，两端各自看都是合理
  实现。
- 与 V-10 同族同源（SPDP 面免 proxy + 无认证），分别取"删"与"增"
  两个方向；与 DustDDS D-11 构成跨实现同型（dust 用 PID_KEY_HASH 内联
  QoS 取键，rustdds 用 PID_PARTICIPANT_GUID 载荷键，一致性校验同样
  缺失），说明这是 RTPS 生态实现层的系统性缺口而非单库笔误。

## 三、既有 CVE / issue / 最新修复状态

- 无 CVE、GHSA、RUSTSEC 记录；未见公开报告（#462 明言未发现安全
  问题且未审发现层删除路径）。
- 最新修复状态：**master 未修**。discovery.rs 与 spdp_participant_data.rs
  相对 0.14.3 逐字未变；discovery_db.rs 的改动仅为 mio→std mpsc 与
  测试调整，remove_participant/update 逻辑原样。

## 四、定性与严重性

- 网络内任意主机可对任意受害者 × 任意目标参与者发起：把目标从受害者
  发现表抹除（连带全部端点匹配），数据流静默断流。结合 V-10 可构造
  "驱逐真身 + 注入假身"的完整接管链（假身接管 GUID 后接收本应发给
  真身的数据）。
- 建议CVSS 草稿：AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:H（8.1）；
  保守口径（仅断流）7.5。
- 修复方向：① dispose/alive 的载荷 GUID prefix 与消息头 source
  prefix 一致性校验（不一致丢弃 + warn，一行级改动，先堵跨源）；
  ② 根治需 DDS Security 认证插件部署（spec 层）；③ 可选：对 SPDP
  dispose 增加"该 prefix 近期有活动才可删"的时序护栏。
