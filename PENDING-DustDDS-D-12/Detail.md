# PENDING: SPDP participant injection uncapped accounting + 68-year lease (D-12) — Vulnerability Details

Dust DDS 0.16.0. Application form: `new_vul/dustdds/disclosure/D-12-cveform.md`.

> CVE status: pending — no CVE ID assigned. Rename this directory when an ID is issued.

## Summary

Dust DDS's SPDP participant discovery admits an unlimited number of announced participants. Every newly announced GUID prefix is appended to the discovered-participant list without a count limit, with its lease duration taken from the announcement payload, and each new participant additionally installs matched-endpoint detectors and announcers. Removal happens only when the elapsed time since the last announcement exceeds the announced lease, so an announcement declaring i32::MAX seconds disables cleanup for about 68 years.

> 档案副本：内容与 ../../details-cn/D-12.md 完全一致（2026-11-07 三件套整理时纳入，未作改动；中文为原始工作语言）。


> 复核基线：v0.16.0（9bd8b71c2560，2026-09-11 发布）逐行核实 + 上游
> main（4b382d364f99，2026-11-01）逐位核对 + git 考据。定性：未认证
> 慢性内存耗尽（CWE-770/400），每 132 字节包注入一个永不回收的伪
> 参与者及其派生匹配状态，实测约 155B/参与者驻留。
> 位置勘误：原 findings 摘要引用 participant_entity.rs:483-504，该段
> 实为 add_discovered_reader/writer；经逐行复核，注入与回收的真实
> 位点如下。

## 一、详细代码利用事件流

前提：L0 盲发（SPDP 元流量口；每伪参与者一包，必选参数集即可）。

事件流（v0.16.0 行号）：

1. SPDP alive DATA 进入 `SpdpDiscoveredParticipantData::from_bytes`
   反序列化（communication_methods.rs:443-468），域 id/tag 匹配检查
   通过（默认宽松：未传 domain_id 视为匹配）后调用
   `add_discovered_participant`。
2. `add_discovered_participant`（discovery_methods.rs:2586-2652）：
   - 唯一性检查按 key（:2606-2613），新 key 即视为新参与者；
   - **无数量上限**：`discovered_participant_list.push(...)`（:2636-2638，
     列表为 participant_entity.rs:293 的 Vec<DiscoveredParticipantInfo>）；
   - `lease_duration` 直接取自线上报文（:2633，载荷
     PID_PARTICIPANT_LEASE_DURATION 解析值）；
   - 每个新参与者还触发 12 个 add_matched_* 安装（:2642-2652：
     publications/subscriptions 的 detector/announcer、topics 两个、
     service request/reply 四个），派生状态随端点宣告数继续放大。
3. 回收逻辑 `remove_stale_participants`（discovery_methods.rs:
   226-240）：`now - last_communication_timestamp > lease_duration`
   才移除。声明 `i32::MAX` 秒（约 68 年）租约即令该条件在系统寿命
   内永不成立；时间预算计算（participant_entity.rs:123-131 的
   time_until_next_event）同样按该租约排程。
4. 注入停止后内存永久驻留；对照 victim 闲置 RSS 恒定。

审计的实测证据（2026-10-25，release victim）：8000 包 RSS
4,484 → 6,860KB；20000 包 4,488 → 7,036 → 7,580KB（线性增长后稳定
驻留不回收）；约 155B/参与者（含 Vec 增长与匹配探测器状态的摊销）。

## 二、官方角度：代码为什么长这样

- "来者不拒 + 按声明租约回收"是 SPDP 的直译实现：真实网络中参与者
  数量物理有界、租约由周期性再宣告维持，两个参数在友好假设下都
  无需护栏。发现模块自 2026-06-11 拆分（ac5afb9e8d）起即此形态，
  拆分前的旧模块同样如此（沿用而非新引入）。
- 租约取自线上是 spec 行为（PID_PARTICIPANT_LEASE_DURATION 本义就是
  参与者自报），但 spec 未设上限，实现侧不做钳制即接受 68 年值；
  与 RustDDS V-10 完全同型（同样无上限、同样 i32::MAX 秒可用），
  两库独立实现同一缺口。
- 派生安装（:2642-2652 的 12 项）是 dust 特有的放大项：每个伪参与
  者不止占一个表项，还会拉起一整套匹配探测器/宣告器状态。

## 三、既有 CVE / issue / 最新修复状态

- 无 CVE、GHSA、RUSTSEC 记录；未见公开报告。
- 最新修复状态：**main 未修**。main 的 add_discovered_participant
  仍无条件 push（无任何 MAX/上限常量，grep 复核零命中）；租约仍
  取自线上且 remove_stale_participants 逻辑未变。

## 四、定性与严重性

- 约 1MB/s 级注入即可持续膨胀发现表与匹配状态；数小时量级耗尽嵌入
  式部署内存；注入后无需维持流量（68 年租约）。与 D-11 组合构成
  完整接管链（注入假身 + 驱逐真身）。
- 建议CVSS 草稿：AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H（7.5）。
- 修复方向：① 参与者数量上限（可配置，超限拒绝 + warn）；② 租约
  钳制（如 ≤ 3600s）并强制周期再宣告刷新（无流量按默认租约回收）；
  ③ 同源 prefix 的 SPDP 速率限制。与 D-11 共享入口，建议一并处置。
