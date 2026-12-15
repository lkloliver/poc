# PENDING: SPDP participant injection leaks memory without bound (68-year lease) (V-10) — Vulnerability Details

RustDDS 0.14.3 (0.15.1 master verified). Application form: `new_vul/rustdds/disclosure/V-10-cveform.md`.

> CVE status: pending — no CVE ID assigned. Rename this directory when an ID is issued.

## Summary

RustDDS's SPDP participant discovery admits an unlimited number of announced participants. The discovery database inserts every newly announced GUID prefix unconditionally, with no participant-count bound, and the event loop additionally creates reader and writer proxies for the endpoints each announcement advertises. Cleanup removes a participant only after its announced lease duration elapses, and the lease is taken from the payload, where a value of i32::MAX seconds disables removal for about 68 years.

> 档案副本：内容与 ../../details-cn/V-10.md 完全一致（2026-11-07 三件套整理时纳入，未作改动；中文为原始工作语言）。


> 复核基线：0.14.3（c0769199b41a，2026-09-21 tag）逐行核实 + 上游 master
> （cde6e4fd3a58，2026-10-29）逐位核对 + git 考据。定性：未认证慢性
> 内存耗尽（CWE-770/400），每个 132 字节包创建一个永不回收的伪参与者
> 及其派生状态，实测约 2KB/参与者驻留。

## 一、详细代码利用事件流

前置：L0 盲发。SPDP 必选参数集（PROTOCOL_VERSION/VENDOR_ID/GUID/
BUILTIN_ENDPOINT_SET）即可构造合法 alive 数据；无需任何发现交互。

事件流（0.14.3 行号）：

1. 攻击者以每包一个新 GUID prefix 发送 132 字节 SPDP DATA（元流量
   组播口或单播口）。SPDP reader 走免 proxy 通道（rtps/reader.rs:
   713-745，同 V-09 的 :739-741 放行）。
2. `DiscoveryDB::update_participant`（discovery/discovery_db.rs:
   154-208）：新 prefix 无条件 `participant_proxies.insert`（:183）+
   `participant_last_life_signs.insert`（:187-190），**无参与者数量
   上限**；唯一拒绝条件是 entity_id 非参与者（:160-163）。
3. 租约取自**载荷** `PID_PARTICIPANT_LEASE_DURATION`（解析进
   SpdpDiscoveredParticipantData.lease_duration）；清理逻辑
   （discovery_db.rs:313-345）仅当 `elapsed > lease +
   PARTICIPANT_LEASE_DURATION_TOLERANCE` 时移除。声明
   `i32::MAX` 秒（约 68 年）即令回收永不触发。
4. 每个伪参与者驱动一轮端点状态创建：dp_event_loop.rs:860-930 按
   载荷 BUILTIN_ENDPOINT_SET 为本地内置 writer/reader 安装对应
   reader_proxy/writer_proxy（:872-907、:911-926），并刷新发送路由；
   伪参与者宣告越多内置端点，派生状态越多。
5. 内存线性增长且注入停止后永久驻留（68 年租约）；对照实验中闲置
   victim RSS 恒定。

审计的实测证据（2026-10-24，release）：2 万包（约 250 包/秒）注入期
RSS 11,024 → 50,196KB（每秒约 +1.1MB，与速率线性对应），结束后稳定
驻留（+39.3MB / 2 万包 ≈ 2KB/伪参与者）；小样本 200 包见 202 条
`New remote participant` 日志（200/200 全部入库，含重复 announce 触发）。

## 二、官方角度：代码为什么长这样

- "接受一切新参与者、按声明租约回收"是 SPDP 的教科书实现：正常网络
  里参与者数量物理有界（网内主机数），租约由真实参与者周期性再宣告
  维持。上限与租约钳制在友好假设下都属多余代码。
- discovery_db.rs 自 2021-11-04 以来 update_participant 的无条件插入
  未变；2026 年的多次硬化（#405/#406 修复、#325 内存泄漏修复）都
  集中在 RTPS 数据面，发现表基数从未进入视野。
- 与 V-09 互补成对：同一个"免 proxy + 无认证"入口，V-09 删真身、
  本项注假身；两篇合并即完整接管链。与 DustDDS D-12 跨实现同型
  （dust 同样无上限 + 租约取自线上，常量层面同样 i32::MAX 秒可用）。

## 三、既有 CVE / issue / 最新修复状态

- 无 CVE、GHSA、RUSTSEC 记录；未见公开报告。
- 关联：#406（closed）是"流量占满事件循环导致 WouldBlock"，与本项目
  的发现表膨胀机理不同；#462 未覆盖发现层。
- 最新修复状态：**master 未修**。master discovery_db.rs 相对 0.14.3
  的全部差异是 mio_extras→std::mpsc（字段与测试），update_participant
  /remove 逻辑与租约清理逐字未变；dp_event_loop.rs 大改（mio 1.2 迁移）
  但仍按 BUILTIN_ENDPOINT_SET 无条件安装 proxy（master :786/:824 等）。

## 四、定性与严重性

- 约 75KB/s 的低速元流量即可让受害端每分钟增长约 65MB；数小时内耗尽
  典型嵌入式部署内存。租约参数使清理机制完全失效，注入后无需持续
  流量维持。附带放大：每个伪参与者进入发现表与事件循环状态，对
  ROS 2 等上层的发现扩散还会再放大。
- 建议CVSS 草稿：AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H（7.5）。
- 修复方向：① 参与者数量上限（可配置，超限拒绝并 warn）；② 租约
  钳制（如 ≤ 3600s）且强制周期性再宣告，无流量按默认租约回收；
  ③ 同源 prefix 的 SPDP 速率限制（顺带缓解 V-09 的重复删除震荡）。
