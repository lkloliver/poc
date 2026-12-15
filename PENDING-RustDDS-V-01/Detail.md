# PENDING: DATAFRAG declared data_size drives full preallocation (single packet 4 GiB) (V-01) — Vulnerability Details

RustDDS 0.14.3 (0.15.1 master verified). Application form: `new_vul/rustdds/disclosure/V-01-cveform.md`.

> CVE status: pending — no CVE ID assigned. Rename this directory when an ID is issued.

## Summary

RustDDS's RTPS DATAFRAG reassembly allocates the full reassembly buffer from the submessage's declared data_size before any fragment data has been validated. When the first fragment of a sequence number arrives, AssemblyBuffer::new performs a capacity allocation of data_size followed by a zero fill, committing the declared size as physical memory, while the deserialization checks bound only fragment_size and the payload's upper size, never data_size itself.

> 档案副本：内容与 ../../details-cn/V-01.md 完全一致（2026-11-07 三件套整理时纳入，未作改动；中文为原始工作语言）。


> 复核基线：0.14.3（c0769199b41a，2026-09-21 tag）逐行核实 + 上游 master
> （cde6e4fd3a58，2026-10-29，0.15.1 开发版）逐位核对 + git 考据。定性：
> 未认证远程内存耗尽（CWE-770），放大系数约 6.5 万倍，兼具进程 abort 变体。

## 一、详细代码利用事件流

事件流（0.14.3 行号）：

1. 攻击者向受害者任一 RTPS 端口发送单个 UDP 数据报（实测 64 字节），
   内含一个 DATA_FRAG 子消息：readerId 命中本地已存在的内置 reader
   （000003.c7），writerId 任意，writerSN 任意正数，
   `sampleSize = 0xFFFFFFFF`，`fragmentSize = 8`，
   `fragmentsInSubmessage = 1`，payload 8 字节。
2. 解析层校验（`messages/submessages/data_frag.rs:188-276`）全部通过：
   writer_sn ≥ 1（:191-195）、1 ≤ fragment_size ≤ data_size（:203-208）、
   fragment_starting_num 在 [1, total] 内（:228-235）、span 不越界
   （:245-265）、payload 不超过 fragmentsInSubmessage × fragmentSize
   （:267-276，注意这是唯一的 payload 约束，只有上界）。**全程没有
   data_size 的上限校验**。
3. `Reader::handle_datafrag_msg`（rtps/reader.rs:569-640）在 ：622-624 直接
   把报文交给 `fragment_assembler_mutable(writer_guid, datafrag.fragment_size)`
   构造的重组器。该路径发生在任何 writer proxy 匹配检查之前（lifespan 检查
   除外，:583-594），因此无需完成 SPDP/SEDP 发现。
4. `AssemblyBuffer::new`（rtps/fragment_assembler.rs:38-66）：
   `BytesMut::with_capacity(data_size)` + `buffer_bytes.resize(data_size, 0)`
   （:48-49）。resize 写零意味着这不是预留而是**物理提交**：4GiB 的零页
   立即计入 RSS。
5. 重复放大：重组缓冲按 `(writer GUID, writerSN)` 记账，每 writer 最多
   128 个（MAX_ASSEMBLY_BUFFERS，fragment_assembler.rs:186 + :286-295 淘汰
   逻辑），但 **writer GUID 数量无上限**（fragment_assemblers 是
   BTreeMap<GUID, FragmentAssembler>，reader.rs:134）。一个 64KiB 数据报
   可携带约 1000 个 60B 级 DATAFRAG，各声明不同 writerSN，放大至数百 GiB。
6. 清理路径 `garbage_collect_fragments`（reader.rs:654-675）只在**后续
   DATAFRAG 到达且距上次 GC 超过 2 秒**（MIN_FRAGMENT_GC_INTERVAL，
   reader.rs:157）时按 10 秒空闲超时（FRAGMENT_ASSEMBLY_TIMEOUT，:155）
   回收；注入后保持静默即可驻留。

审计的实测证据（2026-10-24，release，ARM64 Ubuntu 24.04）：单包 RSS
10,944KB → 4,205,256KB 且 20 秒不回落；100 包变体（不同 writerSN）在
ulimit 8GB 下 `memory allocation of 4294967295 bytes failed` abort；
sampleSize=1,000,000 对照组 RSS 平稳（排除"任何 DATAFRAG 都触发"的
假阳性）。

## 二、官方角度：代码为什么长这样

- `with_capacity(data_size) + resize` 的形态自该文件诞生（2023-05-27
  大规模文件重组，119296bd5f/15f48f28ae，代码自更早的模块迁入）即如此：
  设计意图是"一次分配、片段直接按偏移落位"，把重组简化成纯内存写。
  resize 上还留着开发者自己的疑问注释（当时的 TODO：能否用 set_len 等
  更快但更不安全的方式），说明分配成本当时就被意识到，但按"发送方诚实
  声明"的假设接受了。
- 上游一直在修**周边**而不是这一点：2026-08-03 a60e5d662a（reassembly
  stall 修复）引入 MAX_ASSEMBLY_BUFFERS=128 与淘汰策略；data_frag.rs 的
  五重校验（fs 边界、span、payload 上界）都是后来逐步加的，但"声明多大
  就分配多大"的本体从未被质疑。
- 与同文件 V-07/V-08 的关系：三者共享"信任声明值"的设计假设，本项是
  其中内存维度的极端形态。

## 三、既有 CVE / issue / 最新修复状态

- 无 CVE、无 GHSA、OSV/RUSTSEC 无记录；GitHub Security Advisories 页面
  零通告（2026-11-01 复核）。
- **公开 issue #462（open，2026-10-29）**：外部系统性审计方（署名
  Zhongwan Lin）以"加固建议而非漏洞"的口径公开报告了同一模式，明确引用
  `fragment_assembler.rs:48-49` 与 data_frag.rs 校验，且指出 128 上限
  只按 writer 记账、伪造 writer 无基数限制。该报告**无 PoC、无实测数据，
  定级为非安全**。本项与其关系：同一根因，本审计补充端到端 PoC、放大
  系数测量与 abort 变体，定级为安全缺陷（远程未认证 DoS）。披露时应
  引用并区分。
- 最新修复状态：**master（cde6e4fd3a58，2026-10-29）未修**。
  fragment_assembler.rs 与 data_frag.rs 相对 0.14.3 **逐字未变**
  （diff 为空），with_capacity+resize 仍在 ：48-49。

## 四、定性与严重性

- 远程、未认证、无需发现交互的单包内存耗尽；debug/release 行为一致
  （纯分配语义，无溢出参与）。对单线程事件循环架构叠加"分配期间事件
  循环停摆"效应。
- 建议CVSS 草稿：AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H（7.5）。
- 修复方向：data_size 可配置上限；按已收分片跨度渐进分配（capacity 随
  已验证字节增长而非声明值）；伪造 writer（无匹配 proxy 的 GUID）先经
  匹配门再建重组器。

---

**处置（2026-11-01 修订）**：#462 已公开报告相同根因并明确表述为非安全
发现（对应 #462 item 1（DATAFRAG sample_size 驱动的全额分配））。为避免重复报告与口径冲突，本项不再单独申请
CVE，与 V-02/V-03 合并为一份 issue 报告（disclosure/V-01-V-03-issue.md），
以"补充可执行证据"的定位随 #462 的非安全口径处理。
