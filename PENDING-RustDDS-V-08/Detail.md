# PENDING: DATAFRAG fragment_size inconsistency leads to wrong offset/OOB write (V-08) — Vulnerability Details

RustDDS 0.14.3 (0.15.1 master verified). Application form: `new_vul/rustdds/disclosure/V-08-cveform.md`.

> CVE status: pending — no CVE ID assigned. Rename this directory when an ID is issued.

## Summary

RustDDS's RTPS DATAFRAG reassembly does not enforce that the fragment_size declared by later fragments equals the value adopted from the writer's first fragment. Per-submessage validation computes all span and payload bounds with the submessage's own declared fragment_size, while the reassembly write offset is computed with the assembler's fixed value, so a fragment that declares a different fragment_size passes validation and is written at an offset derived from the fixed value.

> 档案副本：内容与 ../../details-cn/V-08.md 完全一致（2026-11-07 三件套整理时纳入，未作改动；中文为原始工作语言）。


> 复核基线：0.14.3（c0769199b41a，2026-09-21 tag）逐行核实 + 上游 master
> （cde6e4fd3a58，2026-10-29）逐位核对 + git 考据。定性：重组偏移计算
> 与校验使用两套 fragment_size（CWE-704/345），攻击者可向"完整"样本的
  任意对齐偏移写入自己的字节。

## 一、详细代码利用事件流

前置：同 V-07（已匹配 writer）。

事件流（0.14.3 行号）：

1. 载荷同 V-07（text="B"×16，4 片，assembler 固定 fs=8）。攻击组第 3
   片申报 `fragment_size = 4`。
2. 校验侧用**报文自带 fs**：data_frag.rs 的全部数学（1 ≤ fs ≤
   data_size :203-208；total = div_ceil(data_size, fs) :100-111；
   span ≤ total :245-265；payload ≤ count × fs :267-276）按 fs=4 计算，
   全部通过（32/4=8 片总数、第 3 片 span 合法、payload 4B ≤ 1×4）。
3. 重组侧用**assembler 固定 fs**：`fragment_assembler_mutable` 以该
   writer 首个 DATAFRAG 的 fragment_size 创建 assembler（rtps/reader.rs:
   642-652，or_insert_with 仅在空缺时插入，此后永不更新）；`insert_frags`
   的落位偏移 `from_byte = start_frag_from_0 × frag_size`（fragment_
   assembler.rs:115）用的是这个固定值 8。
4. 两套 fs 的错位使第 3 片（start=3, fs=4 申报）被写到 (3-1)×8 = 偏移
   16..20，而其 4 字节 payload "EFGH" 落在那里；原第 3 片应覆盖的
   20..24 保持零。位图照常置位（:165-167），is_complete 满足，样本
   "完整"出组。
5. 结果：`text=BBBBEFGH^@^@^@^@BBBB`：攻击字节 EFGH 出现在第 5-8 字符
   位（偏移 16..20），原 text[8..12] 变零。通过选择
   fragment_starting_num 与 payload，攻击者可把 4 字节粒度的任意内容
   写到样本的任意 8 字节对齐偏移。

审计的实测证据（2026-10-24，release）：对照组无损；攻击组输出如上。
debug/release 一致。

## 二、官方角度：代码为什么长这样

- :69-74 的注释是本项的"自供状"：

  ```
  // TODO: Sanity checks? E.g. datafrag.fragment_size == frag_size
  // Or is this even guaranteed? Can Writer vary fragment size?
  // Answer: Writer must guarantee constant fragment size per SequenceNumber.
  // So yes, it is guaranteed. RTPS spec v2.5 Section 8.4.14.1.1 ...
  ```

  上游自问自答后**接受规范不变量而不校验它**：规范说 writer 不得变
  fs，接收端因此假设报文 fs 恒等于首个值。对恶意/故障 writer，这个
  假设正是攻击面。
- `insert_frags(datafrag, frag_size)` 的签名把两个 fs 并排暴露（参数
  frag_size 来自 assembler，datafrag.fragment_size 来自报文），函数体
  只用前者算偏移、只与 fragment_count（首报文派生）比对 span；TODO
  里的 sanity check 从未落地。
- 与 V-07 同根：都源自"完成语义取决于申报而非实际字节"；本项额外把
  偏移映射也交给了不一致的申报值。

## 三、既有 CVE / issue / 最新修复状态

- 无 CVE、GHSA、RUSTSEC 记录；未见公开报告。
- 最新修复状态：**master 未修**。fragment_assembler.rs（含 :69-74 的
  TODO 与 :115 的固定 fs 偏移）与 reader.rs 的 fragment_assembler_
  mutable 相对 0.14.3 均逐字未变。

## 四、定性与严重性

- 允许向已匹配 writer 的分片样本注入任意内容（8 字节对齐、4 字节粒度
  实测），叠加 V-07 的清零即构成完整的分片流内容伪造能力；对可靠
  通道是静默完整性破坏，应用层无告警。
- 需要与 writer 匹配（L1），但攻击者自身即可成为合法 writer（恶意
  内部者/失陷节点），或对内置 reader 伪造 writer 身份（builtin 流量
  免 proxy 检查，reader.rs:739-741 仅拦 user-defined）。
- 建议CVSS 草稿：AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N（7.5 量级）。
- 修复方向：insert_frags 校验 `datafrag.fragment_size == frag_size`，
  不一致即拒绝该片段并告警（一行实现 TODO）；或按报文自带 fs 独立
  计算偏移并校验跨度不越界（改动大，不推荐）。回归须含"中途变 fs"
  用例与 V-07 的短 payload 用例。
