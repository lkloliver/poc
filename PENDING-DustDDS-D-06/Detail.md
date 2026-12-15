# PENDING: Forged fragment completion triggers full data_size preallocation (D-06) — Vulnerability Details

Dust DDS 0.16.0. Application form: `new_vul/dustdds/disclosure/D-06-cveform.md`.

> CVE status: pending — no CVE ID assigned. Rename this directory when an ID is issued.

## Summary

Dust DDS's RTPS DATAFRAG reassembly decides completion and sizes its buffer from the submessage's declared header values alone. A sample is declared complete when the sum of the buffered submessages' declared fragment counts equals the declared total fragment count derived from data_size and fragment_size, without checking that real payload bytes cover the span, and upon completion the reconstruction allocates a buffer with the declared data_size as capacity before copying any payload.

> 档案副本：内容与 ../../details-cn/D-06.md 完全一致（2026-11-07 三件套整理时纳入，未作改动；中文为原始工作语言）。


> 复核基线：v0.16.0（9bd8b71c2560，2026-09-11 发布）逐行核实 + 上游
> main（4b382d364f99，2026-11-01）逐位核对 + git 考据。定性：完成
> 判据与分配大小双双信任线上声明值（CWE-770），**v0.16.0 新引入的
> 回归**（2026-09-09 互操作修复带入，发布前两天），与 RustDDS V-01
> 同族。

## 一、详细代码利用事件流

前置：L1 + Reliable 读端 sn 精确对齐。dust 的 Reliable 读端要求
`sn == expected` 精确相等才进入分片路径；攻击者对候选 sn 做 1..40
扫描命中（dust 单播端口随机分配，运行时用 ss 解析，harness 已固化
该流程）。

事件流（v0.16.0 行号，rtps/writer_proxy.rs）：

1. 攻击者对命中 sn 发送一对 DATAFRAG：
   `(fragment_starting_num=1, fragments_in_submessage=65535)` 与
   `(fragment_starting_num=65536, fragments_in_submessage=2)`，均
   `fragment_size = 65535`，`data_size = 0xFFFFFFFF`，各带最小 payload。
   `push_data_frag` 不推进 expected，同一 sn 可重复注入。
2. 完成判据（:95-102，reconstruct 的入口检查）：

   ```rust
   let total_fragments: u32 = self.frag_buffer.iter()
       .filter(|f| f.writer_sn() == seq_num)
       .map(|f| f.fragments_in_submessage() as u32).sum();
   if total_fragments == total_fragments_expected {
   ```

   期望值由 `total_fragments_expected`（:20-29）按
   `div_ceil(data_size, fragment_size)` = div_ceil(0xFFFFFFFF, 65535)
   = 65537 计算；攻击者两包 Σ = 65535 + 2 = 65537，**纯声明值即宣告
   "全部到齐"**，无需任何真实数据。
3. 重组路径随即执行：

   ```rust
   let mut data = Vec::with_capacity(frag_submessage.data_size() as usize);  // :110
   ```

   data_size = 0xFFFFFFFF → 4GiB 分配请求。
4. 分配失败即 abort：`memory allocation of 4294967295 bytes failed`，
   进程死亡（实测 ulimit -v 2GiB 下被拦截在进程内）。单包 4180 字节
   （40 对分片扫描包）完成一次击杀；放大倍数约 10^6。

审计的实测证据（2026-10-25，release victim）：上述 abort 消息 +
进程死亡，对照环境隔离（domain 88 + 127.0.0.1）。

## 二、官方角度：代码为什么长这样

- **git 考据的关键结论：这是 v0.16.0 的全新回归。** 2026-09-09
  b6272cb65c（"Fix Dust DDS to comply with latest version of RTPS
  interoperability"）把重组缓冲的构造改成了按 data_size 预分配
  （jsdelivr 复核：该提交前 `with_capacity` 不存在于 writer_proxy.rs，
  该提交后 :110 出现）。两天后（2026-09-11）v0.16.0 发布。此前版本
  的重组是追加式（extend），不存在声明即分配。
- 动机可推断：预分配使分片落位变成直接索引写（对齐 RTPS 互操作
  测试里大样本的吞吐），与 RustDDS fragment_assembler 的设计取舍
  相同；两库在互不抄袭的情况下各自落进同一个"信任 data_size"陷阱，
  互为该模式危害的佐证。
- 完成判据（Σ fragments_in_submessage == 期望总数）同样是声明值对
  声明值：判据本身在更早提交（2024-06-12 82c537a473 "Data frag
  optimization (#302)"）就存在，旧版本因无全额分配而危害有限，
  预分配的加入把旧判据升级成放大器。

## 三、既有 CVE / issue / 最新修复状态

- 无 CVE、GHSA、RUSTSEC 记录；未见公开报告。
- 与 RustDDS V-01 的家族关系：同族不同库（V-01 另有伪造 writer 无
  基数限制的放大维度；dust 受 sn 对齐约束，单次击杀但可重复扫描）。
  披露时两库可分别报告并互相引用。
- 最新修复状态：**main 未修**。main writer_proxy.rs:114 仍为
  `Vec::with_capacity(frag_submessage.data_size() as usize)`；完成
  判据（main :97-104 区域）仍为声明值求和比较。

## 四、定性与严重性

- L1 前提（需发现 + sn 对齐）弱于 RustDDS V-01 的 L0，但命中后单包
  abort、确定性 100%；4GiB 请求对 32 位/嵌入式目标是必然 OOM。
  debug/release 一致（纯分配语义）。
- 建议CVSS 草稿：AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H（7.5）。
- 修复方向：data_size 可配置上限；按 Σ 已收 payload 字节渐进分配
  （或按 fragment_size × 已收片段数分配）；完成判据改校验实际覆盖
  字节跨度（与 D-07 的 fragment_size=0 拒绝联动，一并消灭"声明值
  算术"）。
