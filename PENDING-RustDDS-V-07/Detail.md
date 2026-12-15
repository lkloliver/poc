# PENDING: DATAFRAG short payload zero-fills a false complete sample (V-07) — Vulnerability Details

RustDDS 0.14.3 (0.15.1 master verified). Application form: `new_vul/rustdds/disclosure/V-07-cveform.md`.

> CVE status: pending — no CVE ID assigned. Rename this directory when an ID is issued.

## Summary

RustDDS's RTPS DATAFRAG reassembly accepts fragments whose payload is shorter than the bytes they claim to cover. For a non-final fragment carrying fewer bytes than its declared fragment count times the fragment size, the reassembly path only logs an error, copies the bytes that did arrive, and marks all declared fragments as received. The buffer was zero-filled when allocated, so the missing bytes are delivered to the application as zeros inside a sample the reader treats as complete and acknowledges to the writer.

> 档案副本：内容与 ../../details-cn/V-07.md 完全一致（2026-11-07 三件套整理时纳入，未作改动；中文为原始工作语言）。


> 复核基线：0.14.3（c0769199b41a，2026-09-21 tag）逐行核实 + 上游 master
> （cde6e4fd3a58，2026-10-29）逐位核对 + git 考据。定性：分片重组完整
> 性破坏（CWE-345/755），未到达字节以 0x00 顶替并作为"完整"样本递交
> 应用，无任何告警送达应用层。

## 一、详细代码利用事件流

前置：受害者 reader 与攻击者 writer 已匹配（真实参与者 DATAFRAG 流；
对内置 reader 亦可达成）。

事件流（0.14.3 行号）：

1. 载荷：Msg{id=0x41414141, text="B"×16}，CDR body 28 字节，总
   data_size 32 字节（含 4B 封装头），fragment_size = 8，共 4 片。
   攻击组第 2 片（非末片）只携带 4/8 字节。
2. 解析层（data_frag.rs:267-276）只校验 payload **上界**
   （`serialized_payload.len() ≤ fragmentsInSubmessage × fragmentSize`）；
   短 payload 合法通过。
3. `insert_frags`（rtps/fragment_assembler.rs:69-170）：
   - 覆盖终点按"申报片段数与实际字节取小"钳制（:121-128，
     `to_before_byte = min(from_byte + min(frags×fs, payload.len()),
     buffer.len())`），即实际只拷贝到达的字节（:162-163）；
   - 对短 payload 的处理是**仅打 error 日志**（:140-153，
     "Received DATAFRAG too small ... payload length = 4"），不拒绝、
     不返回 false；
   - 随后无条件把**全部** fragments_in_submessage 个片段置位
     received_bitmap（:165-167）。
4. 重组缓冲在 `AssemblyBuffer::new` 已零初始化（:48-49 resize(data_size,
   0)），未到达区域保持 0x00；全部片段置位后 `is_complete()`
   （:172-174，`received_bitmap.all()`）立即满足 → 以"完整"样本出组
   递交（new_datafrag :247-265 → SerializedPayload → 应用）。
5. 结果：应用层收到 `text=^@^@^@^@BBBBBBBBBBBB`（前 4 字符被零顶替），
   无异常抛出；victim 日志仅一条 error 级记录，数据照常入库。

审计的实测证据（2026-10-24，release）：对照组（完整 4×8 片）
`text=BBBBBBBBBBBBBBBB`；攻击组 `text=^@^@^@^@BBBBBBBBBBBB`。
debug/release 一致（纯逻辑路径）。

## 二、官方角度：代码为什么长这样

- :117-120 的注释揭示了原始设计假设："Copy reported number of
  fragments, or as much data as there is, whichever ends first"。即作者
  明知末片可以短于 fs（CDR 对齐的正常情形），把"取小"当作兼容性兜底；
  但该兜底对**非末片**同样生效，等于把"片段数据不足"静默降级为
  "部分拷贝"。
- 置位逻辑（:165-167）按申报的 fragments_in_submessage 全量置位，与
  实际拷贝字节数（可能少于覆盖跨度）脱钩：完成语义取决于位图，而
  位图取决于申报值。
- :140-153 的 error 日志是后来加的（含详细上下文），说明上游遇到过
  短片段并选择"记录但继续"；日志存在而拒绝缺失，正是把互操作兼容
  （某些实现对齐填充的差异）置于完整性之上的权衡痕迹。
- 硬化史对照：span 越界（:93-100）与字节区间非法（:129-134）都有
  return false 拒绝，唯独"短 payload"只记日志，三类异常三种处置，
  反映各检查来自不同时期不同修复，没有统一的"片段完整性"准则。

## 三、既有 CVE / issue / 最新修复状态

- 无 CVE、GHSA、RUSTSEC 记录；未见公开报告（#462 未涉及重组完整性）。
- 最新修复状态：**master 未修**。fragment_assembler.rs 与 data_frag.rs
  相对 0.14.3 逐字未变（:140-153 仍为日志不拒绝，:165-167 仍全量置位）。

## 四、定性与严重性

- 后果是**静默数据伪造**：攻击者（或故障链路）可把任意分片流的指定
  字节清零；对字符串是内容损坏，对二进制结构（传感器读数、指令字段）
  是字段值篡改。零填充同时意味着"发送方从未发送的数据被接收方确认
  接收"（ACKNACK 对该样本正常确认），对 Reliable 语义是双重破坏。
- 与 V-08 叠加构成完整注入能力：V-07 清零、V-08 定点写入。
- 建议CVSS 草稿：AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N（7.5 量级；
  完整性优先）。
- 修复方向：非末片段 payload < fragments_in_submessage × fragment_size
  时拒绝该片段（不置位、不确认，迫使重传）；至少只置位实际覆盖的
  片段数（payload.len() 换算），使 is_complete 不会因申报值而提前
  满足。
