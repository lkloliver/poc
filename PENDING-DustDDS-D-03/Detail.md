# PENDING: Discovery parameter string length 0 underflow (D-03) — Vulnerability Details

Dust DDS 0.16.0. Application form: `new_vul/dustdds/disclosure/D-03-cveform.md`.

> CVE status: pending — no CVE ID assigned. Rename this directory when an ID is issued.

## Summary

Dust DDS's CDR deserialization of discovery-parameter strings subtracts one from the declared length without checking that it is positive. For a declared length of zero the subtraction underflows: in debug builds it panics immediately, and in release builds it wraps to the unsigned maximum so that the following bounds check, which adds the length to the current position, wraps as well and passes, after which the slice index panics.

> 档案副本：内容与 ../../details-cn/D-03.md 完全一致（2026-11-07 三件套整理时纳入，未作改动；中文为原始工作语言）。


> 复核基线：v0.16.0（9bd8b71c2560，2026-09-11 发布）逐行核实 + 上游
> main（4b382d364f99，2026-11-01）逐位核对 + git 考据。定性：无符号
> 长度算术下溢（CWE-191/1284），SPDP 参数面未认证单包崩溃；release
> 下下溢回绕进一步绕过边界检查，在切片处崩溃（比表面根因深一层）。

## 一、详细代码利用事件流

事件流（v0.16.0 行号，dcps/data_representation_builtin_endpoints/
rtps_data_representation.rs）：

1. SPDP/SEDP 参数里的字符串（PID_DOMAIN_TAG 0x4014，以及 PID_TOPIC_NAME/
   PID_TYPE_NAME/Partition 等同族）按 CDR 反序列化：

   ```rust
   impl CdrDeserialize for String {
       fn cdr_deserialize<'a>(de: &mut CdrDeserializer<'a>) -> CdrResult<Self> {
           let length = UnsignedLong::cdr_deserialize(de)?;
           let character_data = de.read_bytes(length as usize - 1)?.to_vec();  // :284
           Octet::cdr_deserialize(de)?; // 0 终止符
           ...
   ```

   长度语义为"字符数 + 1 个 NUL"，因此减一；length = 0 时
   `0usize - 1` 下溢。
2. **debug 构建**：下溢立即 panic（`attempt to subtract with overflow`）。
3. **release 构建**（实测路径）：`0 - 1` 回绕为 usize::MAX 传入
   `read_bytes`（:346-354）：

   ```rust
   fn read_bytes(&mut self, length: usize) -> CdrResult<&'a [u8]> {
       if self.pos + length > self.buffer.len() {
           return Err(CdrError::NotEnoughData);
       }
       let ret = &self.buffer[self.pos..self.pos + length];   // :351
   ```

   `self.pos + usize::MAX` 再次回绕为 `pos - 1`，小于缓冲长度，
   边界检查被绕过；随后的切片 `self.buffer[self.pos..self.pos +
   usize::MAX]` 索引越界 panic（:351:31，实测栈）。即 release 的实际
   崩溃点比侦察预测的 :284 深一层，同样致命。
4. 触发面为 SPDP 元流量口（无认证），104 字节包：RTPS 头 + DATA
   （SPDP reader/writer id）+ PL_CDR 携带 PID_DOMAIN_TAG 字符串
   length=0。
5. v0.16.0 上 panic 沿执行器传播（同 D-01 形态）：
   `thread 'Dust DDS Executor' panicked at rtps_data_representation.rs:
   351:31` + 主线程级联，全实体停摆。

审计的实测证据（2026-10-25，release victim）：104 字节包复现上述栈。

## 二、官方角度：代码为什么长这样

- 该 String 反序列化自 2026-06-19 拆分（954ba71700 "Separate rtps
  deserializer (#573)"，代码自更早的 data_representation 模块迁入，
  jsdelivr 复核拆分时 :178 已是 `length as usize - 1`）即如此。
  "长度含 NUL"的约定来自 CDR 字符串编码，减一是常规写法；常规输入
  length ≥ 1 恒成立，恶意 length=0 才落进减法陷阱。
- read_bytes 的 `self.pos + length` 是另一处教科书式反模式：用加法
  做边界检查而不顾加法本身可回绕。两个缺陷叠加成"下溢绕过检查再
  切片崩溃"的链，release 与 debug 的崩溃点因此不同。
- 对比：同厂牌 RustDDS 的同类 CDR 解析（speedy 生成代码）不存在该
  形态；dust 的手写 CDR 反序列化器没有统一的 checked 算术约定。

## 三、既有 CVE / issue / 最新修复状态

- 无 CVE、GHSA、RUSTSEC 记录；未见公开报告。
- 最新修复状态：**main 未修**。main rtps_data_representation.rs:291
  仍为 `de.read_bytes(length as usize - 1)?`，read_bytes 的
  `self.pos + length` 边界检查写法未变。

## 四、定性与严重性

- 未认证单包（104B）确定崩溃，debug/release 均崩（崩点不同）；
  L0 盲发经 SPDP 口；v0.16.0 全实体放大，main 上任务 panic 传播、
  功能全失。同族参数（TOPIC_NAME/TYPE_NAME/Partition 等所有字符串
  参数）同达。
- 建议CVSS 草稿：AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H（7.5）。
- 修复方向：`length.checked_sub(1)` 拒绝 0 长度字符串参数（一行）；
  read_bytes 边界检查改 `length > self.buffer.len() - self.pos`
  形态（或 checked_add）消灭回绕绕过；为字符串参数加 length=0 与
  截断的 fuzz 用例。
