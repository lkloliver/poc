# FINDINGS — SUB-WOLFSSL（wolfSSL 名字约束：畸形 iPAddress / URI / dNSName / rfc822 约束基被解析接受却永不匹配）

复现包：`/tmp/manual_hunt2/sub/wolfssl/poc/`（repro.sh 一键跑通；transcript.txt 为干净环境完整运行实录）。

## 0. 被测版本标识
- **v5.9.4-stable**：git tag `v5.9.4-stable`，commit `3c5eead44904df64e6a5a1f4ebdce377d35a849a`（2026-09-25）。
  来源树 `/root/DC_260522/tools/wolfssl/build/wolfssl-v5.9.4-stable`（只读，未改动），我拷到
  `/tmp/manual_hunt2/sub/wolfssl/build/{a_default,b_openssl}/wolfssl-src` 后各自 configure+make。
- **主干快照**：2026-12-13 10:30 下载的 master.tar.gz
  （sha256 `92c44aa09bdafc3d8dd49ccb972c43b878399af676d593ef30c0238b4f54a3fd`；按下载时刻 GitHub API 推断 head
  = `7d70cbd83f6b4ee7e23bdc0b0dada1219cfbbeb9`，2026-12-12T20:42Z merge #12550；归档无 .git，此为推断标识）。
  编排者既有安装 `install-wolfssl-master-1213`（--enable-opensslextra），我的 poc.c 直接链该安装验证。
- 环境：Linux 5.14.0-1059-oem x86_64，gcc 13.3.0，两棵树 configure 输出为 `./configure flags: `（空）与
  `./configure flags: --enable-opensslextra`。

## 1. 默认 ./configure 构建可达性（上游必问）
**可达。** 默认构建 `options.h` 中没有 `IGNORE_NAME_CONSTRAINTS`（grep 为空），名字约束代码原样编译。
在默认构建上实测：
- API 原生层（`poc.c` 编译链 `build/a_default/wolfssl-src/src/.libs/libwolfssl.so`）：E2/E3/E4/X1/X2/X3/X3b 全部
  `verdict=accept rc=1`；E1/E5/P1/X0/X0d `reject rc=-198`；C0 accept。
- TLS 层（该树自带的 `examples/server/server` + `examples/client/client`，未改源码）：E2/E3/E4 握手完成，
  E1 客户端报 `wolfSSL_connect error -198, Name Constraint error`，C0 完成。
- 得出该结论用的二进制与命令：`build/a_default/wolfssl-src/examples/client/.libs/client -h 127.0.0.1 -p <port>
  -A certs/E2/root.pem`（对应 API：`work/poc_a native E2`；命令全文见 transcript.txt 与 repro.sh）。

## 2. 实测结果表（13 格 × 4 列 API + 5 格 × 2 列 TLS）
native-a = 默认构建原生层；native-b = --enable-opensslextra 原生层；compat-b = 同构建兼容层；
master 列 = 主干快照（native/compat 一致）。

| cell | 定义（中间证 critical NC） | 叶子 SAN | 正确裁决 | native-a | native-b | compat-b | master |
|---|---|---|---|---|---|---|---|
| E1 | excluded iPAddress 10.66.99.0/255.255.255.0（8B 合法） | IP 10.66.99.1 | 拒 | reject −198 | reject −198 | reject，get_error −198 | reject −198 |
| E2 | excluded iPAddress 基 5 字节 | IP 10.66.99.1 | 拒（证书非法） | **accept** | **accept** | **accept** | **accept** |
| E3 | excluded iPAddress 基 16 字节 | IP 10.66.99.1 | 拒 | **accept** | **accept** | **accept** | **accept** |
| E4 | excluded iPAddress 基 4 字节（裸地址无掩码） | IP 10.66.99.1 | 拒 | **accept** | **accept** | **accept** | **accept** |
| E5 | excluded：8B 合法基 + 5B 畸形基并存 | IP 10.66.99.1 | 拒 | reject −198 | reject −198 | reject −198 | —（未单测） |
| P1 | permitted iPAddress 基 5 字节 | IP 10.66.99.1 | 拒 | reject −198 | reject −198 | reject −198 | — |
| X1 | excluded URI 基 `example.com:443` | URI https://example.com/ | 拒 | **accept** | **accept** | **accept** | **accept** |
| X2 | excluded dNSName 基 `example.com:443` | dNSName example.com | 拒 | **accept** | **accept** | **accept** | **accept** |
| X3 | excluded rfc822 基 `@example.com` | rfc822Name user@example.com | 拒 | **accept** | **accept** | **accept** | **accept** |
| X3b | excluded rfc822 基 `example.com:443` | 同上 | 拒 | **accept** | **accept** | **accept** | **accept** |
| X0 | excluded URI 基 `example.com`（合法） | URI https://example.com/ | 拒 −198 | reject −198 | reject −198 | reject −198 | reject −198 |
| X0d | excluded dNSName 基 `example.com`（合法） | dNSName example.com | 拒 −198 | reject −198 | reject −198 | reject −198 | reject −198 |
| C0 | excluded URI 基 `other.example`（无交集） | URI https://example.com/ | 过 | accept | accept | accept | accept |

TLS 层（stock examples，客户端默认 doPeerCheck=1、matchName=0，即不做主机名比对，只做路径验证）：

| cell | tls-a（默认构建） | tls-b（opensslextra） |
|---|---|---|
| E1 | 客户端 `wolfSSL_connect error -198, Name Constraint error` | 同 |
| E2 | **握手完成**（client rc=0，收到回显） | **握手完成** |
| E3 | **握手完成** | **握手完成** |
| E4 | **握手完成** | **握手完成** |
| C0 | 握手完成 | 握手完成 |

P1 的机制说明：permittedSubtrees 里那条 5 字节基被存下但永不匹配，`PermittedListOk` 判定“该类型有 permitted
约束但没有一条匹配”→ 一律拒（`need=1, match=0 → ret=0`）。即 wolfSSL 对“本来应被此约束允许的名字”也误拒；
而按 RFC 本应整证拒收，wolfSSL 拒收的结果碰巧一致、理由错误（约束形同虚设 + 连带误伤）。

## 3. 解析侧与匹配侧的确切行号与逻辑（5.9.4 树逐行核对；括号内为主干快照行号）
解析侧（问题：为什么不报错）——`DecodeSubtreeGeneralName` `wolfcrypt/src/asn.c:21927`（master 23158）：
对非 constructed 的 GeneralName（IP/URI/dNS/rfc822 都走这条路）不做任何长度或语法校验，直接
`XMALLOC(len+1)`、`XMEMCPY`、记 `entry->nameSz=len; entry->type=tag`、挂链表、`ret=0`。iPAddress 基是
[7] primitive OCTET STRING，5/16/4 字节与 8 字节在解析层没有任何区别。上层
`DecodeSubtree` asn.c:22014、`DecodeNameConstraints` asn.c:22133（master 23364，派发点 asn.c:22940 / master
24216）也不复核长度。URI/rfc822 的 `example.com:443`、`https://example.com`、`@example.com` 同理整串入库。

匹配侧（问题：为什么是“不匹配”而不是“错误”）：
- iPAddress：`wolfssl_local_MatchIpSubnet` asn.c:19866（master 20992）：
  `if (constraintSz != ipSz * 2) return 0;` —— **asn.c:19877（master 21003）**。叶子 IPv4 是 4 字节，
  只认 8 字节基；4/5/6/7/9/16/17/31 字节基一律 `return 0`（= 不匹配，无错误路径）。调用点
  `IsInExcludedList` asn.c:20044（master 21170）与 `PermittedListOk` asn.c:19941（master 21067）。
- rfc822 `@` 开头基：`wolfssl_local_MatchBaseName` asn.c:19332（master 20336）内
  `'@' at start or end of base is invalid` → `return 0` —— **asn.c:19390（master 20403）**。注释自己写着
  “invalid”，却按“不匹配”返回，没有错误通道。
- URI：`wolfssl_local_MatchUriNameConstraint` asn.c:19663（master 20778）先从叶子 URI 抽 host 再按 DNS
  后缀匹配；基串带端口/scheme/userinfo 时长度或后缀不等 → 0。
- dNSName：`wolfssl_local_MatchDnsNameConstraint` asn.c:19921（master 同族）按后缀匹配，
  `example.com:443` 与 `example.com` 不等长也不互为后缀 → 0。
- 汇总判决 `ConfirmNameConstraints` asn.c:20136（master 21289）：excluded 全部不匹配 → 放行；
  permitted 存在但全不匹配 → −198。由 `ParseCertRelative` asn.c:25910（master 27477）调用，
  `ParseCertRelative` 定义 asn.c:25101（master 26608）。

结论：RFC 5280 §4.2（critical 扩展含实现处理不了的信息必须拒收）与 §4.2.1.10（iPAddress 基 MUST 8/32 字节）
在 wolfSSL 里都没有落点——解析层不校验，匹配层把“无法比对”折算成“不匹配”。

## 4. TLS 层字节流调用链（v5.9.4 默认构建；行号逐一核对该构建源码；TLS1.3 记录路径）
```
wolfSSL_read                     src/ssl_api_rw.c:674
-> ReceiveData                   src/internal.c:29920
-> ProcessReply                  src/internal.c:26559   (ProcessReplyEx :26564, DoProcessReplyEx :25588)
-> DoTls13HandShakeMsg           调用 src/internal.c:26342, 定义 src/tls13.c:16273 (MsgType tls13.c:15814)
-> DoTls13Certificate            src/tls13.c:12334
-> ProcessPeerCerts              调用 src/tls13.c:12351, 定义 src/internal.c:18200
-> ParseCertRelative             调用 src/internal.c:16981, 定义 wolfcrypt/src/asn.c:25101
-> DecodeNameConstraints         wolfcrypt/src/asn.c:22133   (缺陷点1: DecodeSubtreeGeneralName asn.c:21927 不校验长度)
-> ConfirmNameConstraints        wolfcrypt/src/asn.c:20136   (调用点 asn.c:25910)
-> IsInExcludedList / PermittedListOk  asn.c:20044 / asn.c:19941
-> wolfssl_local_MatchIpSubnet   wolfcrypt/src/asn.c:19866   (缺陷点2: asn.c:19877 恒 return 0)
```
TLS1.2 路径同源（默认构建实测握手协商 TLSv1.2，走的就是这条）：`ProcessReply` internal.c:26559 →
`DoProcessReplyEx` internal.c:25588 → `DoHandShakeMsg` internal.c:20987 → `DoHandShakeMsgType`
internal.c:20634（调用点 21070）→ `DoCertificate` internal.c:19623（调用点 20881）→ `ProcessPeerCerts`
internal.c:18200 → 之后同上。gdb bt 里 ProcessReply/DoHandShakeMsg/DoCertificate 因 -O2 内联合并成帧。
**gdb 证实**（默认构建 stock client，E2 握手，见 poc/gdb-evidence/*.txt）：
`wolfSSL_connect → DoProcessReplyEx → DoHandShakeMsgType → ProcessPeerCerts → ProcessPeerCertParse →
ParseCertRelative → IsInExcludedList → wolfssl_local_MatchIpSubnet`，以及在 `ProcessReply` 入口帧的 bt。
-O2 内联使部分中间帧合并；.so 无 DWARF 行号信息，行级断点不可用，行号均为对构建源码树的逐行人工核对。

主干快照同一条链（行号对 x/wolfssl-master 树核对）：
```
wolfSSL_read src/ssl_api_rw.c:657 -> ReceiveData src/internal.c:33348 -> ProcessReply internal.c:29707
(Ex :29712, DoProcessReplyEx :28706) -> DoTls13HandShakeMsg 调用 internal.c:29478 (def tls13.c:16899,
MsgType :16424) -> DoTls13Certificate tls13.c:12714 -> ProcessPeerCerts 调用 tls13.c:12735
(def internal.c:20786) -> ParseCertRelative 调用 internal.c:19388 (def asn.c:26608)
-> DecodeNameConstraints asn.c:23364 (派发 asn.c:24216; DecodeSubtreeGeneralName asn.c:23158)
-> ConfirmNameConstraints asn.c:21289 (调用点 asn.c:27477; PermittedListOk 21067, IsInExcludedList 21170)
-> wolfssl_local_MatchIpSubnet asn.c:20992 (缺陷 asn.c:21003; MatchBaseName 20336 '@' 缺陷 20403)
```

## 5. 兼容层调用链（--enable-opensslextra，行号对 b_openssl 树核对）
```
X509_verify_cert                = wolfSSL_X509_verify_cert  (宏映射 wolfssl/openssl/ssl.h:641)
-> wolfSSL_X509_verify_cert     src/x509_str.c:942
-> X509StoreVerifyCert          src/x509_str.c:568
-> wolfSSL_CertManagerVerifyBuffer  调用 src/x509_str.c:580   <- 与原生层同一条内部验证路径
-> [内部链构建/逐证验证] -> ParseCertRelative wolfcrypt/src/asn.c:25101 -> ConfirmNameConstraints asn.c:20136
   (调用 asn.c:25910) -> IsInExcludedList / PermittedListOk -> wolfssl_local_MatchIpSubnet asn.c:19866
   (缺陷 asn.c:19877) / wolfssl_local_MatchBaseName (缺陷 asn.c:19390)  —— 与 TLS 完全同一份实现
```
兼容层验证结果：`X509_verify_cert` 返回 0，`X509_STORE_CTX_get_error` 直接保留内部码 −198，
`X509_verify_cert_error_string(-198)` = "Name Constraint error"。与原生层每格裁决一致
（原生层 `wolfSSL_CertManagerVerifyBuffer` 返回 −198；wolfSSL 没有 `wolfSSL_X509_get_verify_result`，
兼容层的 verify result 即 store-ctx error）。注入模型不同（原生 harness 用 `CertManagerLoadCABuffer`
信任库注入；兼容层把中间证放 untrusted STACK_OF(X509)），结论一致，证明缺陷在共享内部验证路径上。

## 6. 各形态在默认构建的可达性
全部可达：E1–E5、P1（iPAddress）、X1/X0（URI）、X2/X0d（dNSName）、X3/X3b（rfc822）、C0 在默认构建的原生层
与 TLS 层都到缺陷点/对照点，无 "not reachable" 项。唯一环境限制：gdb 行级断点因 .so 无 DWARF 行号而不可用
（函数级 bt 可用，见 poc/gdb-evidence/）。

## 7. 关键事实（供上游沟通模板直接引用）
1. v5.9.4-stable（commit 3c5eead4…）默认 `./configure` 构建即可复现：解析接受、匹配恒不匹配，
   excluded 约束被静默绕过（API 与 stock-examples TLS 双层确认）。
2. 缺陷逻辑有两处：解析侧 `DecodeSubtreeGeneralName`（asn.c:21927 / master 23158）无任何长度/语法校验；
   匹配侧 `wolfssl_local_MatchIpSubnet` asn.c:19877（master 21003）`constraintSz != ipSz*2 → return 0`、
   `MatchBaseName` asn.c:19390（master 20403）对 `@` 开头 rfc822 基 `return 0`——注释承认 "invalid" 却走
   "不匹配" 而非错误路径。
3. 后果方向随 excluded/permitted 而不同：excluded → 约束被绕过（叶子应拒却通过）；permitted → 本应允许的名字
   也被 −198 拒。合法基对照（E1/X0/X0d）正确拒 −198，说明问题只在畸形基的“静默降级”。
4. 同族形态 URI/dNSName/rfc822 带端口、带 scheme、带 userinfo、`@` 前缀全部复现（X1/X2/X3/X3b）；
   E5 证明畸形基被丢弃后解析继续、同列表中合法基仍生效（不是解析中止）。
5. 主干快照（2026-12-13，≈7d70cbd8）与 v5.9.4-stable 行为完全一致——非回归、主干未修。
6. RFC 依据：§4.2 critical 扩展 fail-closed 义务；§4.2.1.10 iPAddress 基 8/32 字节；rfc822/URI/dNS 基的
   语法要求（host 形式）。wolfSSL 三类基都不校验、不报错。
