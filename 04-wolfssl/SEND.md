# 04 · wolfSSL → secure@wolfssl.com：发送说明

**状态：未发送。** 本环境没有邮件程序，这份只做到“只差发送”。

## 发什么

- 邮件正文：`report.md`（官方模板 12 节全部填好，英文，原样作为正文；模板要求必须用它）。
- 附件：`wolfssl-name-constraints-malformed-base.tar.gz`（复现包，模板第 7 节要求可运行的 PoC）。

## 渠道与步骤

1. 收件人 `secure@wolfssl.com`（要 PGP 就用他们 SECURITY-POLICY 页面上的公钥）；没有回音再抄 `support@wolfssl.com`。
2. Subject（`report.md` 第一行已写好，照抄）：

       [Vulnerability Report] Malformed NameConstraints bases are accepted at parse time and never match: excluded subtrees silently bypassed (wolfCrypt X.509, default build)

3. 正文：`report.md` 去掉第一行主题说明后整篇贴入。
4. 附件：压缩包。
5. 发出前把正文里四个占位符替换掉（见下）。

## 要你自己改的

1. `report.md` 第 1 节的四个占位符：`[NAME-OR-HANDLE]`、`[OPTIONAL; delete if none]`、`[CONTACT-EMAIL]`、`[CREDIT-TEXT]`。按项目惯例发现人写 “Kailin Liu”；署不署单位、致谢文字怎么写由你定。
2. **Discovery method** 那一段是如实写的：“源码审查，有 LLM 编码辅助，再做差分测试，提交前从干净副本重跑”。wolfSSL 的模板自己写了 “AI-assisted tooling makes this search efficient and is a reasonable way to perform it”，所以不必回避；要改措辞可以，但别改成“纯人工”。
3. 第 5 节的 “Realistic deployment context” 是我按模板要求写的**可能**场景（私有 PKI 用 IP / 域名排除约束圈住子 CA，wolfSSL 设备做验证方），不是我们实际见过的部署。如果你手上有更具体的场景可以替换，没有就保留 “for example” 的写法。
4. 第 10 节自评 Medium、CVSS 3.1 `AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N`，对齐他们给同族 CVE-2026-89133 / 89134 的定级。要调整就两处一起改。
5. 第 11 节的公开计划写的是“修复和公告发布后把复现器放进公开 PoC 仓库，没有文章或演讲”。按实际计划改。
6. 第 8 节列的 PR 编号与结论我逐条核过：#11948、#10354、#10048、#10687、#10837 的编号来自 NVD 记录的引用；开放中的 #12041 我读了它的文件清单和 `wolfcrypt/src/asn.c` 的 diff（2026-12-14）。发出前不需要再改，除非那边有新的合并。

## 发出后

- 按模板，他们会先用工具核对函数名、行号、调用路径和 PoC；行号都是 5.9.4 树上逐一核过的。
- 把工单号（若有）记到 `KNOWN.md` 与 `out/REVERIFY_LATEST.md` §8。
- **在修复发布前不要公开这条和复现包**（他们要求保密到公告发布）。
