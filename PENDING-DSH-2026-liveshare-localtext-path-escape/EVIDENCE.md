# EVIDENCE - C-068（C-068）

依据：`REVIEW-RESULT-20261222.md` 第四、五、六节。本文件只给发送者看，不进表单。

## 证据出处与相对原始记录的改动

- 根因行：client-ui-forge/src/local-diff.ts:397-420 的 localText 在 :407 调 insideCheckout，:612 用 ctx.fs.resolve(path, { cwd: root }) 后 :614 直接读；:636-639 的 insideCheckout 只查空串、NUL、前导 /、盘符、.. 段。fs-local/src/fsio.ts:80-84 的 expandHomePrefix 用 homedir() 展开以 ~/ 开头的输入，fs-local/src/index.ts:108 接入。client-ui-forge/src/index.ts:969-974 是 Remote，:127 maxDiffBytes 默认 8_388_608。README:79 原文 “refuses a path that leaves the checkout”。凭据存储默认路径见 credentials-local/README.md:44。
- 原始证据：raw/runs/c068-vitest.log 与 c068-vitest-recheck.log（各 1 passed；C068_TILDE_RESULT leaked=C068_HOME_SECRET，C068_SYMLINK_RESULT leaked=C068_HOME_SECRET，负对照 ../ 被拒）；录屏 D-13。
- 相对原始 README 的改动：README 去重一节的“和 C-068 的 symlink/~ 两向量合并为本记录”是自指，改为“symlink 与 ~ 两个向量合并为本记录”；补前提 liveshare 与 forge-bundle 可选；状态行日期 2026-12-22 与目录名 20261221 不一致。
- 动态证据到 localText 函数与真实 ctx.fs 路径解析为止，没有搭完整 Gateway 到 viewer 的连线；viewer 授权门（viewerPluginAccess=all/custom）来自源码。引入：d0fc1f6458（2026-10-20）、32004176bf（2026-10-19）。
- 去重：C-067 与 C-077 至 C-081 按 liveshare README:170（授予方法即信任插件代码）归为规范允许，本条绕过的是方法自己声明的边界，不同类；公开记录没有同根因条目。

## 提交前确认

- 第 4 节的步骤取自录屏 D-13 的 vitest（真实 localText 加真实 ctx.fs），没有搭 Gateway 到 viewer 的完整连线；草稿直接陈述。
- “凭据存储默认路径存有明文 secret”是候选 README 的说法，草稿只写了默认路径与 README:199 的同用户可读，没有写“明文”；发送者如要写明文，先读一次 credentials-local 的实现。
- VulDB 的“Vendor contact”：上游联系渠道未定（复核报告第八节待定第 3 项）；按 VulDB 的要求先联系厂商，再把日期和结果填进表里。之前那份草稿（PENDING-DSH-2026-lone-surrogate-session-dos）写的计划渠道是 security@deepseek.com，是否沿用由发送者定。VulDB 表单没有署名栏（委托人 2026-12-22）；内部分工这份记在 Xiaorui Zhang 名下。
