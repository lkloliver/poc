# EVIDENCE - C-023（C-023）

依据：`REVIEW-RESULT-20261222.md` 第四、五、六节。本文件只给发送者看，不进表单。

## 证据出处与相对原始记录的改动

- 根因行：mcp-client/src/oauth.ts:242-247 取 401 challenge，:290-293 把 resourceMetadataUrl 原样交给 SDK；oauth-credentials.ts:63-68 的 assertOAuthUrl 只限 HTTPS 或 loopback HTTP，:76-84 的 oauthFetch 带 redirect: 'error'（挡重定向，不挡服务器直接给出的目标）；config.ts:72-87 的 url 只要求字符串。
- 原始证据：raw/c023-vitest.log（1 passed）、raw/c023-result.json（目标服务器依次收到 GET /c023-prm、GET /.well-known/oauth-authorization-server、POST /register，phaseAfter 为 waiting-browser）；录屏 D-07。
- 相对原始 README 的改动：README 引用的“MCP Security Best Practices 的 SSRF 一节”在 2025-06-18 与 2025-11-25 两版里都不存在，草稿改引 RFC 9728 §7.7（原文 “Clients SHOULD take appropriate precautions against SSRF attacks, such as blocking requests to internal IP address ranges”）与 MCP 授权规范 2025-11-25 版 authorization.mdx:103（MUST 使用 resource metadata URL）。
- 上游立场：mcp-client、mcp-manager 的 README 与 docs/ 没有关于发现地址去向或 SSRF 的表述；上游在 OAuth 路径上有意做了防护（oauthFetch 拒绝重定向、assertOAuthUrl 限制协议与主机），设计笔记把“在 Host 上抓取任意目标会增加 SSRF 路径”作为否决特性的理由（.agents/notes/archived/feature/2026-09-16-sidebar-browser.md:55）。
- 影响是盲请求：响应不回显给服务器。动态证据里首请求用 globalThis.fetch 桩返回 401，其余请求走真实的 oauthFetch 与 SDK。

## 提交前确认

- 第 4 节的步骤取自录屏 D-07 的 vitest（真实 McpOAuthAuthorization.start 加 SDK），没有在完整网页界面里运行；草稿直接陈述。
- CVSS 取 4.3（中）：请求是盲的，只给了 I:L。发送者确认取值。
- 厂商可能以“协议要求取该地址”回应；第 3.1 节第 5 步与第 3.2 节已写明：取地址是协议要求，不限制去向不是。
- VulDB 的“Vendor contact”：上游联系渠道未定（复核报告第八节待定第 3 项）；按 VulDB 的要求先联系厂商，再把日期和结果填进表里。之前那份草稿（PENDING-DSH-2026-lone-surrogate-session-dos）写的计划渠道是 security@deepseek.com，是否沿用由发送者定。VulDB 表单没有署名栏（委托人 2026-12-22）；内部分工这份记在 Kailin Liu 名下。
