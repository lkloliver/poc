# EVIDENCE - C-038（C-038）

依据：`REVIEW-RESULT-20261222.md` 第四、五、六节。本文件只给发送者看，不进表单。

## 证据出处与相对原始记录的改动

- 根因行：mcp-client/src/transport.ts:42-48、probe.ts:83-94 的 requestInit 只有 headers；connection.ts:439-445 只在 oauth !== undefined && next.grant !== undefined 时构造 auth.fetch；mcp-manager/src/index.ts:437-446 对 enabled 条目直接 mount（:467-493）。@modelcontextprotocol/client@2.2.0 的 dist/index.mjs:5328-5347、:5677-5684（POST 的 init 由 ...this._requestInit 展开，没有 redirect 字段）。
- 原始证据：raw/runs/c038-vitest.log（1 passed 与 C038_RESULT：targetHits=2、targetMethod=POST、targetUrl=/c038-internal-target、bodyPrefix 以 server/discover 的 JSON-RPC 开头）；录屏 D-11。
- 相对原始 README 的改动：“目标收到 2 个 POST 和相同 JSON-RPC body”只有前缀级证据，草稿不写个数，只写 body 以 JSON-RPC 开头；“302/303 会转 GET”这类划定边界的说法不进草稿；README 的“没有实例化完整 mcp-manager 插件或 UI”只留在本备注。
- 上游立场：README 与 docs/ 没有关于重定向的表述；MCP 传输规范 2025-11-25 版 transports.mdx 对 HTTP 重定向没有任何规定；上游只在 OAuth 路径上拒绝了重定向。
- 与 C-023 是不同函数（oauth.ts 与 transport.ts、connection.ts）、各自修复；两份草稿互不引用。
- 与 CVE-2026-95182（GHSA-g5wx-c65h-w9px，2026-10-16，CWE-426）是同一个函数的不同行：它指 createTransport 的 stdio 分支（transport.ts:35-41，command 原样交给 StdioClientTransport，按裸名经 PATH 解析），本条指 streamable HTTP 分支（42-48 行，requestInit 没有 redirect）。标签 dsh-v0.3.0-rc.4 上两段代码都未改。原文副本在 _review/api/。

## 提交前确认

- 第 4 节的步骤取自录屏 D-11 的 vitest（真实 createTransport 加 SDK 的 Client），没有实例化完整的 mcp-manager 插件或网页界面；“保存即挂载”来自源码（mcp-manager/src/index.ts:437-446）。草稿直接陈述。
- CVSS 取 4.3（中）：请求是盲的，只给了 I:L。发送者确认取值。
- VulDB 的“Vendor contact”：上游联系渠道未定（复核报告第八节待定第 3 项）；按 VulDB 的要求先联系厂商，再把日期和结果填进表里。之前那份草稿（PENDING-DSH-2026-lone-surrogate-session-dos）写的计划渠道是 security@deepseek.com，是否沿用由发送者定。VulDB 表单没有署名栏（委托人 2026-12-22）；内部分工这份记在 Kailin Liu 名下。CVE-2026-95182 与本条同在 createTransport 函数：它在 stdio 分支（transport.ts:35-41），本条在 streamable HTTP 分支（42-48 行）；如被问及，按此说明区别。
