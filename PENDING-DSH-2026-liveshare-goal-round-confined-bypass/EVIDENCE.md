# EVIDENCE - C-005（C-005）

依据：`REVIEW-RESULT-20261222.md` 第四、五、六节。本文件只给发送者看，不进表单。

## 证据出处与相对原始记录的改动

- 根因行：viewer-access-policy.ts:124-163（VIEWER_SESSION_READ_ROLE 含 goals/create、goals/resume）、:477-490（对可见 Session 无条件绑定）、:118-123（角色上方注释：只有开启或引导 turn 的动作才需要 confined layer）；goal/src/index.ts:306-322 置 armed；goal-round-driver/src/index.ts:190-208 用 source: { kind: 'goal' }（无 principal）投递；share-host.ts:542-563 的 pre-step 只收 kind === 'user' 且带 principal 的消息，:379-386 noteViewerTurn 以 requests.length > 0 记 confined；fork-enforcement.ts:318-330 对未 confined 的执行直接返回。liveshare README:88 承诺 view tier 的只读沙箱适用于 every turn a share viewer starts。
- 原始证据：raw/c005_share_host_vm.spec.ts、raw/c005-viewer-attribution-vitest.log（C-005 用例 1 passed）、raw/c005-policy-vitest.log（上游 goals/create 权限断言 1 passed）；录屏 D-02（policy 1 passed、44 skipped；demo 用例通过）。
- 相对原始 README 的改动：补前提“liveshare 是可选 bundle、出厂不选”（bundles.ts:80）；“view 档/write 档”改为产品用词 view/write tier；“真实 RemoteAccessService 的 policy 判定”改为日志实际所示的 viewer-access-policy.spec.ts；行号按标签与 master 分别给出。
- 动态证据是 share-host pre-step 层的：验证了“viewer 能调 goals/create”和“goal 消息的 pre-step 到 guard”两段实际代码路径，没有起完整 relay、Gateway 和 goal-round-driver 的端到端会话。引入：635d9c88f6（2026-10-28），goal-round 的 source 语义自 25555c9cfc。
- 去重：Discussions、GHSA、NVD 没有同根因记录（复核报告第二节）。

## 提交前确认

- 第 4 节的步骤取自录屏 D-02 的两段 vitest（policy 用例与新增用例），是 share-host pre-step 层的组件级运行，不是端到端的 viewer 网络会话；草稿直接陈述。
- 没有真实的远程利用条件之外的缓解：不发 share 即无暴露，所以草稿没有写缓解一栏。发送者确认这样处理。
- VulDB 的“Vendor contact”：上游联系渠道未定（复核报告第八节待定第 3 项）；按 VulDB 的要求先联系厂商，再把日期和结果填进表里。之前那份草稿（PENDING-DSH-2026-lone-surrogate-session-dos）写的计划渠道是 security@deepseek.com，是否沿用由发送者定。VulDB 表单没有署名栏（委托人 2026-12-22）；内部分工这份记在 Kailin Liu 名下。
- POC/ 里的三个文件是录屏脚本的原样复制，路径 /opt/cnvd-demo 与 /opt/cnvd-demo/dsh-c005 是录屏虚拟机上的。
