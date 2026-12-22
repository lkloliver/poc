# EVIDENCE - C-002（C-002）

依据：`REVIEW-RESULT-20261222.md` 第四、五、六节。本文件只给发送者看，不进表单。

## 证据出处与相对原始记录的改动

- 根因行：worker-loop.ts:314-316（fence 先 canonical 再判 inside）、:331-332（对调用者原路径 operation.apply）、:430-446（void run(message)，没有并发防护）、:236-265（canonical 是多次异步 realpath/readlink）；types.ts:192-195 接口注释原文承认残留并以“a single connection serves one run at a time”为前提；README:47 maxPending 默认 64、:141 worker 池随连接的并发峰值增长，前提不成立。
- 原始证据：raw/c002_exec_host_symlink_toctou_vm.mjs、raw/c002-toctou-run/result.json（控制返回 SANDBOX_DENIED，外部文件仍为 OUTSIDE_ORIGINAL；竞态后 raceOutcome={value:writeFile-resolved}，afterRace=C002_FENCE_BYPASS，escaped=true，fired=true）；录屏 D-01。
- 相对原始 README 的改动：原始 README 称 raw/environment.txt 含 0.3.0-rc.4 字符串、有“via tsx”，复核没有找到出处，草稿不写；目标改为发布标签加 master；补前提：exec-host 是可选 bundle（bundles.ts:86），README:211 写明没有出厂工具或 profile 使用它。
- 去重：#159 是 fs-sandbox 的同类弱点（窗口是四次路径解析），不同函数；GHSA、NVD 没有同根因记录（复核报告第二节）。

## 提交前确认

- 第 4 节的步骤取自录屏 D-01 与 raw 脚本：竞态一步用包装 realpath 的办法把窗口放大，不是两个并发 run 自然赛赢的。草稿直接陈述，没有标注；是否补做自然竞态由发送者定（复核报告第八节待定第 4 项）。
- 上游接口注释（types.ts:192-195）已经点名这一残留；第 3.3 节的立足点是它的前提与 README 矛盾。发送前按第 7 节的标签行号再读一次这两处。
- VulDB 的“Vendor contact”：上游联系渠道未定（复核报告第八节待定第 3 项）；按 VulDB 的要求先联系厂商，再把日期和结果填进表里。之前那份草稿（PENDING-DSH-2026-lone-surrogate-session-dos）写的计划渠道是 security@deepseek.com，是否沿用由发送者定。
- VulDB 表单没有署名栏（委托人 2026-12-22）；内部分工这份记在 Xiaorui Zhang 名下。
- POC/c002_demo.mjs 是录屏脚本的原样复制，/opt/cnvd-demo 是录屏虚拟机上的路径。
