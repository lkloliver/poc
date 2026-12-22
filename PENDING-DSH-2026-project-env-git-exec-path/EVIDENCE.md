# EVIDENCE - C-024（C-024、C-025/C-026、C-048）

依据：`REVIEW-RESULT-20261222.md` 第四、五、六节。本文件只给发送者看，不进表单。

## 证据出处与相对原始记录的改动

- 三条记录（C-024、C-025/C-026、C-048）的根因位置完全相同：app-boot/src/index.ts:139-160 的 BOOTSTRAP_NAMES 没有 GIT_EXEC_PATH，:274 把项目 .env 的值写进 process.env，subprocess/src/index.ts:73-87 的 scrubbedParentEnv 不删它。委托人 2026-12-22 决定合并为一份材料。
- 落点一（C-025/C-026，worktree/src/process.ts:22-28、:153-160，worktree/src/index.ts:399-405、:571-585）：录屏 D-09，vitest 2 passed（raw/runs/c025-vitest.log、c025-ww-vitest.log）。默认 workspace-write 下 git fetch 先经 ctx.sandbox.confine（process.ts:149-151），helper 在沙箱内执行；无约束的执行只出现在 danger-full-access。草稿第 3.4 节照这个区别写，影响一栏只写 Harness 用户权限的执行。C-026 是同一落点的 viewer 触发面，另需 forge-bundle、viewerPluginAccess 为 all/custom（默认 none），草稿没有单列。
- 落点二（C-048，workspace-changes/src/git.ts:55-80、:235）：录屏 D-12 的 c048 组，headless 全回合，外部 marker 4 行（复跑 2 行）；c048-noenv、c048-nopatch、c048-fix 都是 0。
- 落点三（C-024，plugin-manager/src/git-transport.ts:44-55、github-connection.ts:69-79）：录屏 D-08，函数级运行（真实 loadLayeredEnv 加 plugin-manager 的 checkGitConnection、chooseGitTransport），absolute-check 与 absolute-choose 各 2 行 marker，relative-check 与 control 为 0。.env 须写从 profile 目录可达的绝对路径，所以这是次要落点。
- 相对原始 README 的改动：C-024 的“把该代币写入 .env 的绝对路径”是错字，应为路径；“marker 2 行”实为 1 行 RAN 加 1 行参数行；relative-check（相对路径在 plugin-manager 落点不生效）是划定边界的对照，不进步骤。引入提交 3fc35c91ff（2026-07-30，最早标签 dsh-v0.1.0-rc.7）。
- 去重：GIT_EXEC_PATH 不在 #10507 的未拦截名单里，Discussions 站内检索为空；#10507、#9382、#9217 点名的是 GIT_CONFIG_PARAMETERS 与 plugin-manager 的 ls-remote 继承环境配置这一通道（复核报告第一节之二、第二节）。
- 同类公开记录 CVE-2026-95182（CWE-426，GHSA-g5wx-c65h-w9px，2026-10-16）：mcp-client/src/transport.ts 的 createTransport 把 stdio 服务端的 command 原样交给协议库，按裸名经 PATH 解析到 node_modules/.bin（原文与 GHSA 接口记录的副本在 _review/api/）。与本条是不同函数、不同入口。

## 提交前确认

- 三个落点的步骤分别取自录屏 D-08（函数级）、D-09（组件级 vitest）、D-12（headless 全回合加 --patch 挂 workspace-changes）；都没有在完整网页界面里运行。草稿直接陈述。
- plugin-manager 落点：攻击者要在 .env 里写出从 profile 目录可达的绝对路径，也就是要先知道 clone 的位置；发送者确认草稿把它写成次要落点的写法。
- worktree 落点在默认 workspace-write 下 helper 是在沙箱内执行的（process.ts:149-151）；如果正文要按模式分别写影响，改数据重新生成。
- VulDB 的“Vendor contact”：上游联系渠道未定（复核报告第八节待定第 3 项）；按 VulDB 的要求先联系厂商，再把日期和结果填进表里。之前那份草稿（PENDING-DSH-2026-lone-surrogate-session-dos）写的计划渠道是 security@deepseek.com，是否沿用由发送者定。VulDB 表单没有署名栏（委托人 2026-12-22）；内部分工这份记在 Xiaorui Zhang 名下。同类公开记录 CVE-2026-95182（CWE-426）是 MCP stdio 服务端按裸名启动、经 PATH 解析，入口是 PATH 与 node_modules/.bin，不是项目环境文件，也没有点名 GIT_EXEC_PATH；VulDB 如按同类判重，按此说明区别。
- POC/ 里的四个文件是录屏目录的原样复制，路径 /opt/cnvd-demo 是录屏虚拟机上的。
