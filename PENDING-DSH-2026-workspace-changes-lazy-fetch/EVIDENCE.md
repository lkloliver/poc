# EVIDENCE - C-049（C-049）

依据：`REVIEW-RESULT-20261222.md` 第四、五、六节。本文件只给发送者看，不进表单。

## 证据出处与相对原始记录的改动

- 根因行：workspace-changes/src/git.ts:55-80（GitRunner.run 的环境只有 GIT_CONFIG_COUNT、GIT_TERMINAL_PROMPT、GIT_OPTIONAL_LOCKS、LC_ALL）、:235（diff-tree）；recorder.ts:322-340（turn-end record 调 snapshotTree 与 diffTrees）；index.ts:143-156（turn/start 与 agent/turn-stopping 触发）；对照 worktree/src/process.ts:156 与 client-ui-forge/src/git.ts:87 都设了 GIT_NO_LAZY_FETCH。
- 原始证据：录屏 D-12 的六次 headless 全回合（c048、c048-noenv、c049-ext、c049-ssh、c048-fix、c049-control；raw/runs/<mode>/、raw/recheck-summary.json），低层探针 raw/runs/probe_lazy.out。c049-ext 外部 marker 2 行、c049-ssh 4 行，两个对照 0。
- 相对原始 README 的改动：Git 版本事实改为“变量与 --no-lazy-fetch 选项都自上游 2.45 识别（git 提交 e6d5479e7ac3 与 c784b0a5b991；GitHub compare 接口核过，两个提交都不在 v2.44.0 里，都在 v2.45.0 里）；Ubuntu 24.04 的 git 2.43.0 识别该变量，探针输出 warning: lazy fetching disabled，应是发行版回移”，删去没有出处的“2.43.4 等支持该变量的维护版”；删去没有出处的“外部 marker 在 15:19:53.933Z 写入”；行号 :54-66 改为 :55-80。
- 归属：本材料只写不需要 .env 的那一半（C-049）；同一记录里借 .env GIT_EXEC_PATH 的 C-048 已并入 .env 那份材料。与 #9217、#9382、#10507 是同一个 GitRunner.run 函数里的不同语句：公开记录点名的是 hooks、fsmonitor、clean filter，lazy fetch 没有被点名。

## 提交前确认

- 步骤取自录屏 D-12 的 headless 运行（本地 mock 模型端点驱动一个回合），不是在网页界面里的运行；草稿直接陈述。
- 第 4 步（GIT_NO_LAZY_FETCH=1 的对照）用于证明修复点，录制里有对应的 c049-ext-fix、c048-fix 两组 0 marker。
- Git 版本已核（2026-12-22）：变量 e6d5479e7ac3（2024-02-27）与选项 c784b0a5b991（2024-02-08）用 GitHub compare 接口核过，都不在 v2.44.0 里、都在 v2.45.0 里，2.45.0 发行说明把 --no-lazy-fetch 列为新特性；之前笔记里“选项进 2.44.0”是按提交日期推的，不对。“录屏虚拟机的 git 2.43.0 是发行版回移”是推断，依据是探针输出的 warning: lazy fetching disabled（raw/runs/probe_lazy.out）；草稿正文只写了观察。
- 桌面应用的 profile 是否挂 workspace-changes 没有核过（现有动态证据都是 headless 加 --patch），草稿只写了网页端 profile 默认挂载。
- VulDB 的“Vendor contact”：上游联系渠道未定（复核报告第八节待定第 3 项）；按 VulDB 的要求先联系厂商，再把日期和结果填进表里。之前那份草稿（PENDING-DSH-2026-lone-surrogate-session-dos）写的计划渠道是 security@deepseek.com，是否沿用由发送者定。VulDB 表单没有署名栏（委托人 2026-12-22）；内部分工这份记在 Xiaorui Zhang 名下。
