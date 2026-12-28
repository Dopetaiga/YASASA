# Proposal: Multilang JS/TS Audit Support & Python Production Hardening (`multilang-jsts-and-python-hardening`)

## Why

在 Change 3（`bounded-audit-agent`）归档前的真实开源仓实战测试中，我们获得了四项经 WSL2 本机实测验证的一手工程结论：

1. **JS/TS 是 YASA 引擎成熟度最高、且最贴合本地实战仓库的语言**：本机实测 `yasa 0.2.30-inner-dev --language javascript --checkerIds taint_flow_js_input` 无需任何外部 UAST 二进制（无需 `uast4py`），在 **0.54s** 内即可完成跨文件 TypeScript（`.ts`）污点流分析并产出与 Python 完全同构的 SARIF 2.1.0 报告；对本地 TypeScript Monorepo `AgentHerd`（`packages/host` + `packages/cli`）实测稳定解析 **438 个 TS 入口**，零崩溃、零解析报错。
2. **大仓全量扫描与 Monorepo 容易触发单进程超时**：实测扫描 `dulwich/dulwich`（2.7 MB、强循环依赖）时 `makeFullCallGraph` 卡在 30% 触发 `120s` 超时；而按模块/子包切分后 `dulwich` 8 模块仅耗 `16.7s`，`AgentHerd` 单包仅需数十秒。需要确定性的子目录分片扫描机制（`--shard-by-subdir`），让单分片超时优雅降级为 `PARTIAL` 而不拖垮其余模块。
3. **外部中止导致 `yasa` 孤儿进程泄漏内存与 Swap**：实测当外部强制终止 `yasa-agent` 时，采用 `start_new_session=True` 启动的 `yasa` 子进程会成为孤儿进程并持续占用高达数 GB 内存与 Swap，急需 Linux `PR_SET_PDEATHSIG` 进程防孤儿护栏与默认排除 `node_modules`/`dist`/`build`。
4. **Python 实战规则缺口与 YASA 上游社区贡献线索**：实测 `dulwich/bundle_uri.py` 暴露 `python_mvp_cwe.json` 缺少 `urllib3.PoolManager.request` 等实战 SSRF Sink；同时捕获了 2 条可稳定复现的 `yasa 0.2.30-inner-dev` Python 引擎挂起 Bug（`dulwich/aiohttp/server.py::get_text_file` 符号解释挂起与 `taint_flow_python_input` 自定义 `TaintSource` 挂起），值得沉淀为脱敏、可复现的上游社区 Issue 报告包。

因此，Change 4 以 **主线 A（JS/TS 多语言静态审计与有界取证闭环）** 为核心，同步落地 **辅线 B（子进程防孤儿、大仓分片扫描、Python 规则补齐与 YASA 上游 Bug 复现包）**。

## What Changes

- **主线 A — JS/TS 多语言静态审计与有界取证**：
  - 扩展 `Settings`、`CLI`（`audit` / `doctor`）与执行器支持 `language: Literal["auto", "python", "javascript"] = "auto"`（`typescript` 作为 `javascript` 的 CLI 友好别名），自动根据目标仓源码占比识别语言，或在指定 `javascript`/`typescript` 时使用 `yasa --language javascript --checkerIds taint_flow_js_input` 且不要求 `uast4py`；
  - 新增 JS/TS 防御性规则资产包 `artifacts/rules/js_ts_mvp_cwe.json`（覆盖 `CWE-78` 命令执行、`CWE-22` 路径遍历、`CWE-918` SSRF 及标准 Web/CLI Source 与净化器）；
  - 在 `normalizer.py` 支持语言级 `default_checker_id`，修正 JS/TS SARIF 缺少 `properties.checkerId` 时误归为 `taint_flow_python_input` 的问题；
  - 扩展 `StagingView.model_accessible_files` 为语言感知白名单（`python` 仅允许受控 `.py`；`javascript` 仅允许受控 `.js/.ts/.jsx/.tsx/.mjs/.cjs`），默认排除目录新增 `node_modules`、`dist`、`build`、`.next`、`coverage`，保留隐藏路径/敏感文件名/软链子树/256 KiB 硬隔离；
  - 扩展 `AstContextSlicer` 与 `src/yasa_agent/tools/code_tools.py` 支持 JS/TS 静态函数/类/导出符号定义提取、同仓相对 `import`（`./`、`../`）静态解析与标识符引用检索（纯 Python 确定性实现，零动态执行、零外部 parser 依赖）。
- **辅线 B — Python 实战加固与上游社区贡献包**：
  - 在 `src/yasa_agent/runner/executor.py` 为 Linux 子进程增加 `PR_SET_PDEATHSIG(SIGKILL)` 防孤儿机制与统一进程组清理；
  - 在 `audit` 新增 `--shard-by-subdir`（按目标仓一级源码子目录/子包独立分片跑 YASA，单分片超时或失败记 `PARTIAL` 并记录分片诊断，汇总去重全部成功分片的 `NormalizedFinding` 后统一进入切片与 Agent 取证）；
  - 在 `artifacts/rules/python_mvp_cwe.json` 补齐 `urllib3.PoolManager.request`、`urllib3.request`、`aiohttp.ClientSession.get`/`request` 等实战 SSRF Sink；
  - 在 `docs/upstream-leads/` 产出 2 份完全脱敏、最小可复现的 YASA `0.2.30-inner-dev` Python 引擎 Bug Issue 草稿（含最小复现脚本与观测日志摘要，人工审核后可直接向 YASA 社区提交）。

## Out of Scope

- **严守纯静态防御性边界**：绝不生成任何攻击载荷（Exploit / Payload）、POC 利用脚本或自动化外部攻击测试；绝不自动向任何开源仓库或 YASA 社区自动提交 Issue/PR。
- **不引入外部重型解析器依赖**：不要求安装 Node.js tree-sitter / TypeScript Compiler API 或运行目标仓 `npm install` / `pnpm build`；保持纯 Python 确定性静态读取与只读隔离。
- **不修改既有冻结契约**：保持 `AuditReport 1.1`、`AuditReport 1.0`、`EvalReport 1.0`、`EvolutionRunReport 1.0` 既有 Schema 冻结兼容（新增语言与分片诊断信息通过现有 `scan_diagnostics.warnings` / 兼容可选字段或 `1.1` 兼容方式处理，不破坏既有报告消费者）；不修改 `benchmarks/offline_mvp_pairs/`。
- **不覆盖 Java / Go**：本 Change 聚焦验证过的 `python` 与 `javascript`/`typescript`，为后续语言保留清晰扩展点。

## Capabilities

### New Capabilities
<!-- 本 Change 无全新顶层能力域，全部增量落在既有 4 项能力规格中 -->

### Modified Capabilities
- `yasa-python-runner`: 扩展为支持 `python` 与 `javascript`/`typescript` 双语言引擎调度（JS/TS 零 `uast4py` 依赖、默认排除 `node_modules`/`dist`/`build`）、Linux `PR_SET_PDEATHSIG` 防孤儿护栏、以及可选 `--shard-by-subdir` 分片扫描与诊断汇总。
- `ast-context-slicer`: 扩展支持 JS/TS 源文件（`.js/.ts/.jsx/.tsx/.mjs/.cjs`）的确定性函数/块边界切片与行窗兜底，保持 12,000 字符与 120 行硬上限。
- `readonly-code-tools`: 扩展 `model_accessible_files` 为语言感知白名单，并在 `read_symbol_definition` / `find_references` / `list_repo_files` 中支持 JS/TS 静态定义提取与相对 `import` 解析，严格保持 4 层权限隔离不变。
- `audit-cli-reporting`: 在 `audit` 与 `doctor` 中新增 `--language`（`auto`/`python`/`javascript`/`typescript`）与 `--shard-by-subdir` 参数，支持按语言校验工具链与默认规则包，并在报告中披露生效语言与分片覆盖状态。

## Impact

- **Affected Code**: `src/yasa_agent/config.py`、`src/yasa_agent/artifacts.py`、`src/yasa_agent/runner/{staging,executor,normalizer}.py`、`src/yasa_agent/slicer/ast_slicer.py`、`src/yasa_agent/tools/{sandbox,code_tools}.py`、`src/yasa_agent/pipeline/state_machine.py`、`src/yasa_agent/cli.py`、`src/yasa_agent/report/`。
- **New/Updated Artifacts & Docs**: `artifacts/rules/js_ts_mvp_cwe.json`、`artifacts/rules/python_mvp_cwe.json`、`docs/upstream-leads/yasa_issue_01_aiohttp_hang.md`、`docs/upstream-leads/yasa_issue_02_taintsource_hang.md`、`README.md`。
- **Backward Compatibility**: 默认 `--language auto` 在既有 Python 项目与全部 277 项回归测试上保持 100% 行为与 Schema 兼容。
