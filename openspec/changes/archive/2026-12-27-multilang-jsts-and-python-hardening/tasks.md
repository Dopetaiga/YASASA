# Tasks

## 1. 语言抽象层、规则资产包与默认排除演进（主线 A + 辅线 B 底座）

- [x] 1.1 创建 `src/yasa_agent/languages.py` 定义不可变 `LanguageProfile` 注册表（`python`、`javascript`，`typescript` 归一化别名）与确定性 `detect_target_language(...)`；扩展 `src/yasa_agent/config.py` 新增 `Settings.language: Literal["auto", "python", "javascript"] = "auto"` 与扩展默认 `excluded_dirs`（追加 `node_modules`、`dist`、`build`、`.next`、`coverage`）。执行 `uv run pytest tests/test_models_config.py tests/test_eval_config.py`。
- [x] 1.2 新增 JS/TS 规则资产包 `artifacts/rules/js_ts_mvp_cwe.json`（覆盖 `taint_flow_js_input` 下的 CWE-78/22/918 Source/Sink/Sanitizer），并在 `artifacts/rules/python_mvp_cwe.json` 补齐 `urllib3.PoolManager.request`、`urllib3.request` 与 `aiohttp.ClientSession.{get,post,request}` SSRF Sink；更新 `src/yasa_agent/artifacts.py` 支持按 `LanguageProfile` 选择默认规则包。编写并执行 `uv run pytest tests/test_artifacts.py`。

## 2. 多语言执行器、Linux 防孤儿护栏与大仓分片扫描（主线 A + 辅线 B）

- [x] 2.1 升级 `src/yasa_agent/runner/staging.py` 与 `src/yasa_agent/runner/normalizer.py`：`StagingView.model_accessible_files` 按 `allowed_extensions` 参数化（Python 仅 `.py`，JS/TS 仅 `.js/.ts/.jsx/.tsx/.mjs/.cjs`，保留全部 4 层隔离护栏），升级 `ACCESS_POLICY_VERSION = "model_access_v2"`；`normalizer.py` 支持 `default_checker_id` 修复 JS/TS SARIF 无 `properties.checkerId` 时误标 Python checker 的问题。编写并执行 `uv run pytest tests/test_runner_staging.py tests/test_sarif_normalizer.py`。
- [x] 2.2 升级 `src/yasa_agent/runner/executor.py` 支持多语言命令行构建（JS/TS 传 `--language javascript --checkerIds taint_flow_js_input` 且不要求 `uast4py`），并在 Linux 子进程启动钩子注入 `PR_SET_PDEATHSIG(SIGKILL)` 防孤儿护栏（非 Linux 安全降级）。编写并执行 `uv run pytest tests/test_yasa_runner.py`，包含真实 Linux 父子进程 `SIGKILL` 回收验证。
- [x] 2.3 实现大仓子目录分片扫描调度 `src/yasa_agent/runner/sharding.py` 并接入 `src/yasa_agent/pipeline/state_machine.py`：支持 `shard_by_subdir: bool = False`，按一级源码子目录隔离运行 YASA，单分片超时/失败记 `PARTIAL` 与分片警示而不中断其余分片，按 `finding_id` 合并去重结果后在完整受控 `StagingView` 上进入切片与 Agent 取证。编写并执行 `uv run pytest tests/test_runner_sharding.py tests/test_audit_pipeline.py`。

## 3. JS/TS 确定性切片器与只读代码取证工具（主线 A）

- [x] 3.1 升级 `src/yasa_agent/slicer/ast_slicer.py` 支持 JS/TS 文件的纯 Python 确定性词法大括号块切片（正确跳过引号/模板字符串/行注释/块注释，保留 `import`/`require`、函数签名与控制流守卫头，词法不配平优雅降级 `line_window`，保持 12,000 字符与 120 行硬上限）。编写并执行 `uv run pytest tests/test_ast_slicer.py tests/test_ast_slicer_fallback.py tests/test_jsts_slicer.py`。
- [x] 3.2 升级 `src/yasa_agent/tools/code_tools.py` 支持 JS/TS 静态 `read_symbol_definition`（`function`/`class`/`const`/`export` 与同仓相对路径 `./`/`../` `import`/`require` 静态解析，零动态执行）与多语言 `find_references`/`list_repo_files`，升级 `TOOL_IMPL_VERSION = "tools_v2"`，并确认 `EvidenceVerifier` 端到端校验 JS/TS 源码引用与敏感文件拦截。编写并执行 `uv run pytest tests/test_readonly_tools_sandbox.py tests/test_readonly_code_tools.py tests/test_evidence_verifier.py`。

## 4. CLI 接入、文档更新与 YASA 上游 Bug 复现包（主线 A + 辅线 B）

- [x] 4.1 更新 `src/yasa_agent/cli.py` 与 `README.md`：`doctor` 与 `audit` 新增 `--language`（`auto`/`python`/`javascript`/`typescript`），`audit` 新增 `--shard-by-subdir`；JS/TS 模式下 `doctor` 跳过 `uast4py` 必选校验并校验 `js_ts_mvp_cwe.json`；报告与终端摘要披露生效语言与分片诊断。编写并执行 `uv run pytest tests/test_cli.py tests/test_reporting.py`。
- [x] 4.2 在 `docs/upstream-leads/` 产出 2 份完全脱敏、最小可复现的 YASA `0.2.30-inner-dev` 上游社区 Bug Issue 草稿：`yasa_issue_01_aiohttp_hang.md`（`dulwich/aiohttp/server.py::get_text_file` 挂起 >110s）与 `yasa_issue_02_taintsource_hang.md`（`taint_flow_python_input` 自定义 `TaintSource` 挂起 >118s），附最小脱敏复现规则与 CLI 命令（不含任何本地敏感路径或密钥）。

## 5. 验收门禁：离线回归、WSL2 真机双语集成与可选实战实测

验收结果分为 `PASSED`、`SKIPPED`、`FAILED`。必过项跳过或失败均不得勾选或归档。

- [x] 5.1 **必过，离线全量确定性回归与 JS/TS 安全隔离哨兵**。编写 `tests/test_change4_jsts_e2e_offline.py`，覆盖 JS/TS 跨文件工具取证 + `--emit-advisories`、`.env`/`secrets.ts`/仓内软链/提示词注入零泄漏、分片单超时降级 `PARTIAL`、`AuditReport 1.1` Schema 兼容。执行 `uv run pytest --ignore=tests/test_yasa_wsl_integration.py --ignore=tests/test_change2_wsl_integration.py --ignore=tests/test_change3_wsl_integration.py --ignore=tests/test_change4_wsl_integration.py`、`uv run ruff check .`、`uv run ruff format --check src tests`，全部 `PASSED` 且 **0 skipped** 才勾选。
- [x] 5.2 **必过，WSL2 真 YASA 双语集成（JS/TS + Python 分片 + 防孤儿）**。编写 `tests/test_change4_wsl_integration.py`，以独立固定夹具实测：① 真实 `yasa 0.2.30-inner-dev --language javascript` 扫描跨文件 TypeScript 样例 + mock OpenAI `tools` 网关端到端 `agent` 取证与脱敏草稿；② `--shard-by-subdir` 多分片执行；③ Linux `PR_SET_PDEATHSIG` 孤儿进程自动回收验证。独立执行 `uv run pytest -v -ra tests/test_change4_wsl_integration.py`，全部 `PASSED` 且 **0 skipped** 才勾选。
- [x] 5.3 **可选，本机真实开源仓实战审计（`AgentHerd` + `dulwich` 分片）**。使用本机 Magpie 与真实 `yasa 0.2.30-inner-dev` 对本地 `AgentHerd`（`--language typescript --shard-by-subdir --audit-mode agent --emit-advisories`）及 `dulwich`（`--language python --shard-by-subdir`）跑一轮实战审计并审阅高置信报告与草稿质量。未执行保持未勾选，不阻塞归档。

## Workflow follow-up

- 所有必做项（1.1–5.2）完成后，同步 4 份增量规格至 `openspec/specs/` 并归档 `multilang-jsts-and-python-hardening`；5.3 不作为归档阻断条件。
