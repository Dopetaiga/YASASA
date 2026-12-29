# Proposal

## Why

当前静态规则资产包依赖人工逐条补录 Sink（例如实测中 `artifacts/rules/python_mvp_cwe.json` 在 PR #5 中有意加入了 `httpx2` 规则，但仍缺少真实使用的 `httpx.AsyncClient.get` / `httpx.Client.*`，导致 `crawl4ai/deploy/docker/mcp_bridge.py:75` 相比原生 YASA 漏报）。为终止“打地鼠式”手工维护，本变更引入受控、有界、默认关闭的 **Stage 0: Repo Recon → Run-Scoped `rule_overlay.json`** 外层侦察步骤（借鉴 YASA 社区 `YASA-SKILL` 实践），在严格遵循“不可变核心 + 版本化可变资产”的前提下动态补齐目标仓实际使用的框架入口、包装 Sink、Source 与净化函数。

## What Changes

- 新增默认关闭的 `--rule-overlay off|auto`（及 `--recon-max-steps`，默认 `6`，范围 `1..12`）配置开关与 `YASASA_RULE_OVERLAY` / `YASASA_RECON_MAX_STEPS` 环境变量；`off` 为默认值，保持现有行为、`config_fingerprint()` 以外的运行路径与 `--offline` 零 LLM 请求不变。
- 新增 `src/yasasa/recon/` 有界只读侦察模块：复用不可变 `BoundedAgentLoop`（`loop_v3`）、`BudgetTracker`、`StagingFileSandbox`、`redaction_v3` 与信任域锁定，检查目录结构、受限白名单清单文件（如 `pyproject.toml`、`package.json`、`go.mod`）、框架导入/装饰器及自定义包装函数（HTTP 客户端、子进程/Shell、文件 I/O、路由入口）。
- 新增受严格 Pydantic v2（`extra="forbid"`）与源码锚点验真约束的运行期临时产物 `rule_overlay.json`（独立契约版本 `rule_overlay_v1`）：仅写入运行隔离临时目录，并在显式启用或产出结果时随报告原子发布至 `<output_dir>/<run_id>/rule_overlay.json`（不改写 `artifacts/rules/` 或任何已提交资产），严格保留既有 6 份冻结 Schema 字节 SHA-256 零改动与 `test_report_imports.py` 隔离边界。
- 确定性合并与缓存隔离：将通过验真的 overlay 按规范排序与去重合并至基础规则包生成本次 `RuleBundle`，`RuleManifest.rule_bundle_hash` 切换为覆盖基础包与 overlay 的 `effective_rule_bundle_hash`，并在非空 overlay 生效时将 `rule_overlay_hash` 纳入 SQLite 缓存键避免串缓存。
- 优雅降级与可观测性：Stage 0 失败、超时、超步或预算熔断时（`RedactionError` 除外，始终 Fail-Closed 穿透中止），安全回退至基础规则包并继续进入 `SCAN`，在终端摘要、Markdown/HTML 备注区及独立元数据中记录 overlay 摘要（规则条数、来源、回退原因）。
- 多语言前向兼容：overlay 契约携带 `language` 与 `checker_ids` 字段，本期实现覆盖 Python 与 JS/TS，结构上直接兼容后续 Go/Java/PHP 适配器而无需重构核心。

## Out of Scope

- 不修改 `artifacts/rules/` 下的基础规则文件（含不在本变更中手工修补 `httpx.AsyncClient.get`，以保留干净的 A/B 基准对照）。
- 不修改 6 份冻结报告 Schema（`AuditReport 1.0/1.1/1.2`、`EvalReport 1.0/1.1`、`EvolutionRunReport 1.0`）的字节内容。
- 不修改 `BoundedAgentLoop`（`loop_v3`）、`TOOL_IMPL_VERSION`（`tools_v3`）、`ACCESS_POLICY_VERSION`（`model_access_v2`）或 `EvidenceVerifier`（`verifier_v2`）既有契约。
- 严格遵循防御性静态分析边界：不生成 Exploit/Payload、不执行目标代码或动态探测、不进行自动规则落盘提交（无 Level 3 自修改核心代码）、本期不实现 Go/Java/PHP YASA 执行器。
- 不引入 Web UI，不改变 `--offline` 零网络硬锁与 `--emit-advisories` 人工复核门禁。

## Capabilities

### New Capabilities
- `repo-aware-rule-overlay`: 受控有界 Stage 0 仓库侦察、严格校验且源码锚点验真的运行期 `rule_overlay_v1` 产物、确定性规范合并与优雅回退机制（含跨语言 schema 就绪约束）。

### Modified Capabilities
- `falsification-audit-pipeline`: 在确定性状态机中插入可选 `RECON` 阶段（`INIT -> [RECON] -> SCAN -> SLICE -> PRE_FILTER -> CRITIC -> VERIFY_EVIDENCE -> REPORT`），定义 `rule_overlay_mode` 开关、预算/失败优雅回退（`RedactionError` 除外）及互斥 `stage_timings_ms["RECON"]` 核算。
- `yasa-python-runner`: 支持接收已合并的临时 `RuleBundle`（含规范排序、去重与 `effective_rule_bundle_hash`），确保不改写 `artifacts/rules/` 且不在 `rule_manifest.rule_files` 泄漏宿主临时路径。
- `tiered-model-gateway`: 非空 overlay 生效时将 `rule_overlay_hash` 纳入规范缓存键防止 SQLite 缓存碰撞；`off`/回退时缓存键保持不变；可选复用 `GatewayCache`（`stage="RULE_RECON"`）缓存通过验真的侦察结果。
- `audit-cli-reporting`: `yasasa audit` 与 `doctor --config` 支持 `--rule-overlay off|auto` 与 `--recon-max-steps`；支持在 `audit_report.json` 发布前原子写出运行期 `rule_overlay.json`（不破坏 `run_dir.mkdir(exist_ok=False)` 与 `test_report_imports.py` 隔离），并在终端摘要记录 overlay 统计/回退状态。

## Impact

- 新增模块（规划）：`src/yasasa/recon/`（`schemas.py`、`manifest.py`、`verifier.py`、`agent.py`、`merge.py`）及配套 playbook `artifacts/playbooks/recon_v1.md`。
- 轻量接线（规划）：`src/yasasa/config.py`、`src/yasasa/eval/config.py`、`src/yasasa/cli.py`、`src/yasasa/pipeline/state_machine.py`、`src/yasasa/runner/executor.py`、`src/yasasa/runner/sharding.py`、`src/yasasa/report/__init__.py`、`src/yasasa/artifacts.py`。
- 依赖与兼容：零新增第三方依赖（纯 Python 3.12 + Pydantic v2 + 既有 `BoundedAgentLoop` / `StagingFileSandbox` / `TieredModelGateway`）；`rule_overlay` 默认 `off`，零行为回归风险。
- 已验证的 Phase 0 依据：YASA 支持经 `--ruleConfigFile` 加载包含 `checkerIds`/`entrypoints`/`sources`/`sinks`/`sanitizers` 的单份合并 JSON 规则文件，并按 `FuncCallTaintSink`、`TaintSource`、`TaintSanitizer` 结构执行静态污点传播；本变更不依赖任何未经验证的引擎私有参数。
