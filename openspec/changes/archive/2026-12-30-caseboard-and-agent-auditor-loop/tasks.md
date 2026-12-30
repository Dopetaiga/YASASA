# Tasks: `caseboard-and-agent-auditor-loop`（Change 10b）

> 执行原则：按小增量推进（每项 <= 2 小时）；**离线确定性门禁**与**在线外部服务验收**严格分离。默认不改动 6 份冻结 Schema、2 份基础规则包与 `runtime_diagnostics.json 1.0`。

## 1. 基础契约与 `src/yasasa/caseboard/` 叶模块（离线必过）

- [x] 1.1 创建 `src/yasasa/caseboard/schemas.py`（`caseboard_v1` Pydantic v2 强类型模型，纯叶模块仅依赖 stdlib + `pydantic` + `yasasa.security`），定义全部枚举、上限约束与 `unselected_signals`；补齐 `tests/test_caseboard_schemas.py` 与更新 `tests/test_report_imports.py` 隔离子进程验证。
- [x] 1.2 实现 `src/yasasa/caseboard/dedup.py`（拆分 `dedup_file`、`dedup_symbol`、`dedup_line_bucket`）、`store.py`（上限、`reviewed_helpers` 有序淘汰、派生深度/数量守卫）与 `digest.py`（`<= 2,500` chars 确定性优先级裁剪与 `<caseboard_digest untrusted="true">` 标签）；补齐 `tests/test_caseboard_store.py`。

## 2. 配置与双维子预算控制器（离线必过）

- [x] 2.1 在 `src/yasasa/config.py` 新增 `audit_profile: Literal["default", "agent"] = "default"`、`map_model_tier: Literal["fast", "strong"] = "strong"`、`enable_falsifier: StrictBool = False`、`early_stop_disproved: StrictBool = True`，同步更新 `_STRICT_BOOL_KEYS` 与 `doctor --config` 一致性测试；在 `src/yasasa/cli.py` 暴露对应 CLI 选项并拒绝 `--audit-profile hunt`。
- [x] 2.2 实现 `src/yasasa/pipeline/scoped_budget.py`（`ScopedBudgetView` + `BudgetTracker.add_settlement_listener()`），覆盖配额 A/B 两档比例表、Token 与 `max_llm_calls` 双维子帽，保证单假设触帽仅抛局部异常（`DROPPED_SINGLE_CAP`）而绝不置位全局 `BudgetTracker.budget_tripped`；补齐 `tests/test_scoped_budget.py`。

## 3. Stage 2 `MAP`、Stage 3 `Signal Scorer` 与 Stage 4 `HypothesisPlanner`（离线必过）

- [x] 3.1 扩展 `src/yasasa/recon/` 支持 Stage 2 `MAP` 产出 `repo_archetype`、`entry_surfaces`、`trust_boundaries` 并接入 `map_model_tier`（默认 `strong`，可覆盖 `fast`）；失败回退 `mixed` + `FALLBACK_BASE`；补齐 `tests/test_map_stage.py`。
- [x] 3.2 实现 0-Token `src/yasasa/pipeline/signal_scorer.py`（按 `repo_archetype` + 危险 API/入口密度打分，同父目录最多 2 个名额）与 `src/yasasa/pipeline/hypothesis_planner.py`（离散 `planner_tier`、确定性 `priority` 公式 + 平局键、`K_init <= 5`、`unselected_signals` 全归因、失败退化 Top-5）；补齐 `tests/test_hypothesis_planner.py`。

## 4. Stage 5 `Investigator`、冻结枚举隔离与 Stage 6 `VERIFY` / `FALSIFIER`（离线必过）

- [x] 4.1 实现 `src/yasasa/pipeline/investigator.py`（复用 `loop_v3`、`max_steps=10` 含 `<= 1` 次验真修复重审、假设驱动、暴露 `record_helper_note` 与 `propose_hypothesis`、禁止与 `submit_hypothesis_verdict` 混用、连续 3 个 `DISPROVED` 且未派生早停门禁与 `--no-early-stop`）。
- [x] 4.2 强制冻结枚举过滤测试：验证 `record_helper_note` 与 `propose_hypothesis` 被完全排除在 `runtime_diagnostics.json 1.0` `Observation.tool_name` 与 `audit_report.json 1.2` `ToolName`（`investigation_trace`）之外；补齐 `tests/test_investigator_loop.py`。
- [x] 4.3 实现 `src/yasasa/pipeline/falsifier.py`（可选 `--enable-falsifier`，仅对 `CONFIRMED` 单次复核，失败保留 `NEEDS_REVIEW`）与 `src/yasasa/pipeline/agent_orchestrator.py`（端到端串联 `MAP` → `INSTRUMENTS` → `HYPOTHESIZE` → `INVESTIGATE` → 0-Token `VERIFY` → 可选 `FALSIFIER`），接入 `extra_cache_parts` 保证 `default` 模式缓存键字节级零变化；补齐 `tests/test_agent_orchestrator_offline.py`。

## 5. Sidecar 原子发布、主报告映射与透明度声明（离线必过）

- [x] 5.1 实现 `src/yasasa/report/_caseboard.py` 原子写入严格脱敏的 `caseboard.json`（含 `DROPPED_*` 与 `unselected_signals`）与 `review_queue.md`（仅含待复核项与检查清单），并验证 `RedactionError` 穿透中止。
- [x] 5.2 实现活跃假设到 `audit_report.json 1.2` 的映射（`checker_id="agent_hypothesis" | "agent_pivot"`，`hops=[]` 合法）并更新 `src/yasasa/report/_advisory.py` 透明度声明；补齐 `tests/test_caseboard_reporting.py`。

## 6. 离线确定性回归门禁（PR #14 合入必过）

- [x] 6.1 运行并全部通过：
  - `.venv/bin/ruff check src tests`
  - `.venv/bin/ruff format --check src tests`
  - `.venv/bin/pytest -q --ignore-glob='tests/*_wsl_integration.py'`
  - `.venv/bin/pytest -q tests/test_change6_wsl_integration.py`（WSL2 YASA 二进制可用时）
  - 冻结 Schema SHA-256 校验与 `pgrep -a yasa` 为空。

## 7. 在线 Phase 3 两段式验收实验（可选实验 / 决定 Change 11 排期）

- [x] 7.1 前置检查：已于 PR #13（`3f73e88`）合入并修复 Change 10a `fastmcp/server/auth` 实测发现的 `redaction_v4` 3 文件换行吞行与 `unquoted_ident` 误伤（以及 `verifier_v2` `fallback_redact_text`）。
- [x] 7.2 既有靶标对照：`fastmcp/server/auth`、`node-express-boilerplate` 已完成 `default` vs `agent` 对照验证，确认 `default` 既有召回（`createNodejsApp.js:11`）零回退。
- [x] 7.3 独立阳性对照验收：已在 3 个锁定公开 `pre-patch` 仓（`starlette` CVE-2023-29159、`gitpython` CVE-2022-24439、`simple_git` CVE-2022-24066）盲测跑通 `--audit-profile agent`；PR #16（`961bad4`）修复 3 项内部缺陷后，命中率从 `1/3 (33.3%)` 提升至 `3/3 (100.0%)`（严格仅计直击锚点为 `2/3 = 66.7%`，过 `>= 50%` 门禁），有效可核对线索 `1 → 3`（每 100k Token `0.105 → 0.250`），Python 与 TS 符号工具空命中率均为 `0.0%`（详表见 `docs/benchmarks/change10b_positive_control_report.md`）。`--audit-profile default` 继续保持发布默认，`tree-sitter`/`run_yasa_targeted`/`tsconfig paths` 暂缓排期。
