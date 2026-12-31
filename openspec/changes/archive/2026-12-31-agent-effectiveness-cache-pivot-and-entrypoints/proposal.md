# Proposal

## Why

Change 10b（Task 7.3）在 3 个锁定 `pre-patch` 阳性对照仓上的盲测结果（[`change10b_positive_control_report.md`](../../../docs/benchmarks/change10b_positive_control_report.md)）将 `--audit-profile agent` 总体命中率从 `1/3 (33.3%)` 提升至 `3/3 (100.0%)`（排除 `gitpython` 间接路径后为 `2/3 (66.7%)`），有效可核对线索密度从 `0.105` 提升至 `0.250 / 100k tokens`（+138%），但仍暴露出五项直接制约 Agent 实效、成本复现与诊断诚实性的已核实缺口：

1. **`HypothesisInvestigator` 磁盘缓存未接线**：[`investigator.py`](../../../src/yasasa/pipeline/investigator.py) 已调用 `build_hypothesis_cache_key()` 计算 `cache_key` 并回传结果对象，但从未调用 `GatewayCache.get()` / `persist_structured_cache()` / `exclude()`，同时存在 `max_output_tokens` 未传入缓存键 helper、未追踪 `FastCodeLocator` 的 `degraded` / `used_fallback_or_mixed` 标志、`cache_hit` 硬编码为 `False` 等缺陷，导致同输入重跑零复用。
2. **受控 `Pivot`（`propose_hypothesis`）在 6 轮 Task 7.3 中全为 `0`**：调查器 Prompt 仅针对泛型 subprocess 包装给出窄触发提示，未展示当前父级/全局剩余派生配额与同队列仍为 `OPEN` 的兄弟假设，且即使在 `depth == 1` 或配额归零时仍暴露 `propose_hypothesis` 工具；`step == max_steps` 为 terminal-only，且不得与 `submit_hypothesis_verdict` 同轮混用，进一步抬高了派生门槛。
3. **`include_entrypoints` 虽已在合并器实现但无受控开启入口**：[`merge.py`](../../../src/yasasa/recon/merge.py) 已支持 `include_entrypoints: bool = False` 并输出 YASA 验证过的 `{attribute, filePath, functionName}` 结构，但 [`state_machine.py`](../../../src/yasasa/pipeline/state_machine.py) 两处调用均未透传，配置与 CLI 也无对应 opt-in 开关，导致非标准框架（如 MCP Bridge）入口无法通过 A/B 实验验证 Channel A 覆盖收益。
4. **`read_symbol_definition` 存在结构性截断**：[`code_tools.py`](../../../src/yasasa/tools/code_tools.py) 对大类/长函数无条件按 `MAX_READ_LINES = 120` 切片、多定义（最多 3 个）共享 `4_000` 字符封套且不区分 `Class.method` 限定名与裸叶名，截断后缺少 `original_end_line`、`next_start_line` 或类方法大纲提示（注：Task 7.3 报表中 Python 符号空命中率为 `0.0%`，而「Python 5/5 截断」源自父级诊断摘要，待扩样复验）。
5. **`early_stopped` 后未调查假设语义含糊**：[`agent_orchestrator.py`](../../../src/yasasa/pipeline/agent_orchestrator.py) 触发连续 3 条 `DISPROVED` 早停后直接 `break`，剩余假设仍保留 `status="OPEN"` 且 `drop_reason=null`，与未结案或崩溃状态难以区分。

本变更聚焦 **Option A：Python 与 JS/TS Agent 实效闭环**，在不改动 6 份冻结 Schema、2 份基础规则包和 `runtime_diagnostics.json 1.0` 的前提下补齐上述缺口，并设计扩样至 6–8 个 Python + JS/TS `pre-patch` 仓库（冷跑 + 暖跑）的阳性对照评测方案，同时保持 `--audit-profile default` 为发布默认。

## What Changes

- **接线 `HypothesisInvestigator` SQLite `GatewayCache` 回放**：
  - 修复 `build_hypothesis_cache_key()` 漏传 `max_output_tokens` 的键碰撞缺陷，在启用 `include_entrypoints` 时显式纳入 `extra_cache_parts`（关闭时省略以保持键兼容），并追踪 `FastCodeLocator` 的 `degraded` / `used_fallback_or_mixed` 标志。
  - 新增 `CachedHypothesisSession`（`hypothesis_cache_v1`），仅对 `SUBMITTED`、`verification_status="PASSED"`、非降级/非 Fallback/非混合模型、非 `DROPPED_*` 且未接受 `propose_hypothesis`（`pivots_spawned == 0`）的会话落盘缓存。
  - 命中缓存后强制执行 0-Token `EvidenceVerifier` + 防占位复验，绝不将历史 `record_helper_note` / `propose_hypothesis` 盲目回放到实时 `Caseboard`；修正 `sessions` 诊断与 `AuditVerdict.cache_hit` 真实值，并复用 `stage="CRITIC"` 发射既有 `cache_events`。
- **激活受控、非刷屏的 `Pivot` 机制（硬上限不变）**：
  - 严格维持 `depth <= 1`、`MAX_PIVOTS_PER_PARENT = 2`、`MAX_GLOBAL_PIVOTS = 3`、`MAX_HYPOTHESES = 24` 不变。
  - 仅在 `depth == 0` 且父级/全局剩余配额均 `> 0` 时暴露 `propose_hypothesis` 工具；向 Prompt 注入简洁脱敏的配额与 `OPEN`/`IN_PROGRESS` 兄弟锚点摘要（最多 8 条），扩展针对路径遍历、参数注入、`unsafe_bypassable` 共享 helper 与同模块高危兄弟入口的触发说明，并提醒必须在 `step < max_steps` 且不与 `submit_hypothesis_verdict` 混用的轮次调用。
- **新增受控 opt-in `rule_overlay_include_entrypoints`**：
  - 在 `Settings` 新增 `rule_overlay_include_entrypoints: StrictBool = False`（加入 `_STRICT_BOOL_KEYS`，同步兼容 `YASASA_RULE_OVERLAY_INCLUDE_ENTRYPOINTS` 与 `doctor --config`），CLI 新增三态开关 `--overlay-entrypoints / --no-overlay-entrypoints`。
  - 透传至 `state_machine.py` 的 `MAP` 与 `RECON` 两处 `merge_rule_overlay(..., include_entrypoints=...)`，保持默认 `False` 行为逐字节不变；保留 `{attribute, filePath, functionName}` 格式、`RuleOverlayVerifier` 锚点校验与 `MAX_OVERLAY_ENTRYPOINTS = 20` 上限。
- **轻量降低 `read_symbol_definition` 截断率（无 `tree-sitter`）**：
  - 保持 `262_144` B 单文件上限、`4_000` 字符输出上限、`120` 行上限、`MAX_AST_DEPTH = 64`、`MAX_AST_NODES = 10_000` 与 `StagingFileSandbox` 不变。
  - 为每个定义补充 `original_end_line`、`next_start_line`（未截断时为 `null`）与 `truncation_hint`；对超阈值的 Python `ClassDef` 默认返回类签名与方法行号大纲（`outline`，最多 25 项），支持可选参数 `mode: "auto" | "outline" | "body"`（默认 `"auto"`）；优先按 `Class.method` 限定名匹配再回退裸叶名，并将 `TOOL_IMPL_VERSION` 升级为 `"tools_v4"`（及 `agent_investigator_v1` → `agent_investigator_v2`）以隔离旧缓存。
- **诚实的早停后状态语义（直接扩展 `caseboard_v1`）**：
  - `caseboard.json` 为内部新增侧车（非冻结 Schema，暂无任何外部消费者）：直接在 `HypothesisStatus` 新增 `"DROPPED_EARLY_STOP"`，保持 `CASEBOARD_SCHEMA_VERSION = "caseboard_v1"` 不搞多版本兼容层（不保留 `CaseboardReportV1` 或双版本解析器）。`mark_remaining_early_stop_dropped()` 将早停时尚未调查的 `OPEN` 假设显式转为 `DROPPED_EARLY_STOP` 并写入脱敏 `drop_reason`。
  - `DROPPED_EARLY_STOP` 不触发 `PARTIAL`（与 `DROPPED_GLOBAL_BUDGET` 区分），不进入 `AuditReport 1.2` 与 `review_queue.md` 待人工复核条目列表，但在 `review_queue.md` 页眉与 CLI 摘要显式统计 `dropped_early_stop` 数量。
- **扩大锁定 `pre-patch` 阳性对照实验方案（离线/在线分离验收）**：
  - 定义 6–8 个 Python + JS/TS 仓库的冷跑 + 暖跑对照基准（含 `crawl4ai/deploy/docker` 的 `include_entrypoints` Channel A A/B 实验），量化总体命中率、**直接锚点命中率**、`pivots` 数量与有效性、暖跑缓存节省率、`valid_verifiable_leads_per_100k_tokens` 与 `read_symbol_definition` 截断率，并给出晋升为默认档位前必须满足的量化门禁。

## Out of Scope

- **多语言扩展**：Java/Spring、Go/Gin、PHP 的规则、CLI 与引擎适配（后续独立提案处理）。
- **重型解析与定向扫描**：`tree-sitter`、`tsconfig.json paths`、`run_yasa_targeted`（Task 7.3 显示 Python/TS 符号工具空命中率为 `0.0%`，YASA v0.3.3 零超时）。
- **冻结与独立契约变更**：`artifacts/schemas/` 下全部 6 份冻结 Schema、`artifacts/rules/` 下 2 份基础规则包、`runtime_diagnostics.json 1.0` Schema（含 `CacheEvent.stage` 枚举）与 `SnapshotMemory`。
- **攻击性与外部操作**：exploit/payload 生成、动态执行或修改目标仓库、在线攻击测试、自动化单元测试生成、Level 3 核心自修改，以及未经明确批准的外部 GitHub Issue/PR/披露提交。
- **默认档位切换**：未完成扩样在线对照并满足晋升门禁前，`--audit-profile default` 维持为发布默认。

## Capabilities

### New Capabilities

无新增独立能力目录；全部行为变更均归属于以下 5 项既有规范能力。

### Modified Capabilities

- `caseboard-auditor-loop`: 在 `caseboard_v1` 中直接新增 `DROPPED_EARLY_STOP` 状态（不引入多版本兼容层）、早停状态收敛与 `review_queue.md` 摘要；优化 `propose_hypothesis` 的条件工具暴露、剩余配额与兄弟 `OPEN` 队列可见性及触发提示（硬上限不变）。
- `tiered-model-gateway`: 接线 `HypothesisInvestigator` 的 SQLite `GatewayCache` 读写回放与 `hypothesis_cache_v1` 契约，修复 `max_output_tokens` 与 `FastCodeLocator` 降级排除缺陷，规定 `pivots_spawned > 0` 禁写与命中时禁止盲目重放白板状态写入，并纳入 `include_entrypoints` 缓存隔离。
- `repo-aware-rule-overlay`: 新增默认关闭的 `rule_overlay_include_entrypoints` 配置与合并透传契约，明确 `MAP`/`RECON` 对 YASA 入口结构的锚点验真、数量上限与缓存隔离语义。
- `readonly-code-tools`: 优化 `read_symbol_definition` 返回真实跨度/续读提示、超大 Python `ClassDef` 方法大纲与 `Class.method` 限定名优先匹配（保留全部沙箱与字符/行/AST 上限），将 `TOOL_IMPL_VERSION` 升级至 `"tools_v4"`。
- `audit-cli-reporting`: 在 `yasasa audit` 增加三态 `--overlay-entrypoints / --no-overlay-entrypoints` 参数，`doctor --config` 同步严格校验新布尔键，并更新 `Caseboard` 终端摘要字段。

## Impact

- **受影响源码模块**：
  - `src/yasasa/pipeline/investigator.py`、`src/yasasa/pipeline/agent_orchestrator.py`、`src/yasasa/pipeline/state_machine.py`
  - `src/yasasa/caseboard/schemas.py`、`src/yasasa/caseboard/store.py`、`src/yasasa/caseboard/digest.py`、`src/yasasa/caseboard/__init__.py`
  - `src/yasasa/report/_caseboard.py`
  - `src/yasasa/recon/map_agent.py`、`src/yasasa/recon/agent.py`（仅在 `include_entrypoints=True` 时可选补充入口提示并隔离缓存）
  - `src/yasasa/tools/code_tools.py`、`src/yasasa/tools/sandbox.py`（仅 `TOOL_IMPL_VERSION`）
  - `src/yasasa/config.py`、`src/yasasa/cli.py`（`src/yasasa/eval/config.py` 自动继承 `_STRICT_BOOL_KEYS`）
- **受影响既有测试与文档**：
  - `tests/test_report_imports.py`（验证 `caseboard_v1` 纯叶模块隔离与 `DROPPED_EARLY_STOP`）
  - `tests/test_change6_e2e_offline.py`（更新 `TOOL_IMPL_VERSION == "tools_v4"` 断言）
  - `tests/test_caseboard_schemas.py`、`tests/test_caseboard_store.py`、`tests/test_caseboard_reporting.py`、`tests/test_investigator_loop.py`、`tests/test_recon_merge.py`、`tests/test_config_cli.py` 及只读工具测试
  - `AGENTS.md` 中的版本标识（`tools_v4`、`agent_investigator_v2`、`hypothesis_cache_v1`）
- **零修改保证**：`artifacts/schemas/`（6 份冻结 Schema）、`artifacts/rules/`（2 份基础规则包）、`src/yasasa/runtime_diagnostics.py`、`src/yasasa/agent/loop.py`（`loop_v3`）。
- **外部依赖**：无新增第三方依赖；全部改进基于 Python 3.12 stdlib（`ast`）、Pydantic v2 与既有 SQLite `GatewayCache`。
