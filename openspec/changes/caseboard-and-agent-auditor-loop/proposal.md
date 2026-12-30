# Proposal: `Caseboard` 与自主审计 Agent 主循环（Change 10b: `caseboard-and-agent-auditor-loop`）

## Why

在 Change 10a（`discovery-visibility-and-redaction-v4`）解锁业务源码/非敏感配置视野并升级 `redaction_v4` 与 `model_access_v3` 后，`yasasa` 仍受限于“静态告警驱动”的单向流水线：

1. **召回上限被静态仪器锁死**：当前 `AuditPipeline` 仅在 YASA 或 0-Token `deterministic_sink_fallback` 输出候选后才启动 Critic 研判，难以针对开源仓库原型（Web/API、CLI/本地工具、协议/解析库、AI Agent/MCP）主动提出并验证跨函数/权限边界安全假设。
2. **缺少跨调查会话的共享认知与 Pivot 能力**：当前 `src/yasasa/tools/runtime_memory.py` 中的 `SnapshotMemory` 仅是 `read_file_lines` 的物理读 LRU 缓存（64 项 / 2 MiB），无法保存仓库画像、信任边界、公共 helper 安全结论，也不支持在发现异常后受控派生新假设。
3. **缺少分阶段子预算与早停控制**：`src/yasasa/gateway/budget.py` 的 `BudgetTracker` 仅维护全局 `max_llm_calls` / `max_total_tokens`，一旦 `budget_tripped` 置位即终止整轮运行，无法实现单假设子帽隔离与两档配额联动。

本变更按 Change 10 RFC v1.1 与第 7 节源码核对结论（基线 `main @ 3f73e88`，PR #13 Change 10a 已合入）交付 **opt-in** 的 `--audit-profile agent` 实验主循环，同时保持 `--audit-profile default` 作为发布默认地位与字节级缓存兼容性。

## What Changes

- **二元 Profile 开关与配置扩展（`src/yasasa/config.py` + `src/yasasa/cli.py`）**：
  - 仅维护 `--audit-profile default|agent`（默认 `default`，拒绝 `hunt` 等旧命名）；`agent` 启用下列子能力，且所有子开关支持独立覆盖（如 `--enable-falsifier`、`--no-early-stop`、`--map-model-tier`）。
  - 在 `config.py` 新增 `map_model_tier: Literal["fast", "strong"] = "strong"`（与 `src/yasasa/recon/agent.py:351` 既有默认对齐）及相关严格配置键，并同步环境变量拆分集与 `doctor --config` 校验。
- **新建 `src/yasasa/caseboard/` 包（保持 `SnapshotMemory` 不变）**：
  - `schemas.py`：纯叶模块 `caseboard_v1` Pydantic v2 强类型契约（仅依赖 stdlib + `pydantic` + `yasasa.security`），包含 `Archetype`、`HypothesisOrigin`、`PlannerTier`、`HypothesisStatus`、`HelperVerdict`、`CaseboardRecord` 及 `unselected_signals`；硬上限：`entry_surfaces <= 50`、`trust_boundaries <= 20`、`reviewed_helpers <= 50`、`hypotheses <= 24`（含 `DROPPED_*`）。
  - `store.py`：内存状态机、有序淘汰（`reviewed_helpers` 按 `unknown`/`neutral` 按 `last_referenced_seq` 最小 → `safe_sanitizer` → `unsafe_bypassable`）、派生深度与数量守卫。
  - `digest.py`：`CaseboardDigest` 确定性优先级裁剪器（严格 `<= 2,500` 字符，防二阶 Prompt 注入）。
  - `dedup.py`：拆分三字段去重键 `dedup_file`、`dedup_symbol: str | None`、`dedup_line_bucket: int`（`line_start // 10`）。
- **两档联动子预算控制器（`ScopedBudgetView`）**：
  - 配额 A（默认关闭 `FALSIFIER`）：`MAP 10%`、`HYPOTHESIZE 10%`、`INVESTIGATE 80%`（最多 8 个假设 × 单假设 `10%` = `80%`）、`FALSIFIER 0%`。
  - 配额 B（开启 `--enable-falsifier`）：`MAP 10%`、`HYPOTHESIZE 10%`、`INVESTIGATE 65%`（最多 8 个假设 × 单假设 `8%` = `64% <= 65%`）、`FALSIFIER 15%`。
  - 通过 `ScopedBudgetView` + `BudgetTracker.add_settlement_listener()` 实现Token 与 `max_llm_calls` 双维子帽；**单假设触帽仅抛局部异常并标 `DROPPED_SINGLE_CAP`，严禁置位全局 `BudgetTracker.budget_tripped`**；全局剩余不足标 `DROPPED_GLOBAL_BUDGET`。
- **Stage 2 `MAP`（扩展原 Stage 0 `RECON`）**：
  - 复用 `src/yasasa/recon/` 与 Change 9 `rule_overlay_v1` 合并链路（失败回退 `FALLBACK_BASE` + `mixed` 原型），产出仓库原型、信任边界与入口面。
  - `map_model_tier` 默认 `strong`（可覆盖 `fast`），最多 6 步。
- **Stage 3 0-Token `Signal Scorer` 与 Stage 4 `HypothesisPlanner`**：
  - `Signal Scorer`（0 Token）：按仓库原型与危险 API / 入口密度打分，同父目录默认最多占 2 个名额。
  - `HypothesisPlanner`（`strong`，1 次结构化调用，最多 2 步）：融合 `MAP` + 全部 Ch A（YASA）+ Top-20 Ch B（`deterministic_sink_fallback`）+ 信号点，输出离散档位 `planner_tier`（`critical`/`high`/`medium`），由确定性公式计算 `priority`（裁剪 `1..100`）并按 `(seed_files[0], seed_anchors[0].line_start, id)` 破平局；初始入队 `K_init <= 5`。
  - 未入围项归因写入 `unselected_signals`（`MERGED` / `LOW_RISK` / `DUPLICATE` / `BELOW_PREFILTER_CUTOFF`），`agent` 模式替代 `PRE_FILTER`，`default` 模式继续保留 `PRE_FILTER` 与 `--skip-prefilter`。
- **Stage 5 `Investigator`（复用 `loop_v3`）与冻结枚举合规**：
  - `strong` 层（`FastCodeLocator` 用 `fast`），假设驱动（非默认误报），`max_steps=10`（含至多 1 次验真失败结构化修复重审）。
  - 暴露只读工具（5）+ `FastCodeLocator` + 状态写入工具 `record_helper_note`（`summary <= 300`，限 `model_accessible_files`）与 `propose_hypothesis`（仅 `depth == 0` 可派生、子假设 `depth == 1`、严禁 `depth >= 2`、单父 `<= 2`、全局 `<= 3`、去重命中标 `DROPPED_DEDUP`）+ 终止工具 `submit_hypothesis_verdict`（严禁状态写入工具与终止工具同轮混用）。
  - **冻结枚举硬性隔离**：将 `record_helper_note` 与 `propose_hypothesis` 从冻结的 `AuditReport 1.2` `ToolName`（`investigation_trace`）与 `runtime_diagnostics.json 1.0` `Observation.tool_name` 中过滤剔除。
  - 早停：按 `priority` 降序出队，连续 3 个出队假设结案为 `DISPROVED` 且期间未派生任何新假设时早停（`--no-early-stop` 可关闭）。
- **Stage 6 0-Token `VERIFY`、可选 `FALSIFIER` 与独立 Sidecar 发布**：
  - `VERIFY` 严格 0 Token 确定性核验（复用 `verifier_v2` 脱敏视图兼容及 `[REDACTED]` 限定 `< 8` 有效字符降级阈值）。
  - 可选 `--enable-falsifier`：仅对 `CONFIRMED` 条目执行 1 次反证复核，失败保留 `NEEDS_REVIEW`。
  - 新增严格脱敏的叶模块 sidecar：`caseboard.json`（`caseboard_v1`）与 `review_queue.md`（仅含待人工复核条目与检查清单）。
  - `audit_report.json 1.2` 仅映射活跃假设，使用 `checker_id="agent_hypothesis" | "agent_pivot"`（`DROPPED_*` 保留在 `caseboard.json`）；在 `src/yasasa/report/_advisory.py` 补齐对应通道透明度声明。
  - `GatewayCache` 经 `BoundedCriticAgent._build_cache_key(..., extra_cache_parts=...)` 注入 `caseboard_digest_hash` 与 `hypothesis_hash`，`default` 模式传 `None` 保持缓存键字节级零改动。

## Out of Scope

- **不改动 6 份冻结 Schema 与 2 份基础规则包**：`artifacts/schemas/*.json`、`artifacts/rules/{python,js_ts}_mvp_cwe.json` 与 `runtime_diagnostics.json 1.0`（`extra="forbid"`）保持零改动。
- **不改动 YASA 二进制与 `SnapshotMemory`**：继续复用 Change 9 已验证的 `RuleBundle` / `rule_overlay` 合并能力与 `tools/runtime_memory.py` 读去重 LRU。
- **暂不引入 `tree-sitter`、`run_yasa_targeted` 主动工具化或 `tsconfig.json paths` 展开**：留待 Change 11+ 基于实测空命中率决定。
- **Change 10a `redaction_v4` 缺陷已于 PR #13（`3f73e88`）合入修复**：本变更基于 `3f73e88` 直接复用已修复的 `redaction_v4`、`model_access_v3` 与 `verifier_v2`（含严格脱敏视图 `fallback_redact_text`），不再重复改动安全底座。
- **不重构 `rsi/` 与 `eval/` 主流程**。
- **严格防御性静态分析边界**：不做 Exploit/Payload 生成、不动态执行目标仓、不修改目标仓、不自动向外部仓库提交 PR/Issue/公告。
