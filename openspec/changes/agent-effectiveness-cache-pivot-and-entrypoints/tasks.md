# Tasks

> **验收分层说明**：
> - **第 1–5 组与第 6 组（离线必过门禁）**：零外网、零真实 LLM Key，使用 `.venv/bin/pytest` 与 `.venv/bin/ruff` 在本地 Linux/WSL2 离线执行，PR 合入前必须全绿。
> - **第 7 组（在线实验 / 晋升门禁）**：依赖本地 OpenAI-Compatible 模型网关与独立浅克隆的公开仓库 `pre-patch` 快照（仅防御性静态盲测，零修改、零动态执行），默认作为晋升 `--audit-profile` 前的必验实验；未通过前保持 `--audit-profile default` 为发布默认。

## 1. 诚实早停语义与 `caseboard_v1` 扩展（离线）

- [x] 1.1 在 `src/yasasa/caseboard/schemas.py` 与 `src/yasasa/caseboard/__init__.py` 直接将 `"DROPPED_EARLY_STOP"` 加入 `HypothesisStatus`（保持 `CASEBOARD_SCHEMA_VERSION = "caseboard_v1"`，不新增 `CaseboardReportV1` 或双版本兼容解析器）；同步更新 `tests/test_caseboard_schemas.py` 与 `tests/test_report_imports.py` 并运行 `.venv/bin/pytest -q tests/test_caseboard_schemas.py tests/test_report_imports.py` 通过。
- [x] 1.2 在 `src/yasasa/caseboard/store.py` 与 `src/yasasa/caseboard/digest.py` 新增 `mark_remaining_early_stop_dropped(reason)`、将 `"DROPPED_EARLY_STOP"` 纳入 `_DROPPED_STATUSES` 与 `_CONCLUDED_STATUSES`；在 `src/yasasa/pipeline/agent_orchestrator.py` 早停分支紧接 `store.mark_early_stopped()` 后收敛剩余 `OPEN` 假设（确认 `state_machine.py:690` 不将 `DROPPED_EARLY_STOP` 判为 `PARTIAL`）；补充 `tests/test_caseboard_store.py` 与 `tests/test_investigator_loop.py` 断言并运行 `.venv/bin/pytest -q tests/test_caseboard_store.py tests/test_investigator_loop.py` 通过。
- [x] 1.3 更新 `src/yasasa/report/_caseboard.py` 在 `review_queue.md` 页眉显示 `Dropped (Early Stop): N`（正文仍仅列 `CONFIRMED` / `NEEDS_REVIEW`），更新 `src/yasasa/cli.py` `Caseboard:` 摘要行输出 `dropped_early_stop=... | pivots=...`，补充 `tests/test_caseboard_reporting.py` 并运行 `.venv/bin/pytest -q tests/test_caseboard_reporting.py` 通过。

## 2. 受控 opt-in `rule_overlay_include_entrypoints`（离线）

- [x] 2.1 在 `src/yasasa/config.py` 新增 `rule_overlay_include_entrypoints: StrictBool = False` 并加入 `_STRICT_BOOL_KEYS`（确认 `src/yasasa/eval/config.py` 自动继承校验）；在 `src/yasasa/cli.py` 新增三态选项 `--overlay-entrypoints / --no-overlay-entrypoints`（默认 `None` 不覆盖 YAML/环境变量）；补充配置优先级与 `doctor --config` 混合 YAML 非法布尔拒绝测试并运行 `.venv/bin/pytest -q tests/test_config_cli.py` 通过。
- [x] 2.2 在 `src/yasasa/pipeline/state_machine.py` 的 `MAP` 与 `RECON` 两处 `merge_rule_overlay()` 调用透传 `include_entrypoints=self.settings.rule_overlay_include_entrypoints`；在 `src/yasasa/recon/map_agent.py` 与 `src/yasasa/recon/agent.py` 接受可选 `include_entrypoints: bool = False`（仅在 `True` 时附加简洁入口提示并在 `RULE_RECON` 缓存键追加 `{"include_entrypoints": True}`，为 `False` 时保持默认缓存键与合并哈希逐字节一致）；补充 `tests/test_recon_merge.py` 与 `tests/test_runner_overlay_override.py` 覆盖关闭/开启与缓存隔离并运行 `.venv/bin/pytest -q tests/test_recon_merge.py tests/test_runner_overlay_override.py` 通过。

## 3. `HypothesisInvestigator` SQLite `GatewayCache` 回放接线（离线）

- [x] 3.1 在 `src/yasasa/pipeline/investigator.py` 修复 `build_hypothesis_cache_key()` 漏传 `max_output_tokens` 的缺陷，升级 `playbook_hash` 至 `agent_investigator_v2`、`CacheContext.schema_version` 至 `"hypothesis_cache_v1"`，并支持可选 `include_entrypoints: bool = False`（仅 `True` 时写入 `extra_cache_parts`）；新增 `CachedHypothesisSession` 严格模型，并在 `HypothesisInvestigationResult` 新增 `cache_hit: bool = False`。运行 `.venv/bin/pytest -q tests/test_investigator_loop.py` 验证键隔离与默认兼容。
- [x] 3.2 在 `HypothesisInvestigator.investigate()` 接线 `gateway.cache.get(..., stage="CRITIC")`（命中后执行 0-Token `EvidenceVerifier` + `check_verdict_substance()` 复验，严禁回放旧 `record_helper_note` / `propose_hypothesis` 至实时 `CaseboardStore`；复验失败调 `cache.exclude("CRITIC")` 并降级 `NEEDS_REVIEW`）与写回路径（追踪 `loc_res.degraded or loc_res.used_fallback_or_mixed`，排除 `DROPPED_*` / 非 `SUBMITTED` / Fallback / 混合模型 / `pivots_spawned > 0` 并仅发 `EXCLUDED`）；修正 `_finish()` 与 `agent_orchestrator.py` 的 `cache_hit` 透传。补充完整冷/暖回放、复验失败降级、禁写守卫与 `cache_events` 断言（验证 `runtime_diagnostics.json 1.0` 零修改），运行 `.venv/bin/pytest -q tests/test_investigator_loop.py` 通过。

## 4. 受控 `Pivot` 可见性与条件工具暴露（离线）

- [x] 4.1 在 `src/yasasa/pipeline/investigator.py` 根据 `hypothesis.depth == 0`、`parent_remaining > 0` 与 `global_remaining > 0` 条件暴露 `propose_hypothesis`（不可派生时同时从 `tools_all` 与 `active_readonly_tools` 省略），并在可派生时注入脱敏受限的 `<= 900` 字符配额与最多 8 条 `OPEN`/`IN_PROGRESS` 兄弟锚点摘要；扩展防御性触发场景（路径遍历、参数注入、`unsafe_bypassable` 共享 helper、同模块未入队高危兄弟入口）及反刷屏与 `step < max_steps` / 非混用提示，保持 `depth <= 1`、单父 `<= 2`、全局 `<= 3` 硬上限不变。
- [x] 4.2 补充单元测试覆盖：`depth == 1` 与配额归零隐藏工具、兄弟队列摘要脱敏与尖括号中和及 8 条截断、底层 `store.propose_hypothesis()` 越限拒绝码、`propose_hypothesis` 触发早停计数重置且父会话因 `pivots_spawned > 0` 不写入缓存；运行 `.venv/bin/pytest -q tests/test_investigator_loop.py tests/test_caseboard_store.py` 通过。

## 5. 轻量降低 `read_symbol_definition` 截断率（离线）

- [x] 5.1 在 `src/yasasa/tools/code_tools.py` 为 `read_symbol_definition` 增加可选参数 `mode: "auto" | "outline" | "body"`（默认 `"auto"`），实现 `Class.method` 限定名优先匹配、超大 Python `ClassDef`（`> 40` 行或 `> 1_800` 字符）默认返回签名与最多 25 项方法行号大纲（`view_mode="outline"`）、每项定义附带 `original_end_line` / `total_lines` / `next_start_line` / `truncation_hint`，并修复命中满 3 项时误附 `RESOURCE_LIMIT`；保持 `262_144` B、`4_000` 字符、`120` 行、`MAX_AST_DEPTH=64`、`MAX_AST_NODES=10_000` 不变。
- [x] 5.2 在 `src/yasasa/tools/sandbox.py` 将 `TOOL_IMPL_VERSION` 升级至 `"tools_v4"`（防止与旧 `tools_v3` 缓存串键），同步更新 `tests/test_change6_e2e_offline.py:118` 与 `AGENTS.md` 当前版本标识（`tools_v4`、`agent_investigator_v2`、`hypothesis_cache_v1`）；补充单测覆盖超大类 `outline`、显式 `mode="body"` 续读提示、`Class.method` 精确匹配、非法 `mode` 拒绝与 4,000 字符封套一致性，运行 `.venv/bin/pytest -q tests/test_readonly_tools.py tests/test_change6_e2e_offline.py` 通过。

## 6. 离线总集成门禁（必过）

- [x] 6.1 运行全量离线确定性验证并核对冻结契约未改动：`.venv/bin/ruff check src tests && .venv/bin/ruff format --check src tests && .venv/bin/pytest -q --ignore-glob='tests/*_wsl_integration.py'`（若 WSL2 YASA 二进制可用，另跑 `.venv/bin/pytest -q tests/test_change6_e2e_offline.py tests/test_change6_wsl_integration.py`），并确认 `git diff -- artifacts/schemas artifacts/rules src/yasasa/runtime_diagnostics.py src/yasasa/agent/loop.py` 为空、`pgrep -a yasa` 为空。

## 7. 扩样锁定 `pre-patch` 阳性对照在线实验（可选实验 / 晋升门禁）

- [ ] 7.1 锁定 6–8 个 Python + JS/TS 公开漏洞仓库的 `pre-patch` SHA（含既有 `starlette`、`gitpython`、`simple_git`，`unclecode/crawl4ai` 的 `deploy/docker` 子目录，以及 2–4 个独立 Web/CLI 样本），仅作临时目录只读浅克隆且不向 CLI/Prompt 注入 CVE/函数名/diff。
- [ ] 7.2 在 `crawl4ai/deploy/docker` 上运行 `--audit-profile agent --rule-overlay auto` 的 `--no-overlay-entrypoints` vs `--overlay-entrypoints` A/B 对照，核查 `mcp_bridge.py:75` 的 `entrypoints_count`、`skipped_entrypoints_count`、YASA Channel A 命中及 `runtime_diagnostics.json` 合规性。
- [ ] 7.3 对全部 6–8 仓执行冷跑 + 暖跑（独立临时 `cache_path`），汇总总体命中率、直接锚点命中率、`pivots` 数量与有效性、暖跑缓存节省率、`valid_verifiable_leads_per_100k_tokens`、`read_symbol_definition` 截断率与空命中率；核验全部产出满足脱敏零泄漏与 `pgrep -a yasa` 为空，并形成对照报告（仅在满足 `design.md` 全部晋升门禁后才另案讨论切换 `--audit-profile` 默认值）。

## Workflow follow-up

- 在离线门禁（第 6 组）全绿且代码审阅通过后，由用户决定是否归档本变更或继续执行第 7 组在线扩样实验。
- 归档前运行 `openspec validate "agent-effectiveness-cache-pivot-and-entrypoints" --strict --json` 确认 `0 errors, 0 warnings`。
