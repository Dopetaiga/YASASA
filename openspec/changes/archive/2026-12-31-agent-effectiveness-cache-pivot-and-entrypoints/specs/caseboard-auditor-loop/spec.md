## ADDED Requirements

### Requirement: 纯叶模块 `caseboard_v1` 直接扩展 `DROPPED_EARLY_STOP`
系统 MUST 在 `src/yasasa/caseboard/schemas.py` 保持 `CASEBOARD_SCHEMA_VERSION = "caseboard_v1"` 与纯叶模块隔离（仅导入 stdlib、`pydantic` 与 `yasasa.security`），直接向 `HypothesisStatus` 新增 `"DROPPED_EARLY_STOP"`，不引入多版本兼容层。

#### Scenario: `caseboard_v1` 含 `DROPPED_EARLY_STOP` 往返序列化
- **WHEN** 构造 `schema_version="caseboard_v1"` 且包含一条 `status="DROPPED_EARLY_STOP"`、`drop_reason="Stopped after 3 consecutive DISPROVED hypotheses"` 假设的 `CaseboardReport` 并经 `serialize_caseboard()` 往返
- **THEN** 往返结果与原对象完全一致，`schema_version == "caseboard_v1"`，且叶模块隔离测试（屏蔽 `yasasa.pipeline`/`gateway`/`runner`/`tools`/`cli`）通过

#### Scenario: `review_queue.md` 与 CLI 摘要诚实统计早停丢弃项
- **WHEN** `caseboard_v1` 报告包含 `early_stopped=True` 及 2 条 `DROPPED_EARLY_STOP` 假设
- **THEN** `review_queue.md` 正文 MUST 不将 `DROPPED_EARLY_STOP` 列为待复核条目，页眉 MUST 显式输出 `Dropped (Early Stop): 2`；`AuditReport 1.2` 映射继续排除全部 `DROPPED_*` 状态

## MODIFIED Requirements

### Requirement: 拆分三字段去重键与受控 Pivot 派生守卫
`dedup.py` MUST 使用拆分字段 `dedup_file`、`dedup_symbol: str | None` 与 `dedup_line_bucket: int`（`line_start // 10`）执行假设去重。`propose_hypothesis` MUST 强制：① 仅 `depth == 0` 的父假设允许派生（子假设 `depth == 1`，严禁 `depth >= 2`）；② 单父最多派生 2 个；③ 全局最多派生 3 个；④ 命中重复时标 `DROPPED_DEDUP` 而非覆盖已有活跃假设。调查器 MUST 仅在 `depth == 0` 且父级与全局剩余派生配额均 `> 0` 时暴露 `propose_hypothesis` 工具，并向 Prompt 注入脱敏的剩余配额与最多 8 条当前 `OPEN`/`IN_PROGRESS` 兄弟锚点摘要及防御性多类别触发说明（含非混用与 `step < max_steps` 提醒）。

#### Scenario: 重复假设被拒并标记 `DROPPED_DEDUP`
- **WHEN** 已有 `auth.py` 桶 `12`（第 120–129 行）、`vuln_class="CWE-918"` 的活跃假设，调查器再次对 `auth.py:125` 且 `target_symbol=None` 提出同类假设
- **THEN** 新请求被判定重复并记入 `DROPPED_DEDUP`，不占用活跃 `OPEN` 队列或全局 3 个派生名额

#### Scenario: 禁止二级派生与超额派生
- **WHEN** 当前假设为 `depth == 1`、单父已派生 2 个或全局已派生 3 个时启动 `HypothesisInvestigator`；或调用 `store.propose_hypothesis()` 直接尝试越限派生
- **THEN** 调查器下发的 `tools_all` 与 `active_readonly_tools` MUST 不包含 `propose_hypothesis` 且 Prompt 不注入派生配额段；底层 `store.propose_hypothesis()` 仍强制拒绝越限调用并返回明确错误码（`MAX_DEPTH_EXCEEDED`/`PARENT_PIVOT_LIMIT`/`GLOBAL_PIVOT_LIMIT`）

#### Scenario: 可派生假设可见剩余配额与兄弟 `OPEN` 队列摘要
- **WHEN** 一个 `depth == 0` 假设在单父剩余 1、全局剩余 2 且队列另有 10 条 `OPEN`/`IN_PROGRESS` 兄弟假设时启动调查
- **THEN** 调查器下发的 Prompt MUST 包含脱敏的 `parent_remaining=1`、`global_remaining=2`、`depth=0`、以及按优先级排序截取的最多 8 条兄弟锚点摘要（且不含未脱敏凭据或未中和尖括号标签），并包含 `step < max_steps` 与不与 `submit_hypothesis_verdict` 同轮混用的提示

### Requirement: 连续 `DISPROVED` 早停门禁
调度器 MUST 按 `priority` 降序出队 `OPEN` 假设；当连续 3 个出队假设结案为 `DISPROVED` 且期间未派生任何新假设时，默认立即早停并记录 `early_stopped=True` 与 `early_stop_reason`，同时将所有剩余未调查的 `OPEN` 假设收敛标记为 `DROPPED_EARLY_STOP` 并写入脱敏 `drop_reason`（传入 `--no-early-stop` 时关闭该早停规则）。`DROPPED_EARLY_STOP` MUST 不触发审计总状态 `PARTIAL`（仅 `DROPPED_GLOBAL_BUDGET` 等预算/超时熔断触发 `PARTIAL`）。若该连续 3 条 `DISPROVED` 全部来自 `agent_map` 启发式且队列中仍存在 `OPEN` 的 `yasa`/`sink_radar` 线索，则 MUST 抑制早停直至仪器线索被调查或队列不再保留 `OPEN` 仪器线索。

#### Scenario: 连续 3 个证伪触发早停
- **WHEN** 未设置 `--no-early-stop`，依次出队的 3 个假设均结案为 `DISPROVED` 且未调用成功 `propose_hypothesis`，队列尚余 2 个 `OPEN` 假设
- **THEN** 调度器停止拉取剩余假设，记录 `early_stopped=True`，并将该 2 个剩余假设更新为 `status="DROPPED_EARLY_STOP"` 且 `drop_reason` 非空（经脱敏），`AuditReport.run_status` 在无扫描超时与全局预算熔断时保持 `COMPLETED`

#### Scenario: 派生新假设重置连续证伪计数
- **WHEN** 连续 2 个假设结案为 `DISPROVED`，第 3 个假设结案为 `DISPROVED` 但期间成功派生 1 个新假设
- **THEN** 早停不触发，调度器继续按 `priority` 调度剩余队列（含新派生假设）
