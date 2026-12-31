# caseboard-auditor-loop Specification

## Purpose

为 `--audit-profile agent` 提供基于纯叶模块 `caseboard_v1` 的共享认知白板、0-Token 信号打分、确定性优先级假设规划、受控 Pivot 调查循环与双维子预算隔离能力，同时保持防御性静态分析边界。

## Requirements

### Requirement: 纯叶模块 `caseboard_v1` 数据契约与硬上限
系统 MUST 在 `src/yasasa/caseboard/schemas.py` 定义强类型 Pydantic v2 模型 `caseboard_v1`（全部 `extra="forbid"`），且该模块仅允许导入 stdlib、`pydantic` 与 `yasasa.security` 以满足 `tests/test_report_imports.py` 叶模块隔离不变量。契约 MUST 强制以下上限：`entry_surfaces <= 50`、`trust_boundaries <= 20`、`reviewed_helpers <= 50`、`hypotheses <= 24`（含 `DROPPED_*`）。

#### Scenario: 往返序列化与枚举/上限校验
- **WHEN** 构造包含 `repo_archetype="web_api"`、`budget_profile="quota_a"`、`entry_surfaces`、`trust_boundaries`、`reviewed_helpers`、`hypotheses`（含 `dedup_file`、`dedup_symbol`、`dedup_line_bucket`）与 `unselected_signals` 的 `CaseboardReport` 并经 JSON 序列化再反序列化
- **THEN** 往返结果与原对象相等且 `schema_version == "caseboard_v1"`；若传入未知字段、`depth=2` 或 `len(hypotheses) == 25`，校验 MUST 抛出 `ValidationError`

#### Scenario: 叶模块隔离验证
- **WHEN** 在屏蔽 `yasasa.pipeline`、`yasasa.gateway`、`yasasa.runner`、`yasasa.tools`、`yasasa.cli` 导入的隔离子进程中导入 `yasasa.caseboard.schemas`
- **THEN** 导入成功且零网络与零副作用

### Requirement: `reviewed_helpers` 有序淘汰与 `CaseboardDigest` 确定性裁剪
`CaseboardStore` MUST 在 `reviewed_helpers` 超过 50 条时按 `unknown`/`neutral`（`last_referenced_seq` 最小）→ `safe_sanitizer` → `unsafe_bypassable` 的顺序淘汰；`CaseboardDigest` MUST 严格控制在 `2,500` 字符以内，以不可信边界标签包裹，并按固定优先级填充：① `repo_archetype` 与 `trust_boundaries`；② 同目录/直接导入且 `unsafe_bypassable` 的 helper；③ 其余 `unsafe_bypassable` / `safe_sanitizer`；④ 已结案假设一行摘要。

#### Scenario: 超限 helper 淘汰保留高危结论
- **WHEN** 白板已有 50 条 helper（含 `neutral`、`safe_sanitizer` 与 `unsafe_bypassable`）后再写入 1 条新 helper
- **THEN** 被淘汰的是 `last_referenced_seq` 最小的 `neutral` 条目，`unsafe_bypassable` 结论被保留

#### Scenario: Digest 超长截断保持确定性与注入隔离
- **WHEN** 50 条长摘要 helper 与 24 条已结案假设同时存在并渲染 `CaseboardDigest`
- **THEN** 输出长度 `<= 2,500` 字符、包裹在 `<caseboard_digest untrusted="true">` 标签内、优先包含当前目录 `unsafe_bypassable` helper，且两次相同状态渲染结果逐字节一致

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

### Requirement: 0-Token `Signal Scorer` 选种与目录限流
`Signal Scorer` MUST 以 0 Token 根据 `repo_archetype` 与危险 API / 入口密度打分输出候选信号点，且同一父目录最多占 2 个名额以防止单目录垄断配额。

#### Scenario: 单目录信号点最多保留 2 个
- **WHEN** 某目录包含 8 个高密度入口或危险 API 文件
- **THEN** `Signal Scorer` 在该父目录下最多保留得分最高的 2 个信号点，其余名额留给其他目录

### Requirement: `HypothesisPlanner` 确定性优先级与 `unselected_signals` 归因
`HypothesisPlanner`（`strong`，最多 2 步）MUST 融合 `MAP` + 全部 Ch A（YASA）+ Top-20 Ch B（`deterministic_sink_fallback`）+ 信号点，输出离散 `planner_tier`（`critical`/`high`/`medium`），初始入队 `K_init <= 5` 并为 `yasa`/`sink_radar` 保留最多 2 个保底名额。`priority` MUST 按 `tier_base + origin_weight + signal_bonus - same_dir_penalty` 计算并裁剪至 `1..100`，平局键为 `(seed_files[0], seed_anchors[0].line_start, id)`；未入围项 MUST 归因写入 `unselected_signals`。

#### Scenario: Planner 选满启发式时确定性保留仪器线索
- **WHEN** 候选池存在 `yasa` 或 `sink_radar` 线索，但 LLM 选择不足 `min(2, available_instrumented_count)` 条且选满 5 条 `agent_map` 假设
- **THEN** 编排器确定性提升最高分未入选的 `yasa`/`sink_radar` 线索替换优先级最低的 `agent_map` 项，并将被替换项以 `BELOW_PREFILTER_CUTOFF` 记入 `unselected_signals`

#### Scenario: Planner 失败优雅退化
- **WHEN** `HypothesisPlanner` 调用超时、返回非法 JSON 或触发阶段预算上限
- **THEN** 编排器退化为按 Ch A 与 `Signal Scorer` 确定性密度选取 Top-5 入队，不中断整轮审计

#### Scenario: 确定性优先级与未入围归因完整
- **WHEN** 输入 2 条 YASA Ch A 告警与 25 条 Ch B 告警，Planner 入围 5 条（含合并项）
- **THEN** 2 条 Ch A 与前 20 条 Ch B 中未入围项分别记录 `MERGED`/`LOW_RISK`/`DUPLICATE`，第 21–25 条 Ch B 批量记录 `BELOW_PREFILTER_CUTOFF`，且同分假设严格按 `(seed_files[0], seed_anchors[0].line_start, id)` 排序

### Requirement: 连续 `DISPROVED` 早停门禁
调度器 MUST 按 `priority` 降序出队 `OPEN` 假设；当连续 3 个出队假设结案为 `DISPROVED` 且期间未派生任何新假设时，默认立即早停并记录 `early_stopped=True` 与 `early_stop_reason`，同时将所有剩余未调查的 `OPEN` 假设收敛标记为 `DROPPED_EARLY_STOP` 并写入脱敏 `drop_reason`（传入 `--no-early-stop` 时关闭该早停规则）。`DROPPED_EARLY_STOP` MUST 不触发审计总状态 `PARTIAL`（仅 `DROPPED_GLOBAL_BUDGET` 等预算/超时熔断触发 `PARTIAL`）。若该连续 3 条 `DISPROVED` 全部来自 `agent_map` 启发式且队列中仍存在 `OPEN` 的 `yasa`/`sink_radar` 线索，则 MUST 抑制早停直至仪器线索被调查或队列不再保留 `OPEN` 仪器线索。

#### Scenario: 连续 3 个证伪触发早停
- **WHEN** 未设置 `--no-early-stop`，依次出队的 3 个假设均结案为 `DISPROVED` 且未调用成功 `propose_hypothesis`，队列尚余 2 个 `OPEN` 假设
- **THEN** 调度器停止拉取剩余假设，记录 `early_stopped=True`，并将该 2 个剩余假设更新为 `status="DROPPED_EARLY_STOP"` 且 `drop_reason` 非空（经脱敏），`AuditReport.run_status` 在无扫描超时与全局预算熔断时保持 `COMPLETED`

#### Scenario: 派生新假设重置连续证伪计数
- **WHEN** 连续 2 个假设结案为 `DISPROVED`，第 3 个假设结案为 `DISPROVED` 但期间成功派生 1 个新假设
- **THEN** 早停不触发，调度器继续按 `priority` 调度剩余队列（含新派生假设）

### Requirement: `record_helper_note` 权限与长度边界
`record_helper_note` MUST 仅允许引用 `model_accessible_files` 中的文件、`line_start <= line_end`、`summary` 长度 `<= 300` 字符，且写入前与落盘前双端经 `redaction_v4` 脱敏。`RedactionError` MUST 穿透中止，不得吞入普通工具错误。

#### Scenario: 越界文件或超长摘要被拒绝
- **WHEN** 调查器调用 `record_helper_note` 引用 `.env` 或提供 301 字符的 `summary`
- **THEN** 调用被拒绝并返回策略/参数错误，白板 `reviewed_helpers` 保持不变

### Requirement: 纯叶模块 `caseboard_v1` 直接扩展 `DROPPED_EARLY_STOP`
系统 MUST 在 `src/yasasa/caseboard/schemas.py` 保持 `CASEBOARD_SCHEMA_VERSION = "caseboard_v1"` 与纯叶模块隔离（仅导入 stdlib、`pydantic` 与 `yasasa.security`），直接向 `HypothesisStatus` 新增 `"DROPPED_EARLY_STOP"`，不引入多版本兼容层。

#### Scenario: `caseboard_v1` 含 `DROPPED_EARLY_STOP` 往返序列化
- **WHEN** 构造 `schema_version="caseboard_v1"` 且包含一条 `status="DROPPED_EARLY_STOP"`、`drop_reason="Stopped after 3 consecutive DISPROVED hypotheses"` 假设的 `CaseboardReport` 并经 `serialize_caseboard()` 往返
- **THEN** 往返结果与原对象完全一致，`schema_version == "caseboard_v1"`，且叶模块隔离测试（屏蔽 `yasasa.pipeline`/`gateway`/`runner`/`tools`/`cli`）通过

#### Scenario: `review_queue.md` 与 CLI 摘要诚实统计早停丢弃项
- **WHEN** `caseboard_v1` 报告包含 `early_stopped=True` 及 2 条 `DROPPED_EARLY_STOP` 假设
- **THEN** `review_queue.md` 正文 MUST 不将 `DROPPED_EARLY_STOP` 列为待复核条目，页眉 MUST 显式输出 `Dropped (Early Stop): 2`；`AuditReport 1.2` 映射继续排除全部 `DROPPED_*` 状态
