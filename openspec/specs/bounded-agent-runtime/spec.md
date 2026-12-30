# bounded-agent-runtime Specification

## Purpose

提供不可变、零特权的通用有界多轮工具调用运行时（`BoundedAgentLoop` + 内部 `AgentTraceStep`），统一封装标准 OpenAI `tools`/`tool_calls` 调度、单轮调用上限、重复调用抑制、尾步强制终止收敛、原子预算控制、Fail-Closed 脱敏与确定性 Verifier 钩子，供审计侧与进化侧复用且不破坏冻结报告契约。

## Requirements

### Requirement: 通用有界多轮工具循环内核与内部轨迹解耦
系统 MUST 在 `src/yasasa/agent/` 提供不可变运行时 `BoundedAgentLoop[T]`（`AGENT_LOOP_VERSION = "loop_v3"`）与 `AgentTraceStep`，支持 `max_steps >= 1`、`max_readonly_calls_per_turn`（`1..16`，默认 `8`）、`MAX_RAW_TOOL_CALLS_PER_TURN = 32`、`verifier_hook` 与 Persona 无关的可选 `final_step_prompt_hint`；调用 `readonly_handler` 时捕获 `BudgetExceededError` 收口并透传 `RedactionError`；尾步（非修复轮）注入或合并提示且严禁连续 `user -> user` 与只读执行。

#### Scenario: 多轮只读取证后通过终止工具正常收敛
- **WHEN** Persona 注册只读工具与终止工具（审计侧 `submit_verdict`、进化侧 `submit_patch_proposal` 或定位子循环 `submit_locations`），模型在前 2 步合法并行调用最多 8 个只读工具并在第 3 步提交通过 Schema 与 `verifier_hook` 校验的终止载荷
- **THEN** `BoundedAgentLoop` MUST 按单轮总观察 `16_000` 字符护栏（预留最小合法 JSON 封套，绝不截断 JSON 字符串）返回脱敏类型化结果、`terminated_reason="SUBMITTED"`、`pinned_endpoint_index`、完整内部 `AgentTraceStep` 列表与计时，且默认尾步提示不引入审计专属字段要求以保持 `FastCodeLocator` 与 `BoundedEvolutionAgent` 契约纯净

#### Scenario: 子工具触发预算熔断或脱敏失败时的边界收口
- **WHEN** `readonly_handler`（如 `locate_code_context` 子循环）抛出 `BudgetExceededError`，或任一工具/出站/修复反馈步骤抛出 `RedactionError`
- **THEN** `BudgetExceededError` MUST 在循环内被捕获并立即返回 `terminated_reason="BUDGET_EXCEEDED"`（保留已有轨迹且不崩为未捕获异常）；`RedactionError` MUST 作为终止性错误向上透传，零新增请求、零缓存写入

#### Scenario: 尾步强制终止收敛与超步降级
- **WHEN** 循环进入尾步 `step == max_steps`（覆盖 `max_steps == 1`、上轮为只读工具观察、上轮为 `non_tool_hint` 文本纠错、上轮为工具型 `role="tool"` 或文本型 `role="user"` 的 Verifier 修复反馈）
- **THEN** 仅当 `max_steps > 1` 且非显式 Verifier 修复轮时注入尾步收敛提示；若 `messages[-1]["role"] == "user"` MUST 浅拷贝合并至末条 `user` 正文而绝不产生连续 `user -> user` 消息；尾步 MUST 以强制终止工具选择 `tool_choice={"type":"function","function":{"name":terminal_tool_name}}` 请求收敛（兼容合法终止 JSON 文本降级收敛），在单步与修复轮均严禁执行只读工具；若仍无法收敛则以 `terminated_reason="MAX_STEPS_EXCEEDED"` 返回而不抛出未捕获异常

### Requirement: 协议校验、重复调用抑制与确定性 Verifier 修复钩子
系统 MUST 作为唯一协议与重复抑制所有者：对空调用、原始调用总数超 `32`、重复/缺失 `tool_call_id`、非法工具或参数、混用终止与只读工具、多个终止调用及尾步只读调用以 `PROTOCOL_ERROR` 中止；对合法只读批量超 `max_readonly_calls_per_turn` 的轮次 MUST 执行软拦截，执行前 `N` 条并对剩余 `tool_call_id` 回填 `BATCH_LIMIT_SKIPPED` 合法 JSON 观察（不入去重集合）。

#### Scenario: 单轮只读调用超限触发软拦截与总观察上限保合法 JSON
- **WHEN** `max_readonly_calls_per_turn=3` 且模型在单轮返回 5 个合法不重复的只读工具调用（或单轮观察即将超出 `16_000` 字符上限）
- **THEN** 内核 MUST 执行前 3 条工具调用，对第 4、5 条不执行 I/O、不写入去重集合，但精确回填合法 JSON 观察 `{"ok":false,"status_code":"BATCH_LIMIT_SKIPPED",...}` 并允许下一轮重发补查；超出 `16_000` 字符配额时对后续条目返回合法 JSON 封套 `TURN_OUTPUT_BUDGET_EXCEEDED` 而绝不截断半截 JSON

#### Scenario: 非法协议轮次、重复只读调用与非尾步 Schema 纠错
- **WHEN** 模型同轮返回超 32 条原始调用、重复 `tool_call_id` 或混用只读与终止工具；或重复调用相同参数只读工具；或在非尾步调用终止工具传入缺失必填字段的载荷
- **THEN** 非法协议轮次 MUST 以 `terminated_reason="PROTOCOL_ERROR"` 中止且不遗留悬空 `tool_call_id`；重复只读调用 MUST 记 `duplicate_suppressed=true` 返回简短复用提示；非尾步终止参数错误 MUST 返回 `INVALID_SCHEMA` 脱敏观察供模型修正

#### Scenario: 确定性 Verifier 拒绝并触发至多 1 次修复重审
- **WHEN** 终止载荷首次未通过 `verifier_hook`（如源码引文失实或补丁预检未过）
- **THEN** 循环 MUST 立刻置 `verifier_rejected_once=true`；若 `step < max_steps` 且预算未熔断则注入脱敏反馈触发至多 1 次重提；若二次仍失败或步数耗尽返回 `terminated_reason="VERIFIER_FAILED"`（保留 `last_payload`/`verifier_data`），若修复期间预算熔断返回 `terminated_reason="BUDGET_EXCEEDED"`

### Requirement: 决策轮次和终止诊断
系统 MUST 在每次进入模型调用前累计一次 `attempted_turns`，在所有正常与受控失败出口保留真实轮数、原始终止类别、历史验真拒绝和本次计时。不得从轨迹长度、最大步骤号或 HTTP 次数推断。诊断不得新增决策轮、改变尾步、修复次数或放宽协议。

#### Scenario: 有轮次但没有工具轨迹
- **WHEN** 第一轮仅返回非终止文本，第二轮网关超时且重试耗尽，工具轨迹为空
- **THEN** 记录 2 轮与 `GATEWAY_ERROR`，失败类别为超时。首轮进入网关即被预算拒绝时记录 1 轮、0 次发送及 `BUDGET_EXCEEDED`

#### Scenario: 终止原因逐项保留
- **WHEN** 合法提交、耗尽步骤、修复后仍被拒、子工具预算熔断、非法协议或网关失败
- **THEN** 分别保留 `SUBMITTED`、`MAX_STEPS_EXCEEDED`、`VERIFIER_FAILED`、`BUDGET_EXCEEDED`、`PROTOCOL_ERROR` 或 `GATEWAY_ERROR`，历史拒绝独立于上述值。`LoopProtocolError`、`VERIFIER_FAILED`、`MAX_STEPS_EXCEEDED` 出口均传 `trust_domain=active_domain`，未选域时留空。脱敏异常立即穿透，禁止作为普通失败持久化

### Requirement: 按实际执行和最终交付记录工具观察
系统 MUST 用 `time.monotonic_ns()` 和 `try/finally` 覆盖只读处理器进入至返回或异常退出的完整时间。对每个闭合的只读调用，以最终交给对话的合法 JSON 记录状态、截断原因和字符数。仍遵循每轮 16,000 字符和原始 32 次调用硬限。

#### Scenario: 执行前跳过与执行后替换
- **WHEN** 一轮同时出现批量跳过、重复抑制和执行后超剩余额度被替换的观察
- **THEN** 前两项计零执行耗时，不计读取命中。替换项保留真实执行耗时，封套与轨迹的 `ok` 均沿用原执行结果，`truncated=true`，最终状态为 `TURN_OUTPUT_BUDGET_EXCEEDED`，原因含 `TURN_LIMIT`，交付量为替换后封套字符数。每个调用仅回填一次

#### Scenario: 子工具中途退出
- **WHEN** 只读处理器执行 18 ms 后抛出预算异常，没有返回观察
- **THEN** 在构建预算终止结果前，`readonly_handler` 的 `finally` 已把这 18 ms 计入只读耗时，保留已完成轨迹，不虚构交付或重复计入子循环时间

### Requirement: `ScopedBudgetView` 两档联动配额与单帽隔离
系统 MUST 在不修改全局 `BudgetTracker.budget_tripped` 语义的前提下，通过 `ScopedBudgetView` 与 `BudgetTracker.add_settlement_listener()` 实现两档配额表：配额 A（默认关闭 `FALSIFIER`：`MAP 10%`、`HYPOTHESIZE 10%`、`INVESTIGATE 80%`、`<= 8` 假设 × 单假设 `10%`）；配额 B（开启 `--enable-falsifier`：`MAP 10%`、`HYPOTHESIZE 10%`、`INVESTIGATE 65%`、`<= 8` 假设 × 单假设 `8%`、`FALSIFIER 15%`）。`ScopedBudgetView` MUST 同步强制 Token 与 `max_llm_calls` 双维子帽；单假设触帽 MUST 仅抛局部异常并标记 `DROPPED_SINGLE_CAP`，严禁置位全局 `budget_tripped`。

#### Scenario: 单假设超帽不影响后续假设执行
- **WHEN** 配额 A 下假设 H1 用满单假设 10% Token 或其 `max_llm_calls` 子帽
- **THEN** H1 结案为 `DROPPED_SINGLE_CAP`，全局 `BudgetTracker.budget_tripped` 保持 `False`，调度器正常拉取并完成 H2

#### Scenario: 全局预算不足时优雅收尾
- **WHEN** 配额 B 下 `FALSIFIER` 预留与已结算开销使全局剩余预算不足以开启下一假设 H6
- **THEN** H6 及后续 `OPEN` 假设标记 `DROPPED_GLOBAL_BUDGET`，系统进入 `VERIFY` 与报告发布而非崩溃

### Requirement: 状态写入工具严格过滤于冻结枚举之外
`Investigator` 的状态写入工具 `record_helper_note` 与 `propose_hypothesis` MUST 严禁与终止工具 `submit_hypothesis_verdict` 同轮混用，且在写入 `runtime_diagnostics.json 1.0` `Observation.tool_name` 与映射 `audit_report.json 1.2` `ToolName`（`investigation_trace`）前 MUST 被完全过滤剔除，以保持 6 份冻结 Schema 与诊断 1.0 strict 枚举零报错。

#### Scenario: 调用状态写入工具不触发枚举校验失败
- **WHEN** `Investigator` 先调用 `record_helper_note` 和 `propose_hypothesis`，再在后续轮次调用 `read_file_lines` 与 `submit_hypothesis_verdict`
- **THEN** `runtime_diagnostics.json 1.0` 通过 strict 校验且仅记录 `read_file_lines`；`audit_report.json 1.2` `investigation_trace` 仅包含合法 `ToolName` 值

### Requirement: `GatewayCache` 通过 `extra_cache_parts` 隔离 `agent` 缓存键
`agent` 模式下调用 `BoundedCriticAgent` 缓存键构建时 MUST 通过 `extra_cache_parts` 注入 `caseboard_digest_hash` 与 `hypothesis_hash`；`default` 模式 MUST 传 `None`。

#### Scenario: 不同白板摘要不命中错误缓存
- **WHEN** 同一假设种子在两份不同的 `CaseboardDigest` 下执行调查
- **THEN** 两者生成不同的 `GatewayCache` 键，不发生跨白板缓存误命中
