## MODIFIED Requirements

### Requirement: 通用有界多轮工具循环内核与内部轨迹解耦
系统 MUST 在 `src/yasa_agent/agent/` 提供不可变运行时 `BoundedAgentLoop[T]`（`AGENT_LOOP_VERSION = "loop_v3"`）与 `AgentTraceStep`，支持 `max_steps >= 1`、`max_readonly_calls_per_turn`（`1..16`，默认 `8`）、`MAX_RAW_TOOL_CALLS_PER_TURN = 32`、`verifier_hook` 与 Persona 无关的可选 `final_step_prompt_hint`；调用 `readonly_handler` 时捕获 `BudgetExceededError` 收口并透传 `RedactionError`；尾步（非修复轮）注入或合并提示且严禁连续 `user -> user` 与只读执行。

#### Scenario: 多轮只读取证后通过终止工具正常收敛
- **WHEN** Persona 注册只读工具与终止工具（审计侧 `submit_verdict`、进化侧 `submit_patch_proposal` 或定位子循环 `submit_locations`），模型在前 2 步合法并行调用最多 8 个只读工具并在第 3 步提交通过 Schema 与 `verifier_hook` 校验的终止载荷
- **THEN** `BoundedAgentLoop` MUST 按单轮总观察 `16_000` 字符护栏（预留最小合法 JSON 封套，绝不截断 JSON 字符串）返回脱敏类型化结果、`terminated_reason="SUBMITTED"`、`pinned_endpoint_index`、完整内部 `AgentTraceStep` 列表与计时，且默认尾步提示不引入审计专属字段要求以保持 `FastCodeLocator` 与 `BoundedEvolutionAgent` 契约纯净

#### Scenario: 子工具触发预算熔断或脱敏失败时的边界收口
- **WHEN** `readonly_handler`（如 `locate_code_context` 子循环）抛出 `BudgetExceededError`，或任一工具/出站/修复反馈步骤抛出 `RedactionError`
- **THEN** `BudgetExceededError` MUST 在循环内被捕获并立即返回 `terminated_reason="BUDGET_EXCEEDED"`（保留已有轨迹且不崩为未捕获异常）；`RedactionError` MUST 作为终止性错误向上透传，零新增请求、零缓存写入

#### Scenario: 尾步强制终止收敛与超步降级
- **WHEN** 循环进入尾步 `step == max_steps`（覆盖 `max_steps == 1`、上轮为只读工具观察、上轮为 `non_tool_hint` 文本纠错、上轮为工具型 `role="tool"` 或文本型 `role="user"` 的 Verifier 修复反馈）
- **THEN** 仅当 `max_steps > 1` 且非显式 Verifier 修复轮时注入尾步收敛提示；若 `messages[-1]["role"] == "user"` MUST 浅拷贝合并至末条 `user` 正文而绝不产生连续 `user -> user` 消息；尾步 MUST 以强制终止工具选择 `tool_choice={"type":"function","function":{"name":terminal_tool_name}}` 请求收敛（兼容合法终止 JSON 文本降级收敛），在单步与修复轮均严禁执行只读工具；若仍无法收敛则以 `terminated_reason="MAX_STEPS_EXCEEDED"` 返回而不抛出未捕获异常
