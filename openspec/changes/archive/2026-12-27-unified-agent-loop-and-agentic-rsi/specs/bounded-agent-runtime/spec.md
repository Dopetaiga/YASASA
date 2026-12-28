# Spec Delta

## Purpose

提供不可变、零特权的通用有界多轮工具调用运行时（`BoundedAgentLoop` + 内部 `AgentTraceStep`），统一封装标准 OpenAI `tools`/`tool_calls` 调度、单轮调用上限、重复调用抑制、尾步强制终止收敛、原子预算控制、Fail-Closed 脱敏与确定性 Verifier 钩子，供审计侧与进化侧复用且不破坏冻结报告契约。

## ADDED Requirements

### Requirement: 通用有界多轮工具循环内核与内部轨迹解耦
系统 MUST 在 `src/yasa_agent/agent/` 提供不可变通用运行时 `BoundedAgentLoop[T]` 与独立内部轨迹类型 `AgentTraceStep`（`tool_name: str`，不修改冻结的 `ToolTraceStep`），按注入的 `readonly_tool_names`、`terminal_tool_name`、`max_steps >= 1`、`verifier_hook` 及共享 `TieredModelGateway` 执行有界多轮对话。`AgentLoopOutcome[T]` MUST 返回 `payload`、`last_payload`、`terminated_reason`、`trace`、`verifier_rejected_once`、`verifier_data`、`verifier_failures`、`pinned_endpoint_index`、`model_used`、`mixed_model`、`usage`、`llm_ms`、`verifier_ms` 与 `error_reason`。

#### Scenario: 多轮只读取证后通过终止工具正常收敛
- **WHEN** Persona 注册只读工具与终止工具（审计侧 `submit_verdict` 或进化侧 `submit_patch_proposal`），模型在前 2 步调用只读工具并在第 3 步提交通过 Schema 与 `verifier_hook` 校验的终止载荷
- **THEN** `BoundedAgentLoop` MUST 返回脱敏后的类型化结果、`terminated_reason="SUBMITTED"`、`pinned_endpoint_index`、完整内部 `AgentTraceStep` 列表及计时，且审计 Persona 显式映射为冻结 `ToolTraceStep` 保持 `audit_report_v1.1.schema.json` 零变化

#### Scenario: 尾步强制终止收敛与超步降级
- **WHEN** 循环进入尾步 `step == max_steps`
- **THEN** 尾步 MUST 默认以强制终止工具选择 `tool_choice={"type":"function","function":{"name":terminal_tool_name}}` 请求收敛（兼容无 `tool_calls` 但返回合法终止 JSON 文本的降级收敛），并严禁在尾步执行任何只读工具；若仍无法收敛则以 `terminated_reason="MAX_STEPS_EXCEEDED"` 返回而不抛出未捕获异常

### Requirement: 协议校验、重复调用抑制与确定性 Verifier 修复钩子
系统 MUST 按当轮有效工具集合统一执行每轮最多 3 个只读工具调用、唯一 `tool_call_id`、禁止同轮混用终止工具与只读工具的协议校验，并抑制同会话相同 `(tool_name, canonical_args)` 的重复只读调用。非尾步调用终止工具若参数 Schema 非法，返回结构化 `INVALID_SCHEMA` 观察允许剩余步数内修正；终止载荷首次未通过 `verifier_hook` 时置 `verifier_rejected_once=true`，并在剩余步数与预算允许时触发至多 1 次修复重审。

#### Scenario: 非法协议轮次、重复只读调用与非尾步 Schema 纠错
- **WHEN** 模型同轮返回 4 个工具调用、重复 `tool_call_id` 或混用只读与终止工具；或重复调用相同参数只读工具；或在非尾步调用终止工具传入缺失必填字段的载荷
- **THEN** 非法协议轮次 MUST 以 `terminated_reason="PROTOCOL_ERROR"` 中止且不遗留悬空 `tool_call_id`；重复只读调用 MUST 记 `duplicate_suppressed=true` 返回简短复用提示；非尾步终止参数错误 MUST 返回 `INVALID_SCHEMA` 脱敏观察供模型修正

#### Scenario: 确定性 Verifier 拒绝并触发至多 1 次修复重审
- **WHEN** 终止载荷首次未通过 `verifier_hook`（如源码引文失实或补丁预检未过）
- **THEN** 循环 MUST 立刻置 `verifier_rejected_once=true`；若 `step < max_steps` 且预算未熔断则注入脱敏反馈触发至多 1 次重提；若二次仍失败或步数耗尽返回 `terminated_reason="VERIFIER_FAILED"`（保留 `last_payload`/`verifier_data`），若修复期间预算熔断返回 `terminated_reason="BUDGET_EXCEEDED"`
