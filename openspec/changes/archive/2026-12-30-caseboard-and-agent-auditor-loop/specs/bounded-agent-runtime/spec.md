# bounded-agent-runtime Specification (Delta)

## ADDED Requirements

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
