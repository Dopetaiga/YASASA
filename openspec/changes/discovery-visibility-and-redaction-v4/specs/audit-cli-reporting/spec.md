# audit-cli-reporting Specification (Delta)

## ADDED Requirements

### Requirement: 内存可见性观测指标不破坏诊断 1.0 契约
系统 MUST 在保持 `runtime_diagnostics.json 1.0`（`extra="forbid"`）与 6 份冻结报告 Schema 逐字节零改动的前提下，通过内存只读 `VisibilityMetrics` 统计 Change 10a 可见性与脱敏指标：`staging_excluded_source_files`、`tool_empty_result_counts`、`redacted_lines_count` 与 `redacted_files_count`，并挂载于 `AuditPipeline.last_visibility_metrics` 供调用方与诊断汇总使用。

#### Scenario: 保持 runtime_diagnostics.json 1.0 严格契约不变
- **WHEN** 启用 `--runtime-diagnostics` 运行审计并通过 `read_runtime_diagnostics()` 读取产出文件
- **THEN** 文件仍为严格 `schema_version="1.0"` 且不含任何新增键；`pipeline.last_visibility_metrics` 准确反映被排除源码数、只读工具空结果计数与脱敏行/文件计数
