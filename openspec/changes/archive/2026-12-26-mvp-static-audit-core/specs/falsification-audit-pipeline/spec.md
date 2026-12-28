# Spec Delta

## Purpose

通过不可变确定性状态机编排单仓静态审计全流程，以“先证伪（Falsification-first）”原则执行深度误报排查，并结合确定性源码证据验真器拦截无源码依据的引用，输出供人工复核的结论与 2 分钟核对清单。

## ADDED Requirements

### Requirement: 不可变确定性状态机编排
系统 MUST 按显式、可追踪的确定性状态序列执行单仓审计：`INIT -> SCAN -> SLICE -> PRE_FILTER -> CRITIC -> VERIFY_EVIDENCE -> REPORT`，每阶段输入输出均为强类型数据结构，且任何运行时策略或模型输出均不得修改核心编排代码。

#### Scenario: 完整审计流水线正常流转
- **WHEN** 扫描完整成功、有非空结果且各阶段正常完成
- **THEN** 系统 MUST 依次完成全部状态转换并在运行追踪日志中记录每个状态的耗时与进出条数

#### Scenario: YASA 扫描产出 0 条告警时短路后续 LLM 阶段
- **WHEN** `scan_diagnostics.run_status == "COMPLETED"` 且退出码为 0、有效产物明确确认零条结果
- **THEN** 系统 MUST 直接跳过 `SLICE`、`PRE_FILTER`、`CRITIC` 与 `VERIFY_EVIDENCE` 阶段并进入 `REPORT`，确保本次运行 LLM 调用次数为 0

#### Scenario: 无有效输出或扫描失败
- **WHEN** 扫描为 `INVALID_OUTPUT`、`TIMED_OUT`、`ENGINE_ERROR` 或启动时发生 `CONFIG_ERROR`
- **THEN** 系统 MUST 保留错误状态，跳过模型调用并进入带显著警示的诊断报告，不得视为正常零告警

#### Scenario: 解析失败导致覆盖不全
- **WHEN** 有效产物伴随非空 `parse_failures`
- **THEN** 系统 MUST 将扫描和运行状态标为 `PARTIAL`，披露受影响文件，空列表只出诊断报告

### Requirement: 单条未完成与整体状态
系统 MUST 区分 `AuditVerdict.status` 与 `AuditReport.run_status`。任一条目因网关或预算未完成，或预算熔断，根状态须为 `PARTIAL`，保留已有结果和原扫描状态。

#### Scenario: 网关或结构化校验失败
- **WHEN** 某条出现 `ModelGatewayError` 或 `SCHEMA_VALIDATION_FAILED`
- **THEN** 系统 MUST 仅将该条记为 `LLM_ERROR` 并记录脱敏 `error_reason`，继续其他条目。即使其余全部完成也须报告 `PARTIAL`

#### Scenario: 请求被拒绝或未得到有效结论
- **WHEN** 预算门禁拒绝新请求，或条目已因模型错误终止
- **THEN** 系统 MUST 将预算拒绝的条目标为 `BUDGET_SKIPPED` 并附 `error_reason`，保留已有 `LLM_ERROR`。两类条目缺失的 `confidence`、`falsification_summary`、`remediation_suggestion`、`model_used` 均用 `null`，禁止用 `0.0` 或假模型名占位，未验真记 `NOT_APPLICABLE`

### Requirement: 先证伪（Falsification-first）误报研判
系统 MUST 从版本化可变资产层（`artifacts/playbooks/`）加载研判模板，在 `CRITIC` 阶段默认假设每条候选告警为误报，要求强模型依次核查 5 类反证维度：入口真实外部可控性、有效 Sanitizer/白名单校验、强类型或常量覆盖、路径不可达条件、以及框架内置安全防护；仅当反证失败且漏洞成立条件清晰时，才允许输出 `HIGH_CONFIDENCE` 结论。

#### Scenario: 存在明确净化或常量阻断的候选告警
- **WHEN** 候选污点链在到达 Sink 前经过参数化接口、严格白名单枚举或常量覆盖
- **THEN** `CRITIC` MUST 将其判定为 `FALSE_POSITIVE`，并给出指向对应净化代码的源码引用理由

#### Scenario: 无法被证伪的高危污点链
- **WHEN** 外部输入未经有效过滤直接拼接进入危险 Sink（如 `os.system`、`subprocess.run(..., shell=True)`、任意路径 `open` 或任意 URL `urlopen`）
- **THEN** `CRITIC` MUST 输出 `HIGH_CONFIDENCE` 判定，并附带结构化证据引用、最小防御性修复建议（不含攻击载荷）以及 2~4 条普通开发者可 2 分钟内判定的“是非核对清单”项

### Requirement: 确定性源码证据验真（防幻觉护栏）
系统 MUST 在 `VERIFY_EVIDENCE` 阶段使用确定性源码解析器逐条校验 `CRITIC` 输出的每一项源码证据引用（文件路径、行号范围、关键符号或代码片段）：文件须在隔离副本清单内，声明区间须为有效闭区间，仅符号或片段匹配允许 ±2 行容差，扩展窗口限于文件内。`EvidenceCitation.verified` 默认 `false`，匹配通过才置 `true`。验真只证明引用可定位，漏洞成立性仍须人工复核。

#### Scenario: 模型编造不存在的文件路径或越界行号
- **WHEN** `CRITIC` 返回的证据引用指向不存在的文件或超出文件总行数的行号
- **THEN** 验真器 MUST 判定该证据校验失败并在预算允许时触发最多 1 次带具体错误反馈的重审；若重审仍失败，MUST 将该告警强制降级为 `NEEDS_REVIEW_UNVERIFIED`，严禁以 `HIGH_CONFIDENCE` 呈现

#### Scenario: 模型引用的行号与真实源码片段不匹配
- **WHEN** `CRITIC` 声明某行调用了特定函数或变量，但真实源码对应行（含 ±2 行容差内）并不包含该标识
- **THEN** 验真器 MUST 拦截该幻觉引用并记录条目级 `hallucination_rejected=true`，`telemetry.hallucination_rejected_count` 按曾拒绝引用的告警条数累计，同条重复失败只计一次

#### Scenario: 重审修正引用或最终未通过
- **WHEN** 条目曾拒绝引用且最终验真已结束
- **THEN** 条目 `verification_status` MUST 按最终结果记录 `PASSED` 或 `FAILED`，保留历史拒绝标记及计数，未执行验真时使用 `NOT_APPLICABLE`

### Requirement: 防御性输出合规约束
系统 MUST 确保最终输出仅包含静态数据流分析、可达性前置条件、2 分钟核对清单与防御性代码修复建议，不得生成可直接投递的攻击载荷（Exploit / Payload）或自动化利用脚本。

#### Scenario: 高置信告警生成修复与核对输出
- **WHEN** 系统为 `HIGH_CONFIDENCE` 告警生成报告条目
- **THEN** 输出 MUST 包含具体安全替代写法（如参数列表调用 `subprocess.run([...], shell=False)`、`Path.resolve()` 前缀边界校验、URL Scheme 与内网 IP 校验），且不包含任何攻击型命令注入或 SSRF 利用载荷
