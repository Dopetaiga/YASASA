# Spec Delta

## MODIFIED Requirements

### Requirement: 不可变确定性状态机编排
系统 MUST 按显式、可追踪的确定性状态序列执行单仓审计：`INIT -> SCAN -> SLICE -> PRE_FILTER -> CRITIC -> VERIFY_EVIDENCE -> REPORT`，支持显式切换 `audit_mode`（`agent` 默认，或 `single_shot` 用于消融对比）。每阶段输入输出均为强类型数据结构，任何运行时策略或模型输出均不得修改核心编排代码。调用本地 `yasa` 原生子进程（含版本探测 `probe_version` 与正式扫描 `run_scan`）时 MUST 共用最小必要环境变量白名单，隔离宿主机模型凭据环境变量。

#### Scenario: 完整审计流水线正常流转
- **WHEN** 扫描完整成功、有非空结果且各阶段正常完成
- **THEN** 系统 MUST 依次完成全部状态转换并在运行追踪日志中记录每个状态的耗时与进出条数，同时在报告中记录生效的 `audit_mode`

#### Scenario: YASA 子进程最小环境变量隔离
- **WHEN** 宿主机环境变量存在 `YASA_AGENT_FAST`、`OPENAI_API_KEY` 等敏感凭据并执行 `yasa` 探测或扫描
- **THEN** `probe_version()` 与 `run_scan()` 子进程环境 MUST 均仅包含最小白名单变量（如 `PATH`、`HOME`、`USER`、`LANG`、`LC_ALL`、`TMPDIR`、`TZ`、`YASA_EP_MEM_LIMIT_DELTA_MB`），不包含任何模型凭据或未知宿主密钥变量

#### Scenario: YASA 扫描产出 0 条告警时短路后续 LLM 阶段
- **WHEN** `scan_diagnostics.run_status == "COMPLETED"` 且退出码为 0、有效产物明确确认零条结果
- **THEN** 系统 MUST 直接跳过 `SLICE`、`PRE_FILTER`、`CRITIC` 与 `VERIFY_EVIDENCE` 阶段并进入 `REPORT`，确保本次运行 LLM 调用次数为 0

#### Scenario: 无有效输出或扫描失败
- **WHEN** 扫描为 `INVALID_OUTPUT`、`TIMED_OUT`、`ENGINE_ERROR` 或启动时发生 `CONFIG_ERROR`
- **THEN** 系统 MUST 保留错误状态，跳过模型调用并进入带显著警示的诊断报告，不得视为正常零告警

#### Scenario: 解析失败导致覆盖不全
- **WHEN** 有效产物伴随非空 `parse_failures`
- **THEN** 系统 MUST 将扫描和运行状态标为 `PARTIAL`，披露受影响文件，空列表只出诊断报告

### Requirement: 先证伪（Falsification-first）误报研判
系统 MUST 从 `artifacts/playbooks/critic_v1.md` 加载研判模板，默认假设候选告警为误报，要求强模型核查 5 类反证维度；仅当反证失败且成立条件清晰时输出 `HIGH_CONFIDENCE`。在 `audit_mode="agent"` 下，系统以受权脱敏 `ContextSlice` 与遮罩后的 `finding.hops` 为起点，在共享硬步数上限（`critic_max_steps`，默认 5）内调度只读取证工具并由内核裁决权限，`investigation_trace` 仅保留结构化脱敏元数据。

#### Scenario: 存在明确净化或常量阻断的候选告警
- **WHEN** 候选污点链在到达 Sink 前经过参数化接口、严格白名单枚举或常量覆盖（含经由只读工具查出的跨文件白名单/校验函数）
- **THEN** `CRITIC` MUST 将其判定为 `FALSE_POSITIVE`，并给出指向对应净化代码的源码引用理由

#### Scenario: 无法被证伪的高危污点链
- **WHEN** 外部输入未经有效过滤直接拼接进入危险 Sink（如 `os.system`、`subprocess.run(..., shell=True)`、任意路径 `open`、任意 URL `urlopen` 或经由只读工具查实的自定义封装 Sink）
- **THEN** `CRITIC` MUST 输出 `HIGH_CONFIDENCE` 判定，并附带结构化证据引用、最小防御性修复建议（不含攻击载荷）以及 2~4 条普通开发者可 2 分钟内判定的“是非核对清单”项

#### Scenario: Agent 模式通过只读工具查实跨文件自定义 Sink 封装
- **WHEN** 初始切片仅包含 `from custom_runtime import shell_exec_tool` 调用而未展开定义，模型调用 `read_symbol_definition` 查实已授权的 `custom_runtime.py` 内部直接执行 `os.system(cmd)` 后调用 `submit_verdict`
- **THEN** `CRITIC` MUST 在不超过 `critic_max_steps` 决策轮内完成取证并输出 `HIGH_CONFIDENCE`，在 `AuditVerdict.investigation_trace` 仅记录结构化脱敏元数据而不包含源码正文片段或被拒越界路径

#### Scenario: 达到硬步数上限、预算拒绝或协议错误
- **WHEN** 模型在倒数第二步仍未调用 `submit_verdict`，或步数耗尽仍未产出合法结论，或中途触发预算拒绝/网关协议错误
- **THEN** 尾步 MUST 强制仅开放 `submit_verdict` 收敛（若模型未调工具但返回合法 `CriticResponse` JSON 文本亦允许收敛校验）；超步未收敛 MUST 降级为 `NEEDS_REVIEW_UNVERIFIED` 并保留脱敏元数据轨迹；预算拒绝记 `BUDGET_SKIPPED`，网关/协议错误记 `LLM_ERROR`，严禁死循环或放行 `HIGH_CONFIDENCE`

### Requirement: 确定性源码证据验真（防幻觉护栏）
系统 MUST 在 `VERIFY_EVIDENCE` 阶段使用确定性源码解析器（复用与只读工具相同的 `dir_fd + O_NOFOLLOW + fstat + 262_144` 安全读）逐条校验 `CRITIC` 输出的每一项源码证据引用（文件路径、行号范围、关键符号或代码片段）：文件须在当前会话的 `model_accessible_files` 授权白名单内（含 Agent 通过只读工具新查到的同仓授权 `.py` 文件），声明区间须为有效闭区间，仅符号或片段匹配允许 ±2 行容差，扩展窗口限于文件内。`EvidenceCitation.verified` 默认 `false`，匹配通过才置 `true`。验真只证明引用可定位，漏洞成立性仍须人工复核。

#### Scenario: 验真通过 Agent 工具新发现的同仓授权文件引用
- **WHEN** Agent 通过 `read_symbol_definition` 查到 `model_accessible_files` 中的 `custom_runtime.py` 第 4 行并写入 `evidence`
- **THEN** 验真器 MUST 通过安全读对照 staging 副本中的 `custom_runtime.py` 核验行号与代码片段，匹配后置 `verified=true`；若引用了未授权敏感文件（如 `.env` 或仓内符号链接来源文件）则 MUST 拒绝该引用

#### Scenario: 模型编造不存在的文件路径或越界行号
- **WHEN** `CRITIC` 返回的证据引用指向不存在的文件或超出文件总行数的行号
- **THEN** 验真器 MUST 判定该证据校验失败并在剩余步数与预算均允许时触发最多 1 次带具体脱敏反馈的重审；若重审仍失败或步数/预算不足，MUST 将该告警强制降级为 `NEEDS_REVIEW_UNVERIFIED`，严禁以 `HIGH_CONFIDENCE` 呈现

#### Scenario: 模型引用的行号与真实源码片段不匹配
- **WHEN** `CRITIC` 声明某行调用了特定函数或变量，但真实源码对应行（含 ±2 行容差内）并不包含该标识
- **THEN** 验真器 MUST 拦截该幻觉引用并记录条目级 `hallucination_rejected=true`，`telemetry.hallucination_rejected_count` 按曾拒绝引用的告警条数累计，同条重复失败只计一次

#### Scenario: 重审修正引用或最终未通过
- **WHEN** 条目曾拒绝引用且最终验真已结束
- **THEN** 条目 `verification_status` MUST 按最终结果记录 `PASSED` 或 `FAILED`，保留历史拒绝标记及计数，未执行验真时使用 `NOT_APPLICABLE`
