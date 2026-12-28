# Spec Delta

## MODIFIED Requirements

### Requirement: 不可变确定性状态机编排
系统 MUST 按显式确定性状态序列执行单仓审计：`INIT -> SCAN -> SLICE -> PRE_FILTER -> CRITIC -> VERIFY_EVIDENCE -> REPORT`，支持切换 `audit_mode`（`agent` 默认/`single_shot`）与双通道模式 `sink_fallback_mode`（`timeout_only` 默认/`auto`/`always`/`off`）。每阶段输入输出为强类型结构，运行时不得修改核心代码。调用 `yasa` 子进程（含 `probe_version` 与 `run_scan`）MUST 共用最小必要环境变量白名单。

#### Scenario: 完整审计流水线正常流转
- **WHEN** 扫描完整成功、有非空结果且各阶段正常完成
- **THEN** 系统 MUST 依次完成全部状态转换并在运行追踪日志中记录每个状态的耗时与进出条数，同时在报告中记录生效的 `audit_mode`

#### Scenario: YASA 子进程最小环境变量隔离
- **WHEN** 宿主机环境变量存在 `YASA_AGENT_FAST`、`OPENAI_API_KEY` 等敏感凭据并执行 `yasa` 探测或扫描
- **THEN** `probe_version()` 与 `run_scan()` 子进程环境 MUST 均仅包含最小白名单变量（如 `PATH`、`HOME`、`USER`、`LANG`、`LC_ALL`、`TMPDIR`、`TZ`、`YASA_EP_MEM_LIMIT_DELTA_MB`），不包含任何模型凭据或未知宿主密钥变量

#### Scenario: YASA 扫描产出 0 条告警时短路后续 LLM 阶段
- **WHEN** `scan_diagnostics.run_status == "COMPLETED"` 且退出码为 0、有效产物确认零条结果，且在生效 `sink_fallback_mode` 下（含默认 `"timeout_only"` 或 `"off"`，或 `"auto"` 下 Channel B 无候选）无补盲候选
- **THEN** 系统 MUST 直接跳过 `SLICE`、`PRE_FILTER`、`CRITIC` 与 `VERIFY_EVIDENCE` 阶段并进入 `REPORT`，确保本次运行 LLM 调用次数为 0

#### Scenario: 无有效输出或扫描失败
- **WHEN** 扫描为 `INVALID_OUTPUT`、`ENGINE_ERROR` 或启动时发生 `CONFIG_ERROR`，或全量 `TIMED_OUT` 且 Channel B 未产出有效候选
- **THEN** 系统 MUST 保留错误状态，跳过模型调用并进入带显著警示的诊断报告，不得视为正常零告警

#### Scenario: 解析失败导致覆盖不全
- **WHEN** 有效产物伴随非空 `parse_failures`
- **THEN** 系统 MUST 将扫描和运行状态标为 `PARTIAL`，披露受影响文件，空列表只出诊断报告

#### Scenario: 超时分片或纯库零告警伴随 Channel B 补盲
- **WHEN** 分片或全量扫描触发 `TIMED_OUT`（默认 `timeout_only`/`auto`），或纯库 0 告警启用 `auto`/`always` 并由 Channel B 补充了确定性 Sink 候选
- **THEN** 系统 MUST 将补盲候选正常送入 `SLICE -> PRE_FILTER -> CRITIC -> VERIFY_EVIDENCE`；超时补盲 MUST 保留 `timed_out=true` 并将根状态标为 `PARTIAL`，健康零告警补盲按研判完整性判定 `COMPLETED`/`PARTIAL` 且不误写超时警告

### Requirement: 先证伪（Falsification-first）误报研判
系统 MUST 从 `artifacts/playbooks/critic_v1.md` 加载研判模板，默认假设候选告警为误报，要求强模型核查 5 类反证维度；仅当反证失败且成立条件清晰时输出 `HIGH_CONFIDENCE`。在 `audit_mode="agent"` 下，`BoundedCriticAgent` MUST 委托共享不可变 `BoundedAgentLoop` 驱动并显式映射至冻结 `ToolTraceStep`，在硬步数上限（`critic_max_steps`，默认 5）内调度多语言只读工具（含修复后的 JS/TS `find_references`）并仅在主端点无混合模型且验真通过时写入会话缓存。

#### Scenario: 存在明确净化或常量阻断的候选告警
- **WHEN** 候选污点链在到达 Sink 前经过参数化接口、严格白名单枚举或常量覆盖（含经由只读工具查出的跨文件白名单/校验函数）
- **THEN** `CRITIC` MUST 将其判定为 `FALSE_POSITIVE`，并给出指向对应净化代码的源码引用理由

#### Scenario: 无法被证伪的高危污点链
- **WHEN** 外部输入未经有效过滤直接拼接进入危险 Sink（如 `os.system`、`subprocess.run(..., shell=True)`、任意路径 `open`、任意 URL `urlopen` 或经由只读工具查实的自定义封装 Sink）
- **THEN** `CRITIC` MUST 输出 `HIGH_CONFIDENCE` 判定，并附带结构化证据引用、最小防御性修复建议（不含攻击载荷）以及 2~4 条普通开发者可 2 分钟内判定的“是非核对清单”项

#### Scenario: Agent 模式通过只读工具查实跨文件自定义 Sink 封装
- **WHEN** 初始切片仅包含 `from custom_runtime import shell_exec_tool` 调用而未展开定义，模型通过 `BoundedAgentLoop` 调用 `read_symbol_definition` 查实已授权的 `custom_runtime.py` 内部直接执行 `os.system(cmd)` 后调用 `submit_verdict`
- **THEN** `CRITIC` MUST 在不超过 `critic_max_steps` 决策轮内完成取证并输出 `HIGH_CONFIDENCE`，在 `AuditVerdict.investigation_trace` 仅记录结构化脱敏元数据而不包含源码正文片段或被拒越界路径

#### Scenario: Channel B 兜底候选经多语言反向追查与硬验真定性
- **WHEN** Channel B 产出 `checker_id="deterministic_sink_fallback"` 候选仅锚定 `packages/host/src/exec.ts` 的 Sink 调用点，模型通过修复后的 JS/TS `find_references` / `read_symbol_definition` 向上追溯调用链并提交 `submit_verdict`
- **THEN** `CRITIC` MUST 按反向追查引导完成有界取证并强制通过 `EvidenceVerifier` 硬验真；高置信已验真且无历史幻觉拒绝条目开启 `--emit-advisories` 时可导出带 `deterministic sink localization + bounded reverse-trace verification` 通道声明的草稿

#### Scenario: 达到硬步数上限、预算拒绝或协议错误
- **WHEN** 模型进入尾步仍未调用 `submit_verdict`，或步数耗尽、验真再次失败、预算拒绝、网关或协议错误
- **THEN** 尾步 MUST 强制指定 `submit_verdict`（兼容合法 JSON 文本收敛）；固定映射 `MAX_STEPS_EXCEEDED`/`VERIFIER_FAILED` → `NEEDS_REVIEW_UNVERIFIED`、`BUDGET_EXCEEDED` → `BUDGET_SKIPPED`、`PROTOCOL_ERROR`/`GATEWAY_ERROR` → `LLM_ERROR`，严禁死循环或放行 `HIGH_CONFIDENCE`
