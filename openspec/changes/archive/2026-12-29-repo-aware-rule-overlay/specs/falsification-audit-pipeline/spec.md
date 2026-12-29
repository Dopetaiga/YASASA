# Spec Delta

## MODIFIED Requirements

### Requirement: 不可变确定性状态机编排
系统 MUST 按显式确定性状态序列执行单仓审计：`INIT -> [RECON] -> SCAN -> SLICE -> PRE_FILTER -> CRITIC -> VERIFY_EVIDENCE -> REPORT`（`RECON` 仅在 `rule_overlay_mode="auto"` 且非 `--offline` 时执行），支持切换 `audit_mode`（`agent` 默认/`single_shot`）、`rule_overlay_mode`（`off` 默认/`auto`）与双通道模式 `sink_fallback_mode`（`timeout_only` 默认/`auto`/`always`/`off`）。每阶段输入输出为强类型结构，运行时不得修改核心代码。调用 `yasa` 子进程（含 `probe_version` 与 `run_scan`）MUST 共用最小必要环境变量白名单。

#### Scenario: 完整审计流水线正常流转
- **WHEN** 扫描完整成功、有非空结果且各阶段正常完成
- **THEN** 系统 MUST 依次完成全部状态转换并在运行追踪日志中记录每个状态的耗时与进出条数（启用 `RECON` 时含互斥 `stage_timings_ms["RECON"]`），同时在报告中记录生效的 `audit_mode`

#### Scenario: YASA 子进程最小环境变量隔离
- **WHEN** 宿主机环境变量存在 `YASASA_FAST`、`OPENAI_API_KEY` 等敏感凭据并执行 `yasa` 探测或扫描
- **THEN** `probe_version()` 与 `run_scan()` 子进程环境 MUST 均仅包含最小白名单变量（如 `PATH`、`HOME`、`USER`、`LANG`、`LC_ALL`、`TMPDIR`、`TZ`、`YASA_EP_MEM_LIMIT_DELTA_MB`），不包含任何模型凭据或未知宿主密钥变量

#### Scenario: 启用 rule_overlay auto 时 RECON 在 SCAN 前运行并回退安全
- **WHEN** `rule_overlay_mode="auto"` 且非 `--offline`，Stage 0 成功生成并验真非空 `rule_overlay_v1`（或因超时/超步/验真失败/网关错误触发 `FALLBACK_BASE`）
- **THEN** 成功时系统 MUST 将规范合并后的 `RuleBundle` 传给 `SCAN` 并在 `SLICE`/`PRE_FILTER`/`CRITIC` 沿用其 `effective_rule_bundle_hash`；非 `RedactionError` 失败时系统 MUST 优雅回退基础规则包继续进入 `SCAN`；`RedactionError` 始终穿透中止

#### Scenario: YASA 扫描产出 0 条告警时短路后续 LLM 阶段
- **WHEN** `scan_diagnostics.run_status == "COMPLETED"` 且退出码为 0、有效产物确认零条结果，且在生效 `sink_fallback_mode` 下（含默认 `"timeout_only"` 或 `"off"`，或 `"auto"` 下 Channel B 无候选）无补盲候选
- **THEN** 系统 MUST 直接跳过 `SLICE`、`PRE_FILTER`、`CRITIC` 与 `VERIFY_EVIDENCE` 阶段并进入 `REPORT`，确保下游研判阶段 LLM 调用次数为 0（`rule_overlay_mode="off"` 时整次运行为 0）

#### Scenario: 无有效输出或扫描失败
- **WHEN** 扫描为 `INVALID_OUTPUT`、`ENGINE_ERROR` 或启动时发生 `CONFIG_ERROR`，或全量 `TIMED_OUT` 且 Channel B 未产出有效候选
- **THEN** 系统 MUST 保留错误状态，跳过后续研判模型调用并进入带显著警示的诊断报告，不得视为正常零告警

#### Scenario: 解析失败导致覆盖不全
- **WHEN** 有效产物伴随非空 `parse_failures`
- **THEN** 系统 MUST 将扫描和运行状态标为 `PARTIAL`，披露受影响文件，空列表只出诊断报告

#### Scenario: 超时分片或纯库零告警伴随 Channel B 补盲
- **WHEN** 分片或全量扫描触发 `TIMED_OUT`（默认 `timeout_only`/`auto`），或纯库 0 告警启用 `auto`/`always` 并由 Channel B 补充了确定性 Sink 候选
- **THEN** 系统 MUST 将补盲候选正常送入 `SLICE -> PRE_FILTER -> CRITIC -> VERIFY_EVIDENCE`；超时补盲 MUST 保留 `timed_out=true` 并将根状态标为 `PARTIAL`，健康零告警补盲按研判完整性判定 `COMPLETED`/`PARTIAL` 且不误写超时警告
