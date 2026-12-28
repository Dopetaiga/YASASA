## MODIFIED Requirements

### Requirement: 先证伪（Falsification-first）误报研判
系统 MUST 从 `artifacts/playbooks/critic_v1.md` 加载研判模板，默认假设候选告警为误报，要求强模型核查 5 类反证维度；仅当反证失败且成立条件清晰时输出 `HIGH_CONFIDENCE`。在 `audit_mode="agent"` 下，`BoundedCriticAgent` MUST 委托共享不可变 `BoundedAgentLoop` 驱动并显式映射至冻结 `ToolTraceStep`，在硬步数上限（`critic_max_steps`，默认 `8`，支持 CLI/环境变量/YAML 显式覆盖）内调度多语言只读工具；`agent` 与 `single_shot` 两种 Critic 模式 MUST 均在业务验真（引用 + 轻量防占位）全部通过后方可持久化会话/结构化缓存（保留 `PRE_FILTER` 独立语义），且 6 份既有冻结报告 Schema（`AuditReport 1.0/1.1/1.2`、`EvalReport 1.0/1.1`、`EvolutionRunReport 1.0`）保持字节零改动。

#### Scenario: 存在明确净化或常量阻断的候选告警
- **WHEN** 候选污点链在到达 Sink 前经过参数化接口、严格白名单枚举或常量覆盖（含经由只读工具查出的跨文件白名单/校验函数）
- **THEN** `CRITIC` MUST 将其判定为 `FALSE_POSITIVE`，并给出指向对应净化代码的源码引用理由

#### Scenario: 无法被证伪的高危污点链
- **WHEN** 外部输入未经有效过滤直接拼接进入危险 Sink（如 `os.system`、`subprocess.run(..., shell=True)`、任意路径 `open`、任意 URL `urlopen` 或经由只读工具查实的自定义封装 Sink）
- **THEN** `CRITIC` MUST 输出 `HIGH_CONFIDENCE` 判定，并附带结构化证据引用、最小防御性修复建议（不含攻击载荷）以及 2~4 条普通开发者可 2 分钟内判定的“是非核对清单”项

#### Scenario: Agent 模式通过只读工具查实跨文件自定义 Sink 封装
- **WHEN** 初始切片仅包含 `from custom_runtime import shell_exec_tool` 调用而未展开定义，模型通过 `BoundedAgentLoop` 调用 `read_symbol_definition` 查实已授权的 `custom_runtime.py` 内部直接执行 `os.system(cmd)` 后调用 `submit_verdict`
- **THEN** `CRITIC` MUST 在不超过 `critic_max_steps`（默认 `8`）决策轮内完成取证并输出 `HIGH_CONFIDENCE`，在 `AuditVerdict.investigation_trace` 仅记录结构化脱敏元数据而不包含源码正文片段或被拒越界路径

#### Scenario: Channel B 兜底候选经多语言反向追查与硬验真定性
- **WHEN** Channel B 产出 `checker_id="deterministic_sink_fallback"` 候选仅锚定 `packages/host/src/exec.ts` 的 Sink 调用点，模型通过修复后的 JS/TS `find_references` / `read_symbol_definition` 向上追溯调用链并提交 `submit_verdict`
- **THEN** `CRITIC` MUST 按反向追查引导完成有界取证并强制通过 `EvidenceVerifier` 硬验真；高置信已验真且无历史引用幻觉拒绝条目开启 `--emit-advisories` 时可导出带 `deterministic sink localization + bounded reverse-trace verification` 通道声明的草稿

#### Scenario: 达到硬步数上限、预算拒绝或协议错误
- **WHEN** 模型进入尾步仍未调用 `submit_verdict`，或步数耗尽、验真再次失败、预算拒绝、网关或协议错误
- **THEN** 尾步 MUST 依 `BoundedAgentLoop` 尾步契约（`max_steps > 1` 且非修复轮时注入或合并审计专属防占位提示）强制指定 `submit_verdict`（兼容合法 JSON 文本收敛）；固定映射 `MAX_STEPS_EXCEEDED`/`VERIFIER_FAILED` → `NEEDS_REVIEW_UNVERIFIED`、`BUDGET_EXCEEDED` → `BUDGET_SKIPPED`、`PROTOCOL_ERROR`/`GATEWAY_ERROR` → `LLM_ERROR`，严禁死循环或放行 `HIGH_CONFIDENCE`

### Requirement: 确定性源码证据验真（防幻觉护栏）
系统 MUST 在 `VERIFY_EVIDENCE` 使用 `dir_fd + O_NOFOLLOW + 262_144` 安全读（`VERIFIER_VERSION = "verifier_v2"`）校验 `model_accessible_files` 白名单内引用（±2 行容差，`EvidenceCitation.verified` 默认 `false`，验真仅证明引用可定位、漏洞成立性仍须人工复核）；并在 `agent` 与 `single_shot` 双模式（及缓存复验）按 `status` 执行轻量防占位拦截（不污染 `hallucination_rejected`，`RedactionError` 全链路 Fail-Closed）。

#### Scenario: 验真通过 Agent 工具新发现的同仓授权文件引用
- **WHEN** Agent 通过 `read_symbol_definition` 查到 `model_accessible_files` 中的 `custom_runtime.py` 第 4 行并写入 `evidence`，且摘要与修复建议均不含占位词（含 `FALSE_POSITIVE` 合法简短说明或 `"N/A"` 修复栏、或含 `"parameterized SQL placeholders (?)"` 的防御建议）
- **THEN** 验真器 MUST 通过安全读对照 staging 副本中的 `custom_runtime.py` 核验行号与代码片段，匹配后置 `verified=true` 并放行；若引用了未授权敏感文件（如 `.env` 或仓内符号链接来源文件）则 MUST 拒绝该引用

#### Scenario: 双模式拦截字面占位词且不污染源码幻觉计数与缓存
- **WHEN** `agent` 或 `single_shot` 模式下的 Critic 提交了 `"placeholder"`、`"placeholder summary"`、`"TBD"`、纯标点 `"......"`，或在非 `FALSE_POSITIVE` 状态下将 `remediation_suggestion` 填为 `"N/A"`/`"none"`
- **THEN** 验真守卫 MUST 拒绝该提交（状态码 `STUB_SUMMARY_REJECTED`）且不写入磁盘缓存；若剩余步数与预算允许则使用摘要专属提示触发最多 1 次修复重审，修复后引用全部合法时 `hallucination_rejected` 保持 `false`；若尾步或二次重审仍为占位词，MUST 将 `verification_status` 置为 `"FAILED"`、强制降级为 `NEEDS_REVIEW_UNVERIFIED`、禁止写入磁盘缓存并拒绝导出披露草稿

#### Scenario: 模型编造不存在的文件路径或越界行号
- **WHEN** `CRITIC` 返回的证据引用指向不存在的文件或超出文件总行数的行号
- **THEN** 验真器 MUST 判定该证据校验失败并在剩余步数与预算均允许时触发最多 1 次带具体脱敏反馈的重审；若重审仍失败或步数/预算不足，MUST 将该告警强制降级为 `NEEDS_REVIEW_UNVERIFIED`，严禁以 `HIGH_CONFIDENCE` 呈现

#### Scenario: 模型引用的行号与真实源码片段不匹配
- **WHEN** `CRITIC` 声明某行调用了特定函数或变量，但真实源码对应行（含 ±2 行容差内）并不包含该标识
- **THEN** 验真器 MUST 拦截该幻觉引用并记录条目级 `hallucination_rejected=true`，`telemetry.hallucination_rejected_count` 按曾拒绝引用的告警条数累计，同条重复失败只计一次

#### Scenario: 重审修正引用或最终未通过
- **WHEN** 条目曾拒绝引用且最终验真已结束
- **THEN** 条目 `verification_status` MUST 按最终结果记录 `PASSED` 或 `FAILED`，保留历史引用拒绝标记及计数，未执行验真时使用 `NOT_APPLICABLE`
