# falsification-audit-pipeline Specification (Delta)

## MODIFIED Requirements

### Requirement: 确定性源码证据验真（防幻觉护栏）
系统 MUST 在 `VERIFY_EVIDENCE` 使用 `dir_fd + O_NOFOLLOW + 262_144` 安全读（`VERIFIER_VERSION = "verifier_v2"`）校验 `model_accessible_files` 白名单内引用（±2 行容差，`EvidenceCitation.verified` 默认 `false`），按 `status` 执行轻量防占位拦截。验真器 MUST 优先匹配原始窗口，未命中且发生脱敏变化时在 `Redactor.text()` 脱敏窗口重试；仅在引文含 `[REDACTED]` 且剥离后有效字符 `< 8` 时判为空洞证据（`hollow_redacted=True`）降级 `NEEDS_REVIEW_UNVERIFIED`。失败信息 MUST 脱敏引用文本且 `RedactionError` 穿透中止。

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

#### Scenario: 脱敏视图兼容多行与单行引用
- **WHEN** 源文件含 `db_password = "supersecretvalue"` 且模型依据工具输出引用 `db_password = "[REDACTED]"`（或跨越该行的多行引文）
- **THEN** 验真器在原始窗口未命中后自动对窗口应用 `Redactor.text()` 重试并成功匹配；因剥离 `[REDACTED]` 后剩余有效字符 `dbpassword` 共 10 个（`>= 8`），MUST 判定 `passed=True`、`hollow_redacted=False`

#### Scenario: 含 [REDACTED] 且剥离后不足 8 个有效字符强制降级
- **WHEN** 模型引用 `secret = "[REDACTED]"`（剥离 `[REDACTED]` 后仅剩 `secret` 共 6 个有效字符）或纯 `"[REDACTED]"`
- **THEN** 验真器 MUST 返回 `passed=False`、`hollow_redacted=True`、`hallucination_rejected=False`（不误计为幻觉），失败理由明确说明脱敏后证据空洞，流水线降级为 `NEEDS_REVIEW_UNVERIFIED`

#### Scenario: 合法未脱敏短代码行不被误杀
- **WHEN** 模型引用未脱敏真实代码 `return`、`x = y` 或 `auth()`
- **THEN** 验真器在原始窗口命中且引文不含 `[REDACTED]`，MUST 判定 `passed=True`、`hollow_redacted=False`

#### Scenario: 失败反馈不泄漏未脱敏原文且 RedactionError 穿透中止
- **WHEN** 验真失败的引用文本包含模拟凭据，或 `redact_text` 抛出 `RedactionError`
- **THEN** 失败原因中的引用文本 MUST 经脱敏；`RedactionError` MUST 立即穿透中止不得被吞并
