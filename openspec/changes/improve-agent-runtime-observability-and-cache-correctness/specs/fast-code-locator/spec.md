## MODIFIED Requirements

### Requirement: 内核真值现切回填与覆盖度透明披露
子 LLM 终止工具 `submit_locations` MUST 仅接收结构化坐标 `targets: list[LocatorTarget]`（最多 6 项）与摘要 `summary`，禁止采信子模型复述的源码或行号。不可变内核 MUST 逐条校验路径属于 `model_accessible_files`、经 `dir_fd + O_NOFOLLOW` 现读真实文件并裁剪闭区间（单段最多 40 行，最多返回 `max_snippets <= 4` 段）、以真实 `L0001:` 行号格式化并经 `redaction_v3` 脱敏返回，同时披露 `coverage`（`sub_steps_used`、`scanned_files_count`、`truncated`、`dropped_invalid_targets`）。系统 MUST 以实际尝试轮数填充 `sub_steps_used`，仅在裁剪内容时设置 `truncated=true`，并向父级独立传递终止原因、失败类别、轮数、实际发送次数、结算用量及来源、总耗时与降级标志。

#### Scenario: 子模型返回混合合法坐标与幻觉或敏感文件坐标
- **WHEN** 子模型提交的 `targets` 包含 1 条真实授权路径 `src/validators.ts:10-25`、1 条越界行号 `src/validators.ts:9000-9010` 以及 1 条敏感文件 `.env:1-5`
- **THEN** 内核 MUST 仅从沙箱现切并返回 `src/validators.ts:10-25` 的真实编号源码（经 `redaction_v3` 脱敏），丢弃其余 2 条非法坐标并在观察中报告 `dropped_invalid_targets=2`，绝不暴露 `.env` 内容或虚构行号

#### Scenario: 子循环超步、网关异常、预算熔断或脱敏失败的边界收口
- **WHEN** 子循环触发 `MAX_STEPS_EXCEEDED`/`PROTOCOL_ERROR`/`GATEWAY_ERROR`，或触发 `BUDGET_EXCEEDED`，或触发 `RedactionError`
- **THEN** 普通子循环失败 MUST 向主 Agent 返回脱敏结构化观察 `{"ok":false,"status_code":"LOCATOR_UNAVAILABLE","snippets":[],"coverage":{...}}` 且不崩溃主循环。`BUDGET_EXCEEDED` MUST 抛出 `BudgetExceededError` 由父循环立即收口为 `BUDGET_EXCEEDED`（最终 `BUDGET_SKIPPED`）。`RedactionError` MUST 全链路 Fail-Closed 穿透中止，零新增请求、零缓存、零落盘

#### Scenario: 无同域路由与已尝试失败
- **WHEN** 未找到同域 fast 端点，或子循环第 2 轮网关超时且无任何工具轨迹
- **THEN** 两者均返回 `LOCATOR_UNAVAILABLE`、空片段、`coverage.truncated=false` 和轨迹 `truncated=false`。前者未启动，`_unavailable_result()` 设 `used_fallback_or_mixed=false`，终止值为 null，失败类别 `NO_SAME_DOMAIN`，0 轮、0 请求。后者为 `GATEWAY_ERROR`、`TIMEOUT`、2 轮，计入含重试的实际结算和完整耗时。有发送时按实际路由判断回退，二者均以 `degraded=true` 阻止父会话写缓存

#### Scenario: 定位封套最终限长
- **WHEN** 摘要含引号、反斜杠或脱敏后变长的字段，且片段非空或进入空片段 `else` 分支
- **THEN** 先脱敏字段再序列化。每次缩短或改状态后复测完整 JSON，最终可解析且不超过 4,000 字符。成功裁掉摘要或片段时，封套与轨迹均记 `TRUNCATED`，`coverage.truncated=true`，仅无片段不算裁剪

#### Scenario: 子级成功、超步或预算失败
- **WHEN** 子级成功返回超 40 行的授权区间、耗尽 4 轮仅有第 1 轮工具轨迹，或已有结算后被预算拒绝
- **THEN** 第一种保留 `SUBMITTED` 与实际裁剪原因 `LINE_LIMIT`。第二种记录 `MAX_STEPS_EXCEEDED` 和 4 轮。第三种在向上抛出前保留 `BUDGET_EXCEEDED` 及已结算部分。父级不再累加子级 Token，诊断不含问题、摘要、路径或源码
