# fast-code-locator Specification

## Purpose

在不可变内核与同一权限/预算沙箱内提供可选的分层语义定位工具 `locate_code_context`，使用 `fast` 档位有界子循环在父级同信任域约束下替主 `strong` 审计 Agent 消化跨文件检索噪音，并由内核从 `StagingFileSandbox` 现切回填真实源码与精确行号，彻底杜绝行号幻觉、跨信任域泄露、权限提升与预算逃逸。

## Requirements

### Requirement: 有界只读分层定位子循环、同信任域与硬深度隔离
系统 MUST 在 `src/yasasa/tools/fast_locator.py` 提供 `FastCodeLocator`，作为审计主 Agent 可选的第 6 项只读工具 `locate_code_context(question, seed_paths=None, max_snippets=4)`。该工具仅在 `enable_fast_locator=True`、非离线且存在 `fast` 端点时注册；子循环复用 `BoundedAgentLoop[LocatorSubmission]`、固定 `tier="fast"`、`max_steps = locator_max_steps`（`1..6`，默认 `4`），硬限定仅 5 项确定性只读工具与 `submit_locations`（硬深度 `depth=1`），并继承父级实际 `strong` 端点的规范化信任域 `(scheme, hostname, port)` 约束子级全部 `fast` 请求与回退。

#### Scenario: 未启用、离线或缺失 fast 端点时不暴露定位工具
- **WHEN** `enable_fast_locator=False`（默认），或以 `--offline` 运行，或配置中 `fast=[]`
- **THEN** 主 Agent 工具列表 MUST 仅包含 5 项确定性只读工具与 `submit_verdict`，不包含 `locate_code_context`，且不产生额外子循环调用

#### Scenario: 跨档位同信任域约束与异域阻断
- **WHEN** 父级 `strong` 命中 `http://127.0.0.1:3425/v1`（如数组下标 `1`），子级 `fast` 在下标 `0` 有同域端点而在其他下标有不同主机端点，或 `fast` 中无任何同信任域端点
- **THEN** `FastCodeLocator` MUST 仅依据规范化 `(scheme, hostname, port)` 约束子级 `fast` 首次请求与全部回退并独立维护 `fast` 档位下标，绝不复用父级 `strong` 数组下标；若 `fast` 列表无任何同信任域端点，MUST 拒绝发出 HTTP 请求并返回 `LOCATOR_UNAVAILABLE`

#### Scenario: 正常跨文件语义定位并共享单一预算与沙箱
- **WHEN** `enable_fast_locator=True` 且存在同信任域 `fast` 端点，主 Agent 调用 `locate_code_context(question="Find where request path is validated before fs.readFileSync", seed_paths=["src/routes.ts"])`
- **THEN** `FastCodeLocator` MUST 在同一 `StagingFileSandbox`、同一 `BudgetTracker` 与同一 `redaction_v3` 下执行至多 `locator_max_steps` 轮 `fast` 探索，将子循环 Token、调用次数与层级由单一网关账本真实计入主账单（不重复累加）；若子循环尝试调用 `locate_code_context` MUST 作为未授权工具拒绝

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
