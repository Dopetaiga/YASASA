## ADDED Requirements

### Requirement: 决策轮次和终止诊断
系统 MUST 在每次进入模型调用前累计一次 `attempted_turns`，在所有正常与受控失败出口保留真实轮数、原始终止类别、历史验真拒绝和本次计时。不得从轨迹长度、最大步骤号或 HTTP 次数推断。诊断不得新增决策轮、改变尾步、修复次数或放宽协议。

#### Scenario: 有轮次但没有工具轨迹
- **WHEN** 第一轮仅返回非终止文本，第二轮网关超时且重试耗尽，工具轨迹为空
- **THEN** 记录 2 轮与 `GATEWAY_ERROR`，失败类别为超时。首轮进入网关即被预算拒绝时记录 1 轮、0 次发送及 `BUDGET_EXCEEDED`

#### Scenario: 终止原因逐项保留
- **WHEN** 合法提交、耗尽步骤、修复后仍被拒、子工具预算熔断、非法协议或网关失败
- **THEN** 分别保留 `SUBMITTED`、`MAX_STEPS_EXCEEDED`、`VERIFIER_FAILED`、`BUDGET_EXCEEDED`、`PROTOCOL_ERROR` 或 `GATEWAY_ERROR`，历史拒绝独立于上述值。`LoopProtocolError`、`VERIFIER_FAILED`、`MAX_STEPS_EXCEEDED` 出口均传 `trust_domain=active_domain`，未选域时留空。脱敏异常立即穿透，禁止作为普通失败持久化

### Requirement: 按实际执行和最终交付记录工具观察
系统 MUST 用 `time.monotonic_ns()` 和 `try/finally` 覆盖只读处理器进入至返回或异常退出的完整时间。对每个闭合的只读调用，以最终交给对话的合法 JSON 记录状态、截断原因和字符数。仍遵循每轮 16,000 字符和原始 32 次调用硬限。

#### Scenario: 执行前跳过与执行后替换
- **WHEN** 一轮同时出现批量跳过、重复抑制和执行后超剩余额度被替换的观察
- **THEN** 前两项计零执行耗时，不计读取命中。替换项保留真实执行耗时，封套与轨迹的 `ok` 均沿用原执行结果，`truncated=true`，最终状态为 `TURN_OUTPUT_BUDGET_EXCEEDED`，原因含 `TURN_LIMIT`，交付量为替换后封套字符数。每个调用仅回填一次

#### Scenario: 子工具中途退出
- **WHEN** 只读处理器执行 18 ms 后抛出预算异常，没有返回观察
- **THEN** 在构建预算终止结果前，`readonly_handler` 的 `finally` 已把这 18 ms 计入只读耗时，保留已完成轨迹，不虚构交付或重复计入子循环时间
