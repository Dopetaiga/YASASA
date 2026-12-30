# falsification-audit-pipeline Specification (Delta)

## ADDED Requirements

### Requirement: 二元 `--audit-profile` 分流与发布默认不变
`AuditPipeline` MUST 仅接受 `default` 与 `agent` 两种 profile，且 `default` 保持发布默认地位。在 `default` 模式下，`PRE_FILTER`、`--skip-prefilter`、单告警 Critic 流水线与 `GatewayCache` 键 MUST 保持与既有行为逐字节一致。

#### Scenario: 默认模式行为与缓存键零漂移
- **WHEN** 未指定 `--audit-profile` 或显式指定 `--audit-profile default` 运行审计
- **THEN** 不执行 `MAP`/`HYPOTHESIZE`/`Investigator`/`FALSIFIER`，不生成 `caseboard.json` 或 `review_queue.md`，且 `extra_cache_parts` 为 `None` 使缓存键与改动前逐字节一致

#### Scenario: 拒绝废弃或未知 profile 命名
- **WHEN** 配置或 CLI 传入 `--audit-profile hunt`
- **THEN** 校验以 `CONFIG_ERROR`（非零退出码）失败，不启动扫描

### Requirement: `agent` 模式下 Stage 6 严格 0-Token `VERIFY` 与可选 `FALSIFIER`
在 `agent` 模式下，`VERIFY` 阶段 MUST 严格为 0 Token 确定性证据核验（复用 `verifier_v2` 脱敏视图与 `[REDACTED]` 限定 `< 8` 有效字符降级阈值）；验真失败后的至多 1 次结构化修复重审归属 `INVESTIGATE` 阶段并计入单假设 10 步与子预算上限。启用 `--enable-falsifier` 时，系统 MUST 仅对 `CONFIRMED` 条目各执行 1 次反证复核，失败或超时保留为 `NEEDS_REVIEW`。

#### Scenario: `VERIFY` 零模型调用与脱敏空洞降级
- **WHEN** `Investigator` 提交 `CONFIRMED` 结论但仅引用经 `redaction_v4` 脱敏后剩余有效字符 `< 8` 的 `[REDACTED]` 行
- **THEN** `VERIFY` 在 0 Token 下将其降级为 `NEEDS_REVIEW` 且不触发额外模型调用

#### Scenario: `FALSIFIER` 仅复核 `CONFIRMED` 条目
- **WHEN** 开启 `--enable-falsifier` 且有 2 条 `CONFIRMED`、3 条 `NEEDS_REVIEW`、2 条 `DISPROVED`
- **THEN** `FALSIFIER` 最多仅发起 2 次调用（每条 `CONFIRMED` 1 次）；若第 2 次调用超时，该条目保留为 `NEEDS_REVIEW` 而不中止整轮发布
