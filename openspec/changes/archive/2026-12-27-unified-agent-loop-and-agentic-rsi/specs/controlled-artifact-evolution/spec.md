# Spec Delta

## ADDED Requirements

### Requirement: 进化侧 Train-Only 有界补丁提议 Agent
系统 MUST 在 `src/yasa_agent/rsi/agent_patcher.py` 基于共享 `BoundedAgentLoop` 提供进化侧有界 Agent（`proposer_mode: "agent" | "deterministic"`，`evolve_agent_max_steps: 1..20`）。其 `TrainOnlyEvolutionSandbox` MUST 复核锁定 manifest、校验 Train/Holdout 无源重叠、首次导出即按 `model_accessible_files` + `via_symlink` 过滤至不透明临时目录并经 `ExitStack` 清理。终止工具 `submit_patch_proposal` 采用最小结构化操作补丁，由不可变内核合成 `new_content` 与 `unified_diff` 并执行预检。

#### Scenario: 进化 Agent 通过最小结构化补丁推断非零参数位并支持双语规则
- **WHEN** Train 失败样本（Python 或 JS/TS）调用多参数危险函数 `run_task(ctx, user_cmd)`（危险参数位于 `args: [1]`），运行 `proposer_mode="agent"`
- **THEN** 进化 Agent MUST 仅从 Train 授权沙箱与内存 `ArtifactsSnapshot` 只读核查签名与规则，提交最小 `RuleJsonPatchOp(operation="add_sink", args=[1], ...)`，由内核合成 `new_content` 与 `unified_diff` 并经 `rsi/gatekeeper.py` `/tmp` 副本通过预检与双组门禁，不触发 2,048 Token 截断且不误删既有规则项

#### Scenario: 来源授权闭环物理隔离 Holdout 并拦截越权或含凭据补丁
- **WHEN** manifest 存在 Train/Holdout 源重叠或 Holdout 样本混入，或进化 Agent 试图读取 Holdout/`.env`/仓内软链/`src/`，或提议修改 `src/`、删去防御红线或含凭据的补丁
- **THEN** `HoldoutLeakageError` MUST 立即记 `CONFIG_ERROR` 中止且禁止回退；沙箱对敏感/越界路径返回 `DENIED_POLICY`；越权或含凭据补丁 MUST 被 Verifier 钩子直接记 `REJECTED_PRECHECK` 拒绝（禁止静默遮罩后当作合法补丁或自动回退）且 `ExitStack` 保证 `/tmp` 零残留

#### Scenario: 离线、未配置强模型与普通未收敛时的状态闭合
- **WHEN** 运行 `--offline`、`proposer_mode="deterministic"` 或未配置 `strong` 端点；或 Agent 遇到普通 `MAX_STEPS_EXCEEDED`/`PROTOCOL_ERROR`/`GATEWAY_ERROR`；或触发 `BUDGET_EXCEEDED`/`RedactionError`
- **THEN** 离线/确定性/无强模型直接走确定性提议器；普通未收敛允许至多 1 次确定性回退并记录脱敏原因；`BUDGET_EXCEEDED` 立刻记 `PARTIAL` + `BUDGET_EXHAUSTED` 停轮，`RedactionError` 立刻记 `ABORTED_ERROR` 中止，两类严禁自动回退
