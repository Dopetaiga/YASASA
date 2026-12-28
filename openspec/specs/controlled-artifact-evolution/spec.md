# controlled-artifact-evolution Specification

## Purpose

在隔离的临时候选副本中评估规则与研判模板的单文件变更，按 Train 提升和 Holdout 零退化决定是否允许提交。区分候选被丢弃、演练通过、真实提交与不可继续的提交错误。

## Requirements

### Requirement: 仅允许指定资产子目录的单文件补丁
系统 MUST 在预检和提交前按补丁类型验证路径。仅允许解析后直接位于 `artifacts/rules/` 的 `*.json` 或 `artifacts/playbooks/` 的 `*.md`，拒绝绝对路径、越界、错配、链接、非普通文件及检查后变更。

#### Scenario: 预检拒绝越界与链接
- **WHEN** 目标在 `src/`、`tests/`、`openspec/`、配置文件、嵌套目录或另一资产子目录，含 `..`，或任一祖先、目标本身是符号链接，或目标是目录、设备或 FIFO
- **THEN** 路径守卫抛出 `ImmutableCoreViolationError`，预检记 `REJECTED_PRECHECK`，禁止跟随链接或写入原目录

#### Scenario: 普通文件与受控新建
- **WHEN** 规则 JSON 或模板 Markdown 的直接父目录与对应的可信解析目录一致
- **THEN** 只放行快照中的普通文件，或快照明确记为不存在、父目录已验证、提交时仍不存在的受控新文件，禁止多文件补丁

### Requirement: 临时物理副本与原资产零写入
每轮 MUST 将当前 `artifacts/rules/` 与 `artifacts/playbooks/` 物理复制到独立系统临时目录，仅在副本应用候选、预检和执行 Train + Holdout 评测。禁止硬链接共享、原地试写和写后恢复。原资产目录禁止存放缓存、日志或账本，仅正式提交阶段允许同目录暂存。

#### Scenario: 演练通过全部门禁
- **WHEN** `--dry-run` 产生合法候选且两组评测通过
- **THEN** 记录 `ACCEPTED` 的模拟判定、候选指标和 Diff，`committed=false`，原资产和实际生效基线不变，正常演练结束记 `DRY_RUN_COMPLETE`

#### Scenario: 非提交路径及评测崩溃
- **WHEN** 演练、`REJECTED_PRECHECK`、`ROLLED_BACK`、`NO_CANDIDATE`、预算阻断或评测途中崩溃
- **THEN** 本轮对原始 `artifacts/` 全程零写入，内容、目录成员、inode、mtime、权限均不变，任何时刻都不暴露未确认内容。可捕获异常清理副本，不撤销先前已成功提交的轮次

### Requirement: 候选预检与无候选结果
系统 MUST 在副本执行格式、完整性和防御性约束校验。无候选与预检失败均不得执行候选回归或捏造候选指标。

#### Scenario: 无法加载或违反模板约束
- **WHEN** `load_rule_bundle()` 拒绝非法 JSON、空 `checkerIds` 或合并结构，或 `load_playbooks()` 发现空模板、非法编码，或模板移除先证伪、引用验真与防御性约束
- **THEN** 记 `REJECTED_PRECHECK` 和原因，`train_metrics` 与 `holdout_metrics` 均为 `null`，不消耗候选评测预算

#### Scenario: 已无可处理的 Train 失败
- **WHEN** Train 无可修复项或仅余引擎线索
- **THEN** 记 `NO_CANDIDATE` 和 `CONVERGED`，`candidate_patch` 与两组候选指标为 `null`

### Requirement: 门禁与停止条件
系统 MUST 以当前生效基线为参照，仅当 Train F1 严格提升、Holdout F1 不降且 Post-Patch FP 不增、两组错误数均未增、无预算跳过或严重异常时判定 `ACCEPTED`。正常未达标记 `ROLLED_BACK`，仅丢弃副本。

#### Scenario: Holdout 退化
- **WHEN** Train F1 从 0.60 升至 0.80，但 Holdout 的 Post-Patch FP 从 0 增至 1 或 F1 下降
- **THEN** 记 `ROLLED_BACK` 和 `holdout_regression`，保留候选两组实测指标和 Diff，下一轮仍以之前生效的资产为准

#### Scenario: 预算熔断与轮次终点
- **WHEN** 共享预算在候选评测时熔断，或正常执行到 `max_rounds`
- **THEN** 熔断时不提交，保留已经测得的结果，未测部分为空，记 `PARTIAL` 与 `BUDGET_EXHAUSTED`。正常非演练达到轮次上限记 `MAX_ROUNDS_REACHED`

### Requirement: 单写者提交与失败中止
仅 `not dry_run` 且门禁为 `ACCEPTED` 时，系统 MUST 在单写者前提下复核快照、同目录暂存并用 `os.replace` 替换单文件，随后复验。任何冲突、提交失败或提交后校验失败均以不可继续的 `ABORTED_ERROR` 终止，不承诺跨文件或多目录崩溃原子性。

#### Scenario: 成功提交
- **WHEN** 祖先与目标身份、类型、解析边界和原文件字节 SHA-256 仍匹配本轮快照，或受控新建条件仍成立
- **THEN** 仅替换通过评测的目标，读回 SHA-256 与候选一致后才标记 `committed=true`，更新生效基线和哈希链

#### Scenario: 外部修改或写入失败
- **WHEN** 复检发现路径被换为链接、哈希变化或新建目标已出现，或暂存、替换、读回、提交后哈希验证失败
- **THEN** 发现冲突即停止覆盖，运行状态和停止原因均为 `ABORTED_ERROR`，禁止启动下一轮或标记 `ROLLED_BACK`
- **AND** 保留脱敏的阶段、路径、预期与实测哈希、替换是否发生、异常及清理结果。替换后无法确认的状态明确标未知，禁止宣称已恢复

### Requirement: 可审计的轮次记录
系统 MUST 向报告模块提供按轮次独立的记录，区分候选评测结果和实际生效结果。未知值为 `null`，禁止伪造零值基线或精确账单。

#### Scenario: 首轮接受次轮回退
- **WHEN** 两轮依次成功提交与丢弃候选
- **THEN** `<dir>/<run_id>/round_<k>/` 各自保留脱敏归因、可用的 Unified Diff、基线与候选指标、前后资产哈希、判定、提交结果、原因及用量来源，最终基线对应首轮提交

### Requirement: 进化侧 Train-Only 有界补丁提议 Agent
系统 MUST 在任何归因、基线评测或模型调用前对锁定全清单完成规范化 Train/Holdout 来源重叠校验（覆盖离线、确定性与 Agent 全路径）。`src/yasa_agent/rsi/agent_patcher.py` 基于共享 `BoundedAgentLoop` 提供进化侧有界 Agent，其 `TrainOnlyEvolutionSandbox` 按每个 Train 样本独立的 `language` 与 `include_subdirs` 挂载保留 `via_symlink` 隔离，提供 **5 项 Train-only 确定性只读工具**（含新增 `search_train_case_code`，不暴露子 LLM），并支持多语言 `rules_by_lang` 进化且 Holdout 绝不影响 Train 配置选择。

#### Scenario: 进化 Agent 通过最小结构化补丁推断非零参数位并支持双语规则
- **WHEN** 多语言混合基准中的 Train 失败样本（Python 或 JS/TS）调用多参数危险函数 `run_task(ctx, user_cmd)`（危险参数位于 `args: [1]`），运行 `proposer_mode="agent"`
- **THEN** 进化 Agent MUST 仅从按样本语言挂载的 Train 授权沙箱与内存 `ArtifactsSnapshot` 只读核查签名与对应语言规则，提交最小 `RuleJsonPatchOp(operation="add_sink", args=[1], ...)`，由内核合成 `new_content` 与 `unified_diff` 并经 `rsi/gatekeeper.py` 按 `rules_by_lang` 分桶通过预检与双组门禁，且修复 `MISSING_SANITIZER` 归因亦指向对应样本语言规则文件

#### Scenario: 进化 Agent 使用 search_train_case_code 在多文件 Train 样本中定位自定义 Sink
- **WHEN** 多文件 Train 失败样本（Python 或 JS/TS，含 5 个以上模块且配置 `include_subdirs`）在跨文件 helper 中定义 `run_job(ctx, user_cmd)`（`args: [1]`），运行 `proposer_mode="agent"`
- **THEN** 进化 Agent MUST 可调用 `search_train_case_code(case_id=..., version="pre", query="run_job(")` 在该样本授权 `include_subdirs` 范围内线性字面量检索定义与调用点，拒绝正则回溯且仅返回授权 Train 文件脱敏片段

#### Scenario: 来源授权闭环物理隔离 Holdout 并拦截越权或含凭据补丁
- **WHEN** 锁定清单存在本地或 Git 规范化 Train/Holdout 源重叠（无论离线、确定性或 Agent 模式），或进化 Agent 对 `search_train_case_code` / `read_train_case_file` 传入 Holdout `case_id`、`.env`、仓内软链或 `src/`，或提议修改 `src/`、删去防御红线或含凭据的补丁
- **THEN** 全清单源重叠 MUST 在归因与模型调用前立即以 `CONFIG_ERROR` 中止且禁止回退；沙箱对 Holdout `case_id` 与敏感/越界路径返回 `DENIED_POLICY`；越权或含凭据补丁 MUST 被 Verifier 钩子直接记 `REJECTED_PRECHECK` 拒绝且 `ExitStack` 保证 `/tmp` 零残留

#### Scenario: 离线、未配置强模型与普通未收敛时的状态闭合
- **WHEN** 运行 `--offline`、`proposer_mode="deterministic"` 或未配置 `strong` 端点；或 Agent 遇到普通 `MAX_STEPS_EXCEEDED`/`PROTOCOL_ERROR`/`GATEWAY_ERROR`；或触发 `BUDGET_EXCEEDED`/`RedactionError`
- **THEN** 离线/确定性/无强模型直接走确定性提议器；普通未收敛允许至多 1 次确定性回退并记录脱敏原因；`BUDGET_EXCEEDED` 立刻记 `PARTIAL` + `BUDGET_EXHAUSTED` 停轮，`RedactionError` 立刻记 `ABORTED_ERROR` 中止，两类严禁自动回退
