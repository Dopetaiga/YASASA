# Design

## Context

动机、Change 4 真仓实测与双审定稿结论参见 [proposal.md](./proposal.md) 与 [docs/architecture.md](../../../docs/architecture.md)。当前基线（Change 1–4）已冻结 4 份对外 Schema（`AuditReport 1.0/1.1`、`EvalReport 1.0`、`EvolutionRunReport 1.0`）与 `benchmarks/offline_mvp_pairs/`，并具备 4 层权限隔离、Python/JS&TS 双语执行器与 `--shard-by-subdir` 分片调度。

本设计将统一安全脱敏、通用有界循环、Channel B 确定性兜底与 Train-Only 进化 Agent 精确落入既有分层，严格避免破坏冻结 Schema、既有 0 告警契约与 Holdout 隔离红线。

## Goals / Non-Goals

**Goals:**
- 将三处分散脱敏正则与凭据提取收敛至 `src/yasa_agent/security/redaction.py`（`REDACTION_POLICY_VERSION = "redaction_v3"`），已配置凭据不分长度全域脱敏，并将 `RedactionError` 设为终止性错误。
- 在 `src/yasa_agent/agent/` 建立不可变通用 `BoundedAgentLoop[T]` 与独立内部轨迹 `AgentTraceStep`（不改动冻结 `ToolTraceStep`），供审计侧与进化侧复用。
- 修复 `tools/code_tools.py` 的 JS/TS `find_references`/`list_repo_files` 默认过滤与 `$` 标识符支持，并实现结构化分片感知的 Channel B 0-Token 确定性 Sink 兜底扫描器（默认 `timeout_only`，保护既有 0 告警与四基线测试）。
- 实现具备来源授权闭环的 `TrainOnlyEvolutionSandbox` 与基于**最小结构化操作补丁**的 `BoundedEvolutionAgent`（彻底消除 `max_output_tokens=2048` 截断与误删红线风险），并升级 `rsi/attribution.py` 支持 JS/TS 归因。
- 解耦 `eval/config.py` 的整数/字符串实验字段拆分，确保 `doctor --config`、`audit`、`eval`、`evolve` 均严格保持 `extra="forbid"`。

**Non-Goals:**
- 不引入外部 Agent 框架（LangGraph/CrewAI）或外部语法解析器（Node.js/`tree-sitter`）。
- 不允许进化 Agent 直接写盘或触碰 `src/yasa_agent/` 不可变内核。
- 不修改任何冻结 JSON Schema 文件或扩建 Change 6 真实大仓 CVE 数据集。

## Decisions

### 1. 统一权威脱敏与终止性 Fail-Closed（`src/yasa_agent/security/redaction.py`）

- **最强正则并集与不分长度保护**：
  - 整合 `gateway/redaction.py`、`report/_sanitize.py`、`eval/reporting.py`、`runner/executor.py` 与 `rsi/patcher.py` 的全部敏感模式：带空格/转义引号的认证头与键值赋值（`_ASSIGNMENT`）、`sk-[A-Za-z0-9_-]{5,}`（兼容 `sk-first` 等 5–7 字符测试哨兵）、`ghp_`/`AIza`/`AKIA` 前缀令牌、PEM 私钥块与头、口令字面量赋值。
  - **已配置端点凭据与默认 `extra_secrets` 保持不分长度全域精确替换**，不因 `< 8` 字符放宽保密边界；本机免鉴权 Magpie 本身不配置 `api_key`，从源头避免路径误脱敏。
  - 提供统一 `extract_endpoint_secrets(endpoints)` 供网关、CLI、审计报告与评测报告共用，确保 URL 凭据、`headers`、`params`、`Bearer`/`Basic` 内部令牌与 `api_key` 在全部出口完全等价。
- **保留类型化导出适配器与工作副本区分**：
  - `src/yasa_agent/gateway/redaction.py` 与 `runner/executor.py::redact_log_text` 改为委托 `security/redaction.py` 并保留全部既有符号兼容导出；
  - `report/_sanitize.py`（保留 `Literal` 枚举、`finding_id` 去重映射与 `ContextSlice` 源码剥离）与 `eval/reporting.py`（保留异常序列化、`tokens_by_tier` 数值与重新校验）继续作为各自类型的薄适配层，内部调用统一 `Redactor`；
  - 区分受保护的物理临时工作副本（如 `CandidateWorkspace` 逐字节校验副本）与对外/出站/持久化产物；候选补丁若命中凭据模式则直接记 `REJECTED_PRECHECK` 拒绝，绝不静默遮罩 `new_content` 后当作合法补丁继续评测。
- **终止性 Fail-Closed**：在 `gateway/client.py` 中 `RedactionError` 必须直接向外抛出并中止整次调用，严禁被吞为端点错误后继续重试或 Fallback 至其他端点。
- **缓存版本联动**：`REDACTION_POLICY_VERSION = "redaction_v3"` 同时流入普通 `gateway/client.py` 缓存键与 `agent_critic.py::_policy_version_hash()`，自动失效旧策略缓存。

### 2. 统一不可变 `BoundedAgentLoop` 与内部轨迹解耦（`src/yasa_agent/agent/`）

- **类型解耦（保护冻结 `AuditReport 1.1`）**：
  - `AGENT_LOOP_VERSION = "loop_v1"`（纳入 `agent_critic.py::_policy_version_hash()`）。
  - `src/yasa_agent/agent/types.py` 定义与业务无关的 `AgentTraceStep`（`step_index`, `tool_name: str`, `target_path`, `line_range`, `symbol`, `ok`, `status_code`, `item_count`, `truncated`, `duplicate_suppressed`, `elapsed_ms`），**绝不修改** `models/contracts.py` 中冻结的 5 值 `ToolName` 与 `ToolTraceStep`。
  - `AgentLoopOutcome[T]` 完整保留调用方所需全部运行时上下文：`payload: T | None`、`last_payload: T | None`、`terminated_reason: Literal["SUBMITTED", "MAX_STEPS_EXCEEDED", "VERIFIER_FAILED", "BUDGET_EXCEEDED", "PROTOCOL_ERROR", "GATEWAY_ERROR"]`、`trace: list[AgentTraceStep]`、`verifier_rejected_once: bool`、`verifier_data: Any`、`verifier_failures: list[str]`、`pinned_endpoint_index: int | None`、`model_used: str | None`、`mixed_model: bool`、`usage: Usage`、`llm_ms: int`、`verifier_ms: int`、`error_reason: str | None`。
- **协议校验与尾步收敛**：
  - `BoundedAgentLoop[T]` 按注入的 `readonly_tool_names: frozenset[str]` 与 `terminal_tool_name: str` 执行通用协议校验：同轮只读调用 `<= 3`、唯一 `tool_call_id`、严禁混用终止工具与只读工具、重复 `(tool_name, canonical_args)` 抑制并记 `duplicate_suppressed=True`。
  - 尾步默认发送强制终止选择 `tool_choice={"type": "function", "function": {"name": terminal_tool_name}}`（保持与既有 `tests/test_agent_critic.py:277` 完全一致，同时支持 `AgentLoopConfig.final_step_tool_choice` 配置与无 `tool_calls` 纯 JSON 文本收敛回退），尾步严禁执行任何只读工具。
  - 非尾步调用终止工具若参数触发 Pydantic `ValidationError`，返回结构化 `INVALID_SCHEMA` 脱敏工具观察允许模型在剩余步数内修正（不误判为 `PROTOCOL_ERROR`）。
  - `verifier_hook` 首次拒绝即置 `verifier_rejected_once=True`（含尾步拒绝或修复期间预算不足），仅当 `step_index < max_steps` 且预算未熔断时注入脱敏反馈触发至多 1 次修复重审。
- **固定终止原因 → 审计状态映射与缓存归属**：
  - `SUBMITTED` → 按模型结论（已通过验真）；`MAX_STEPS_EXCEEDED` / `VERIFIER_FAILED` → `NEEDS_REVIEW_UNVERIFIED`（保留 `last_payload`、`verifier_data` 与 `hallucination_rejected`）；`BUDGET_EXCEEDED` → `BUDGET_SKIPPED`；`PROTOCOL_ERROR` / `GATEWAY_ERROR` → `LLM_ERROR`。
  - 会话缓存继续由 `BoundedCriticAgent` 独占管理，仅在 `pinned_endpoint_index == 0 and not mixed_model` 且验真/脱敏复验通过时写入 `CachedAgentSession`；真实 Token 预算以共享 `BudgetTracker` / `RunBudgetLedger` 为唯一权威，循环内的 `usage` 明确代表成功响应累计。进化侧默认禁用会话缓存。

### 3. Channel B 0-Token Sink 兜底、JS/TS 工具修复与结构化分片映射

- **JS/TS 只读工具前置修复（`src/yasa_agent/tools/code_tools.py`）**：
  - `_exec_find_references` 与 `_exec_list_files` 默认 `pattern="*"`（`sandbox.accessible_files` 已由 `LanguageProfile` 严格限定为受控源码扩展名），解除 Change 4 遗留的 `"*.py"` 硬编码；`_SYMBOL_RE` 扩展为 `^[A-Za-z_$][A-Za-z0-9_.$]*$` 以支持合法 JS/TS 标识符；同步更新 `sandbox.py` 与 `agent_critic.py` 中硬编码的 `"authorized Python files"` 文案。
- **结构化分片结果（`src/yasa_agent/runner/executor.py`, `sharding.py`）**：
  - 内存对象 `RunResult`（非冻结报告 Schema）新增 `timed_out_shards: tuple[SourceShard, ...] = ()` 与 `shard_results: tuple[ShardOutcome, ...] = ()`（均带空元组默认值，完全兼容既有调用方），**严禁解析 `warnings` 文本恢复超时范围**。
  - 新增 `select_files_for_shards(accessible_files: frozenset[str], shards: Sequence[SourceShard]) -> tuple[str, ...]`：对 `<root>` 分片精确求交 `accessible_files & set(shard.include_paths)`，对目录分片严格按路径分量边界 `rel == p or rel.startswith(f"{p}/")` 匹配，防止 `packages/host` 误匹配 `packages/host-utils`。
- **精准 0-Token Sink 扫描器（`src/yasa_agent/runner/sink_fallback.py`）**：
  - 严格经由 `StagingFileSandbox` 读取目标文件，施加全仓资源上限（最多 500 文件、累计 2 MiB、协作式 2.0s 超时、Python AST 深度 64 / 节点数 10,000）。
  - **Python AST**：文件级构建 `import` / `from ... import ... as ...` 别名表；支持有限深度（`<= 4`）常量容器判定（如 `subprocess.run(["git", "status"], shell=False)` 视为常量安全调用过滤掉）；对实例方法 Sink（如 `aiohttp.ClientSession.get`、`pathlib.Path.open`）要求文件存在对应模块导入才允许属性尾名匹配，杜绝 `dict.get()` 误报。
  - **JS/TS 词法扫描**：解析文件级 ES `import` / CJS `require` 别名（含 `node:` 前缀）；裸名 `exec`/`spawn`/`readFile` 仅在文件导入对应危险模块时高优先级命中，显式排除正则字面量 `/.../.exec(` 及未导入 `child_process` 的 `.exec(`；模板字符串保留是否包含 `${` 插值的判定（安全静态模板 `` exec(`git status`) `` 过滤，插值模板 `` exec(`git ${arg}`) `` 命中）。
  - **合并、去重、降噪与截断顺序**：
    1. 完整保留 Channel A 原五元组去重结果，绝不丢弃 A 的多入口证据；
    2. 仅使用规范 `(sink_file, sink_line, canonical_sink_rule)` 抑制与 A 重复的 Channel B 候选（先去重再截断）；
    3. 对 `scripts/`、`openspec/`、`examples/`、`*.test.*`、`*.spec.*` 降权，按 `(priority_bucket, cwe_weight, rel_path, line, canonical_sink_rule)` 确定性排序后截断至 `max_fallback_candidates`（默认 `10`，范围 `1..50`）；
    4. 生成标准 `NormalizedFinding`（`checker_id="deterministic_sink_fallback"`、`entrypoint_attr="SinkFallback"`、16 位十六进制 `finding_id`）。
- **双通道模式与状态矩阵**：
  - `Settings.sink_fallback_mode: Literal["timeout_only", "auto", "always", "off"] = "timeout_only"`；`eval/baselines.py::evaluate_baseline` 默认固定 `"off"`（保证 `pure_yasa_default`、`yasa_agent_round_0` 与既有 Post-Patch 评测基线 100% 纯净，可由显式实验参数覆盖）。
  - **状态矩阵**：
    - A 正常零告警 + B 为空（含 `timeout_only`/`off`）→ 跳过 LLM，`COMPLETED`（exit 0）；
    - A 正常零告警 + B 非空（`auto`/`always`）→ 正常进入 `SLICE -> PRE_FILTER -> CRITIC -> VERIFY_EVIDENCE`，不写误导性超时 `warnings`，按研判完整性定 `COMPLETED`/`PARTIAL`；
    - 部分分片超时 → 对 `timed_out_shards` 范围执行 B，合并入流水线，保留超时警告，至少 `PARTIAL`（exit 4）；
    - 全量超时 + B 为空 → 跳过 LLM，`TIMED_OUT`（exit 3）；
    - 全量超时 + B 非空 → 对全仓白名单执行 B 并有界研判，`scan_diagnostics.timed_out=True`、`scan_diagnostics.run_status="TIMED_OUT"`，根 `AuditReport.run_status="PARTIAL"`（exit 4）；
    - `CONFIG_ERROR`/`ENGINE_ERROR`/`INVALID_OUTPUT` → 禁止 B 与 LLM，保留原错误状态。
  - `report/_advisory.py` 针对 `checker_id == "deterministic_sink_fallback"` 显式标注通道为 `"deterministic sink localization + bounded reverse-trace verification"`，且仍须严格过 `EvidenceVerifier`、`hallucination_rejected=False` 及 `--emit-advisories` 显式开关。

### 4. 进化侧 Train-Only 有界 Agent 与最小结构化补丁（`src/yasa_agent/rsi/agent_patcher.py`）

- **来源授权闭环的 `TrainOnlyEvolutionSandbox`**：
  1. 入口首先调用 `assert_train_cases_only()` 并按锁定 `benchmark.manifest.cases` 依 `case_id` 重新核验可信样本对象，拒绝未知 ID、分组不符或来源不一致；
  2. 校验所有本地 Train 源路径与所有 Holdout 源路径解析后不存在路径相等或父子包含重叠（Git 样本核对仓库与 ref）；
  3. 导出 Train 失败样本至独立临时目录时，**立即按 `evaluate_model_access(..., allowed_extensions=profile.source_extensions)` 与 `via_symlink` 过滤**，仅将白名单普通源码文件拷入不透明内部目录（如 `case_000/pre/`、`case_000/post/`），`.env`/私钥/软链从不落地进沙箱；
  4. 4 项只读工具（`read_train_case_diff`、`read_train_case_file`、`read_artifact_file`、`list_train_case_files`）共享 `dir_fd` + `O_NOFOLLOW` + 256 KiB + 4,000 字符/120 行/2.0s 上限；`read_train_case_diff` 仅对白名单文件计算 Diff 并经 `Redactor` 脱敏；`artifacts/` 直接从内存 `ArtifactsSnapshot.files` 只读返回，绝不触碰原仓目录；
  5. 通过 `contextlib.ExitStack` 托管全部临时目录，在单次 `propose()` 返回或异常退出时保证零残留。
- **最小结构化操作补丁（解决 2,048 Token 截断与误删红线）**：
  - 终止工具 `submit_patch_proposal` 接收强类型 Pydantic Discriminated Union `StructuredPatchProposal`：
    - `RuleJsonPatchOp`：`patch_kind="rule_json"`、`target_rel_path`、`operation: Literal["add_sink", "add_sanitizer", "update_sink_args"]`、`fsig: str`、`args: list[int | Literal["*"]] | None`、`attribute: str | None`、`rationale: str`；
    - `PlaybookMdPatchOp`：`patch_kind="playbook_md"`、`target_rel_path`、`operation: Literal["append_guidance", "replace_section"]`、`section_anchor: str | None`、`content_block: str`、`rationale: str`。
  - 不可变内核根据可信 `ArtifactsSnapshot` 确定性合成完整 `new_content` 与 `unified_diff`（自动保留所有既有规则项与 `critic_v1.md` 核心防御红线），在循环 `verifier_hook` 中校验 `validate_mutable_artifact_path`、防御性内容与无凭据、`load_rule_bundle`/`load_playbooks` 预检以及非空差异且未命中 `attempted_keys`。
- **多语言归因与 `ProposalOutcome` 状态闭合**：
  - 升级 `src/yasa_agent/rsi/attribution.py` 接收目标 `LanguageProfile`，使用 `default_rule_path_for_language(profile.name)` 并支持 JS/TS 调用提取（不再硬编码 Python `ast.parse` 与 `python_mvp_cwe.json`）。
  - `src/yasa_agent/rsi/engine.py` 引入内部 `ProposalOutcome` 明确映射：
    - `offline=True` / `proposer_mode="deterministic"` / 无 `strong` 端点 → 直接走确定性提议器；
    - 无可操作 Train 失败 → `NO_CANDIDATE` + `CONVERGED`；
    - Agent 普通未收敛（`MAX_STEPS_EXCEEDED` / `PROTOCOL_ERROR` / `GATEWAY_ERROR`）→ 允许至多 1 次确定性回退并记录脱敏原因；
    - `REJECTED_PRECHECK`（越界路径/违规内容/预检失败）→ 记 `REJECTED_PRECHECK`，**禁止回退**；
    - `BUDGET_EXCEEDED` → 记 `PARTIAL` + `BUDGET_EXHAUSTED` 立即停轮，**禁止回退**；
    - `HoldoutLeakageError` → 记 `CONFIG_ERROR` 立即中止，**禁止回退**；
    - `RedactionError` → 记 `ABORTED_ERROR` 立即中止，**禁止回退**。
  - 在归因后、提议后、进入候选评测前均检查共享 `RunBudgetLedger`；保留外部注入 `patch_proposer` 的最高优先级。

### 5. 配置分流解耦（`src/yasa_agent/config.py`, `src/yasa_agent/eval/config.py`）

- `Settings` 新增 `sink_fallback_mode: Literal["timeout_only", "auto", "always", "off"] = "timeout_only"` 与 `max_fallback_candidates: Annotated[int, Field(ge=1, le=50), Strict()] = 10`；清理 `config.py` 遗留死代码 `_EXPERIMENT_BUDGET_KEYS`。
- `ExperimentSettings` 新增 `proposer_mode: Literal["agent", "deterministic"] = "agent"` 与 `evolve_agent_max_steps: Annotated[int, Field(ge=1, le=20), Strict()] = 6`。
- `eval/config.py` 明确拆分为 `_EXPERIMENT_INT_KEYS`（4 项预算 + `evolve_agent_max_steps`）与 `_EXPERIMENT_STR_KEYS`（`proposer_mode`），并同步将 `max_fallback_candidates` 加入 `_INT_SETTINGS_KEYS`；`doctor --config` 自动兼容新混合 YAML，普通 `audit` 保持 `Settings(extra="forbid")` 不放宽。注：因新增行为字段，默认配置指纹 `config_fingerprint` 将随版本预期更新并在测试中锁定。

### 6. 安全边界与保障范围如实说明

- **本机实测确认**：Change 4 实盘确认 `jsts_lexer.py` + `O_NOFOLLOW` 单次符号查验 1–2 ms、`PR_SET_PDEATHSIG(SIGKILL)` 在强杀与服务重启下零孤儿残留、`critic_v1.md`（5.3KB）与 `js_ts_mvp_cwe.json`（4.7KB）在 2,048 输出上限下不适合全文覆写。
- **项目约定与边界限制**：Channel B 仅作为规则包已声明 Sink 的 0-Token 补盲（无法覆盖动态反射/混淆调用），性能目标以固定离线测试夹具验证为准；`TrainOnlyEvolutionSandbox` 保护框架自身不向模型暴露 Holdout，外部测试回调自定义的 `patch_proposer` 不受内核沙箱约束；最终所有资产变更仍须通过不可变 `rsi/gatekeeper.py` `/tmp` 副本双组回归与单写者校验。

## Risks / Trade-offs

- **[Risk] Channel B 在大仓中匹配过多或属性重名误报** → **Mitigation**：引入文件级 `import`/`require` 别名过滤、正则 `/.../.exec()` 与未导入 `dict.get()` 排除、有限深度常量容器与静态模板过滤、非核心路径降权及 `max_fallback_candidates` 硬上限，且共享 `BudgetTracker` 与 `PRE_FILTER`。
- **[Risk] 既有 Change 2 简单 mock 进化单测在 `proposer_mode="agent"` 默认值下向仅返回 `CriticResponse` 的 mock 发多余请求** → **Mitigation**：明确在现有 Change 2 简单 mock 回归测试中显式传入 `proposer_mode="deterministic"` 以保持旧测试意图清晰，同时新增专门的 `test_rsi_agent_patcher.py` 与 `test_change5_e2e_offline.py` 完整覆盖 `proposer_mode="agent"`。
- **[Risk] `REDACTION_POLICY_VERSION = "redaction_v3"` 与 `AGENT_LOOP_VERSION = "loop_v1"` 使既有缓存键变化** → **Mitigation**：符合策略升级不复用旧安全策略缓存的契约，离线缓存测试同步覆盖版本联动。

## Migration Plan

1. 严格按单向依赖顺序分 5 组落地：Group 1（`security/` 脱敏收敛）→ Group 2（`agent/` 通用 `BoundedAgentLoop` + Critic 迁移）→ Group 3（`code_tools.py` JS/TS 修复 + `RunResult` 结构化分片 + Channel B 双通道）→ Group 4（`TrainOnlyEvolutionSandbox` + `BoundedEvolutionAgent` + JS/TS 归因 + 配置/CLI）→ Group 5（必过离线门禁 `5.1` + 必过 WSL2 真 YASA 门禁 `5.2` + 可选实盘 `5.3`）。
2. 全程不修改任何冻结 JSON Schema（Task 5.1 强制执行 `export_*_json_schema() == frozen_file` 字节/结构等值断言）与 `benchmarks/offline_mvp_pairs/`；默认 `sink_fallback_mode="timeout_only"` 保证既有 0 告警契约零回退，如需彻底关闭新特性可通过 `--sink-fallback off` 与 `--proposer-mode deterministic` 一键回切。
