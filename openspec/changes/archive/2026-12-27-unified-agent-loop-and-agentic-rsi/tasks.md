# Tasks

## 1. 统一安全脱敏层收敛（`security/`）

- [x] 1.1 创建 `src/yasa_agent/security/{__init__,redaction}.py`，整合 `gateway/redaction.py`、`report/_sanitize.py`、`eval/reporting.py`、`runner/executor.py` 与 `rsi/patcher.py` 的最强脱敏正则并集（含带空格引号赋值 `_ASSIGNMENT`、`sk-[A-Za-z0-9_-]{5,}`、PEM 私钥、口令字面量）与统一凭据提取函数 `extract_endpoint_secrets(...)`，升级 `REDACTION_POLICY_VERSION = "redaction_v3"`，保持所有已配置凭据与默认 `extra_secrets` 不分长度全域严格脱敏；将 `gateway/redaction.py`、`runner/executor.py::redact_log_text`、`report/_sanitize.py`、`eval/reporting.py` 与 `cli.py` 委托至该核心，并在 `gateway/client.py` 中将 `RedactionError` 确立为终止性错误（禁止跨端点继续重试或 Fallback）。编写并执行 `uv run pytest tests/test_security_redaction.py tests/test_security_isolation_sentinels.py tests/test_reporting.py tests/test_eval_reporting.py tests/test_gateway_cache.py`。

## 2. 统一不可变 `BoundedAgentLoop` 运行时（`agent/`）

- [x] 2.1 创建 `src/yasa_agent/agent/{__init__,types,loop}.py`，定义独立于冻结 `ToolTraceStep` 的内部 `AgentTraceStep`、`AGENT_LOOP_VERSION = "loop_v1"` 与泛型 `BoundedAgentLoop[T]`（含 `AgentLoopOutcome[T]` 的 `pinned_endpoint_index`/`last_payload`/`verifier_data`/`verifier_failures`/`llm_ms`/`verifier_ms`）：统一实现每轮最多 3 个只读调用与禁混用终止工具校验、重复 `(tool_name, canonical_args)` 抑制、非尾步终止参数 `INVALID_SCHEMA` 纠错、尾步强制 `tool_choice={"type":"function","function":{"name":terminal_tool}}`（兼容 JSON 文本回退）、同信任域锁定、原子预算控制与确定性 `verifier_hook` 至多 1 次修复重审。编写并执行 `uv run pytest tests/test_bounded_agent_loop.py`。
- [x] 2.2 重构 `src/yasa_agent/pipeline/agent_critic.py` 使 `BoundedCriticAgent` 完整委托 `BoundedAgentLoop[CriticResponse]` 驱动并显式将 `AgentTraceStep` 映射至冻结 `ToolTraceStep`，将 `AGENT_LOOP_VERSION` 纳入 `_policy_version_hash()`，保持主端点非混合模型会话缓存与 `EvidenceVerifier` 统计语义完全不变。执行 `uv run pytest tests/test_agent_critic.py tests/test_evidence_verifier.py tests/test_gateway_tools.py tests/test_change3_agent_e2e_offline.py`。

## 3. JS/TS 工具修复、结构化分片与 Channel B 0-Token Sink 兜底双通道

- [x] 3.1 修复 `src/yasa_agent/tools/code_tools.py` 与 `sandbox.py`：将 `_exec_find_references`、`list_repo_files` 默认过滤改为 `pattern="*"`（解除 `"*.py"` 硬编码）、扩展 `_SYMBOL_RE` 支持 `$` 并更新多语言提示文案；在 `src/yasa_agent/runner/executor.py` 与 `sharding.py` 中为 `RunResult` 增加内存字段 `timed_out_shards: tuple[SourceShard, ...] = ()` 与精确路径分量映射 `select_files_for_shards(...)`。编写并执行 `uv run pytest tests/test_readonly_code_tools.py tests/test_jsts_slicer.py tests/test_runner_sharding.py`。
- [x] 3.2 创建 `src/yasa_agent/runner/sink_fallback.py`，经 `StagingFileSandbox` 在 `model_accessible_files` 白名单与全仓资源上限（500 文件 / 2 MiB / 2.0s / AST 深度 64 / 节点 10,000）内实现 Python AST 与 JS/TS `jsts_lexer.py` 0-Token Sink 扫描器：支持文件级 `import`/`require` 别名还原、有限深度常量容器与静态模板过滤、正则 `.exec()` 与未导入实例方法排除，先保留 A 五元组去重再按规范三元组抑制重复 B 候选、低优先级路径降权与 `max_fallback_candidates` 截断。编写并执行 `uv run pytest tests/test_sink_fallback.py`。
- [x] 3.3 扩展 `src/yasa_agent/config.py` 新增 `sink_fallback_mode: Literal["timeout_only", "auto", "always", "off"] = "timeout_only"` 与 `max_fallback_candidates: Annotated[int, Field(ge=1, le=50), Strict()] = 10`（清理死代码 `_EXPERIMENT_BUDGET_KEYS`）；升级 `src/yasa_agent/pipeline/state_machine.py`、`agent_critic.py`、`report/_advisory.py` 接入双通道状态矩阵与反向追查引导，并在 `src/yasa_agent/eval/baselines.py` 中默认固定 `sink_fallback_mode="off"` 保护四基线与 RSI 门禁纯净性。执行 `uv run pytest tests/test_audit_pipeline.py tests/test_models_config.py tests/test_eval_baselines.py`。

## 4. 进化侧 Train-Only 沙箱、结构化有界进化 Agent 与 CLI 接线

- [x] 4.1 创建 `src/yasa_agent/rsi/agent_patcher.py` 中的 `TrainOnlyEvolutionSandbox`：从锁定 manifest 复核可信 Train 样本并校验 Train/Holdout 无源重叠，首次导出即按 `evaluate_model_access` + `via_symlink` 过滤至不透明内部目录，以 `dir_fd` + `O_NOFOLLOW` + 256 KiB + 4,000 字符/120 行/2.0s 上限暴露 4 项只读工具，内存读取 `ArtifactsSnapshot`，并经 `ExitStack` 保证退出/异常零 `/tmp` 残留。编写并执行 `uv run pytest tests/test_rsi_evolution_sandbox.py`。
- [x] 4.2 在 `src/yasa_agent/rsi/agent_patcher.py` 实现基于 `BoundedAgentLoop[StructuredPatchProposal]` 的 `BoundedEvolutionAgent`（支持最小结构化操作补丁 `add_sink`/`add_sanitizer`/`update_sink_args`/`append_guidance`/`replace_section`，由不可变内核合成 `new_content` 与 `unified_diff` 并在 `verifier_hook` 中校验路径白名单、无凭据/防御红线与 Schema 预检）；同步升级 `src/yasa_agent/rsi/attribution.py` 解除 Python-only 硬编码以支持 JS/TS 规则路径与调用提取。编写并执行 `uv run pytest tests/test_rsi_agent_patcher.py tests/test_rsi_attribution.py`。
- [x] 4.3 升级 `src/yasa_agent/eval/config.py` 拆分 `_EXPERIMENT_INT_KEYS`（4 预算键 + `evolve_agent_max_steps`）与 `_EXPERIMENT_STR_KEYS`（`proposer_mode`）并将 `max_fallback_candidates` 加入 `_INT_SETTINGS_KEYS`；升级 `src/yasa_agent/rsi/engine.py` 引入 `ProposalOutcome` 接入 `BoundedEvolutionAgent`（明确普通未收敛允许 1 次回退 vs 预算熔断/`HoldoutLeakageError`/`RedactionError`/`REJECTED_PRECHECK` 禁止回退），更新既有 Change 2 简单 mock 进化测试显式传 `proposer_mode="deterministic"`；更新 `src/yasa_agent/cli.py` 与 `README.md` 暴露 `--sink-fallback`、`--max-fallback-candidates`、`--proposer-mode`、`--evolve-agent-max-steps`。执行 `uv run pytest tests/test_eval_config.py tests/test_rsi_engine.py tests/test_change2_e2e_offline.py tests/test_cli.py tests/test_eval_cli.py`。

## 5. 验收门禁：离线全量回归、WSL2 真机双语双通道集成与可选实盘

验收结果分为 `PASSED`、`SKIPPED`、`FAILED`。必过项跳过或失败均不得勾选或归档。

- [x] 5.1 **必过，离线全量确定性回归、冻结 Schema 字节校验与安全哨兵**。编写 `tests/test_change5_e2e_offline.py`，端到端覆盖：① 超时分片（`timeout_only`）与纯库 0 告警（`auto`）触发 Channel B 并通过 JS/TS `find_references` 反向追查与 `EvidenceVerifier`；② `BoundedEvolutionAgent` 通过最小结构化补丁推断非零 `args: [1]`（Python & JS/TS）、物理拦截 Holdout/源重叠/`.env`/越权 `src/`/含凭据补丁且 `ExitStack` 零 `/tmp` 残留，并经 Gatekeeper 过双组门禁；③ `redaction_v3` 1–7 字符与长凭据全链路零泄漏及 `RedactionError` 终止性阻断；④ 四份冻结 Schema 导出等值校验与缓存恢复校验。执行 `uv run pytest --ignore=tests/test_yasa_wsl_integration.py --ignore=tests/test_change2_wsl_integration.py --ignore=tests/test_change3_wsl_integration.py --ignore=tests/test_change4_wsl_integration.py --ignore=tests/test_change5_wsl_integration.py`、`uv run ruff check .`、`uv run ruff format --check src tests`，全部 `PASSED` 且 **0 skipped** 才勾选。
- [x] 5.2 **必过，WSL2 真 YASA 双通道与双语进化集成验证**。编写 `tests/test_change5_wsl_integration.py`，以独立固定夹具在真实 `yasa 0.2.30-inner-dev` 下验证：① 纯 Python 库 YASA 0 告警后在 `auto` 模式下激活 Channel B 并由 mock OpenAI `tools` 网关经 `BoundedAgentLoop` 反向查实调用链与验真通过；② 真实 JS/TS 夹具下 `BoundedEvolutionAgent` 提交最小结构化规则补丁并经 `/tmp` 副本真实 YASA 回归门禁通过。独立执行 `uv run pytest -v -ra tests/test_change5_wsl_integration.py`，全部 `PASSED` 且 **0 skipped** 才勾选。
- [x] 5.3 **可选，本机 Magpie + 真实开源仓双通道实盘验收（`AgentHerd` 超时分片 + `dulwich` 纯库）**。在真实 `AgentHerd/packages/host`（`--sink-fallback timeout_only`）与 `dulwich/dulwich`（`--sink-fallback auto`）上跑一轮实盘审计，验证 Channel B + 统一 `BoundedAgentLoop` 穿透原 YASA 盲区并审阅高置信/反证报告质量。未执行保持未勾选，不阻塞归档。

## Workflow follow-up

- 所有必做项（1.1–5.2）完成后，同步 6 份规格（2 新增 + 4 增量）至 `openspec/specs/` 并归档 `unified-agent-loop-and-agentic-rsi`；5.3 不作为归档阻断条件。
