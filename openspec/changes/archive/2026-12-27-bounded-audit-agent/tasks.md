# Tasks

## 1. 权限隔离底座、配置演进与统一预算裁决

- [x] 1.1 扩展 `src/yasa_agent/config.py`：`Endpoint` 仅新增强类型非敏感标量白名单 `reasoning_effort`（为 `None` 时序列化省略以兼容旧指纹，拒绝任意 `extra_body` 字典与未知键，错误不回显输入）；`Settings` 新增 `audit_mode: Literal["single_shot", "agent"] = "agent"`、`critic_max_steps: PositiveInt = 5` 与 `allow_external_source_transfer: bool = False`；实现复用精确 4 项实验预算字段拆分的 `doctor` 混合 YAML 加载辅助并保留 `extra="forbid"`。执行 `uv run pytest tests/test_models_config.py tests/test_eval_config.py`。
- [x] 1.2 升级 `src/yasa_agent/runner/staging.py`、`src/yasa_agent/runner/normalizer.py` 与 `src/yasa_agent/runner/executor.py`：在 `StagingView` 保留 `file_manifest` 同时新增严格 `model_accessible_files`（`_walk_dir` 向下透传 `via_symlink` 排除仓内文件与目录符号链接整棵子树、排除隐藏路径/敏感文件名/超 `262_144` 字节文件）；`normalizer.py` 提取 `sinkInfo.sinkRule` 至 `NormalizedFinding.sink_rule`；`executor.py` 的 `probe_version()` 与 `run_scan()` 共用同一最小环境变量白名单隔离宿主凭据；`src/yasa_agent/slicer/ast_slicer.py` 强制受控于 `model_accessible_files`。执行 `uv run pytest tests/test_runner_staging.py tests/test_sarif_normalizer.py tests/test_yasa_runner.py tests/test_ast_slicer.py tests/test_ast_slicer_fallback.py`。
- [x] 1.3 统一 `src/yasa_agent/gateway/budget.py` 与 `src/yasa_agent/eval/baselines.py` 预算裁决：移除 `RunBudgetLedger` 对 `BudgetTracker` 的动态方法替换，改由 `BudgetTracker` 唯一原子裁决（单次实报超预留足额记账并记警示，仅累计严格超限 `settled_tokens > max_total_tokens` 时熔断，恰好用尽且无新请求不误标 `PARTIAL`），完整估算含 `tools` Schema 与 `content=None` 的消息 Token。同步更新并执行 `uv run pytest tests/test_gateway_schema_budget.py tests/test_eval_baselines.py`。
- [x] 1.4 扩展 `src/yasa_agent/models/contracts.py`、`src/yasa_agent/pipeline/state_machine.py` 与 `src/yasa_agent/eval/scorer.py`：新增元数据-only 的严格 `ToolTraceStep` 与 `NormalizedFinding.sink_rule`；提供 `parse_audit_report_json()` 分离历史 `1.0` 读取（不误标 `agent`）与新版 `AuditReport`（开发期默认 `"1.1-draft"`，显式含 `audit_mode` 与 `investigation_trace`）；`scorer.py` 接受冻结集合 `{"1.0", "1.1"}` 并拒绝 `*-draft`，开发期评测经严格冻结 `1.0` 投影对接，同步更新受影响契约测试。执行 `uv run pytest tests/test_models_config.py tests/test_eval_scorer.py tests/test_audit_pipeline.py`。

## 2. 只读 staging 代码取证工具包 (`src/yasa_agent/tools/`)

- [x] 2.1 创建 `src/yasa_agent/tools/sandbox.py` 实现 `StagingFileSandbox`：基于 `model_accessible_files` 白名单、固定根目录 `dir_fd`、逐组件 `O_NOFOLLOW`、`fstat` 核验普通文件与 `262_144` 字节上限、累计扫描 2 MiB / 500 文件上限、协作式 `time.monotonic()` 2.0s 超时与 4,000 字符截断标记，并让 `AstContextSlicer` 与 `EvidenceVerifier` 复用同一安全读实现。编写并执行 `uv run pytest tests/test_readonly_tools_sandbox.py`，验证 `.env`/私钥/隐藏文件/仓内文件与目录链接来源/路径穿越/二进制拒绝与原仓零写入。
- [x] 2.2 创建 `src/yasa_agent/tools/code_tools.py` 实现 `read_file_lines`（<=120 行）、`read_symbol_definition`（迭代式显式栈 Python AST 深度<=64/节点<=10,000 + 同仓授权 import 解析，零动态导入）、`find_references`（合法标识符校验 + `re.escape` 最多 20 命中）、`list_repo_files`（<=50 路径）、`submit_verdict` Schema 及 `ToolDispatcher`（单轮<=3 调用、重复 `tool_call_id`/混杂终止调用整轮拒绝、`(tool_name, canonical_args)` 重复调用抑制、`DENIED_POLICY` 路径脱敏不回显）。编写并执行 `uv run pytest tests/test_readonly_code_tools.py`。

## 3. 统一脱敏边界、标准 OpenAI Tool Calling 网关与安全增量缓存

- [x] 3.1 升级 `src/yasa_agent/gateway/redaction.py` 为全仓唯一权威脱敏器，并由 `src/yasa_agent/report/_sanitize.py` 与 `src/yasa_agent/eval/reporting.py` 共同复用（覆盖端点凭据 + PEM 私钥块/Bearer/API Key/口令字面量，脱敏失败 Fail-Closed）；在 `src/yasa_agent/gateway/client.py` 实施传输层 `offline` 零出站硬锁与 `_send(contains_source=True)` 逐端点环回授权校验（`check_connectivity` 传 `contains_source=False`），同步在 `src/yasa_agent/rsi/engine.py` 透传 `offline=offline`，修复 `src/yasa_agent/eval/baselines.py` 的 `single_pass_llm` 显式离线短路 `BUDGET_SKIPPED` 并接入本地确定性 `EvidenceVerifier`（禁出草稿），同步适配既有 mock 网关单测。执行 `uv run pytest tests/test_eval_baselines.py tests/test_eval_reporting.py tests/test_gateway_routing.py tests/test_gateway_schema_budget.py`，断言四基线在 `--offline` + 非零预算 + 已配端点下 0 次 HTTP 请求。
- [x] 3.2 扩展 `src/yasa_agent/gateway/client.py` 新增 `call_with_tools(...)`：支持标准 OpenAI `tools`/`tool_choice`/`tool_calls`/`role: "tool"` 多轮往返、允许 `content=None` 且含有效 `tool_calls`、透传 `Endpoint.reasoning_effort`、多轮工具会话按规范化 `(scheme, hostname, port)` 默认禁止跨信任域 Fallback 且不缓存混合模型会话。编写并执行 `uv run pytest tests/test_gateway_tools.py tests/test_gateway_routing.py`。
- [x] 3.3 升级 `src/yasa_agent/gateway/cache.py` 与规则指纹计算：实现优先按 `(checker_id, sink_rule == fsig)` 精确匹配的 `compute_finding_rule_hash()`（缺失或歧义安全回退整包 `rule_bundle_hash`），缓存键纳入 `endpoint_model_identity` 与策略版本哈希（工具/访问/脱敏/验真版本），定义 Agent 会话缓存对象保留 `critic_response`、`investigation_trace` 与 `had_hallucination_rejection`，命中后重做授权、脱敏与验真校验。编写并执行 `uv run pytest tests/test_gateway_cache.py`，验证条件满足时修改无关规则不失效既有缓存、歧义与策略变更正确失配。

## 4. 有界取证 Critic Agent 与硬验真闭环

- [x] 4.1 创建 `src/yasa_agent/pipeline/agent_critic.py` 并更新实际加载模板 `artifacts/playbooks/critic_v1.md`（不创建 `critic.md`）：实现 `BoundedCriticAgent`，所有模型决策轮共享 `critic_max_steps`（默认 5），源码与工具观察作为不可信数据统一脱敏入站，尾步强制收敛 `submit_verdict`（并容错收敛空 `tool_calls` 下的合法 `CriticResponse` JSON），超步降级 `NEEDS_REVIEW_UNVERIFIED`，`investigation_trace` 仅记结构化脱敏元数据（不含源码正文或被拒越界路径）。编写并执行 `uv run pytest tests/test_agent_critic.py tests/test_artifacts.py`。
- [x] 4.2 将 `BoundedCriticAgent` 接入 `src/yasa_agent/pipeline/state_machine.py`（支持 `audit_mode="agent" | "single_shot"` 切换）：在构造 Prompt 与渲染报告前对非 `model_accessible_files` 的 `finding.hops[].snippet` 强制遮罩为 `"[EXCLUDED_BY_MODEL_ACCESS_POLICY]"`；确认 `EvidenceVerifier` 复用安全读在 `model_accessible_files` 白名单内校验含工具新发现文件的源码引用，缓存命中后复验真并保留 `had_hallucination_rejection`；核对既有流水线/评测单测兼容。执行 `uv run pytest tests/test_audit_pipeline.py tests/test_evidence_verifier.py tests/test_e2e_offline.py`。

## 5. 输出边界加固、社区防御性披露草稿与 CLI

- [x] 5.1 创建 `src/yasa_agent/report/_advisory.py` 并加固 `src/yasa_agent/report/__init__.py`：写入前前置拒绝 `output_dir` 自身为符号链接或解析后落入目标仓内（允许 OS 标准祖先软链，覆盖 `CONFIG_ERROR` 诊断报告路径）；实现默认关闭的 `--emit-advisories` 草稿写出，仅放行同时满足 `HIGH_CONFIDENCE`、`verification_status="PASSED"`、`hallucination_rejected=False`、非空已验真引用且对应 `NormalizedFinding` 满足 `checker_id != "single_pass_llm"` 与 `entrypoint_attr != "single_pass_llm"` 的条目，校验 16 位十六进制安全文件名并用固定 `dir_fd`（`O_NOFOLLOW`）+ 原子 `os.replace` 写入；在 `audit_report.md`/`.html` 展示 `audit_mode`、元数据-only `investigation_trace` 与草稿相对索引。编写并执行 `uv run pytest tests/test_reporting.py tests/test_advisory_drafts.py`。
- [x] 5.2 更新 `src/yasa_agent/cli.py` 与 `README.md`：`audit` 新增 `--audit-mode`、`--critic-max-steps`、`--emit-advisories`（默认关闭）并在任何写入前拦截非法 `--output`；`doctor` 接入混合 YAML 4 字段拆分、错误脱敏、本地失败阻断 `--check-api` 与 CLI 端点覆盖参数（`--fast-base-url`、`--fast-model`、`--strong-base-url`、`--strong-model`）。执行 `uv run pytest tests/test_cli.py tests/test_eval_cli.py`，断言非法输出目录前后目标仓完整指纹零变化。

## 6. 敏感哨兵验收、独立门禁与 1.1 契约冻结

验收结果分为 `PASSED`、`SKIPPED`、`FAILED`。必过项跳过或失败均不得勾选、冻结或归档。

- [x] 6.1 **必过，离线确定性回归与全链路敏感哨兵测试**。编写 `tests/test_change3_agent_e2e_offline.py` 与 `tests/test_security_isolation_sentinels.py`：前者以独立完整夹具（含 `custom_runtime.py`）覆盖 `single_shot` vs `agent` 对照与增量缓存；后者注入模拟 API Key、PEM 私钥块、`.env`、仓内文件与目录符号链接、非白名单 `hop.snippet` 与提示词注入载荷，断言 HTTP 请求体、Fallback、子进程 env、SQLite、临时文件、终端、日志、审计/评测/进化报告、`candidate.diff` 与社区草稿全链路零泄漏且原仓指纹不变。执行 `uv run pytest --ignore=tests/test_yasa_wsl_integration.py --ignore=tests/test_change2_wsl_integration.py --ignore=tests/test_change3_wsl_integration.py`、`uv run ruff check .`、`uv run ruff format --check src tests`，全部 `PASSED` 且 **0 skipped** 才勾选。
- [x] 6.2 **必过，WSL2 真 YASA 集成**。编写 `tests/test_change3_wsl_integration.py`，使用独立、完整、固定的测试夹具（含 `custom_runtime.py` 与敏感哨兵文件，不修改既有 `benchmarks/offline_mvp_pairs/`）、真实 `yasa 0.2.30-inner-dev`（含最小子进程环境变量白名单实测）与 mock OpenAI `tools` 网关，验证 `audit --audit-mode agent --emit-advisories` 跨文件工具取证查实、元数据-only `investigation_trace`、硬验真通过、脱敏草稿生成、敏感文件拒绝、原仓零写入与无新增 `logs/`。独立执行 `uv run pytest -v -ra tests/test_change3_wsl_integration.py`，必须实际执行、全部 `PASSED` 且 **0 skipped** 才勾选。
- [ ] 6.3 **可选，本地真机 Magpie 消融实测**。使用本机 Magpie（`gpt-6-luna` + `gpt-6.2-sol`，配置 `reasoning_effort`）在本地样例与授权本地开源 Python 仓上实测 `single_shot` vs `agent` 对比、增量缓存命中率、工具协议兼容性与社区草稿质量。未执行保持未勾选，不阻塞冻结或归档。
- [x] 6.4 **必做，冻结 AuditReport 1.1 并复跑全量回归**。仅当 6.1 与 6.2 均实际 `PASSED` 后，将新版 `AuditReport.schema_version` 默认写出冻结为 `"1.1"`，导出 `artifacts/schemas/audit_report_v1.1.schema.json`（保持 `audit_report_v1.0.schema.json` 不变），移除开发期冻结投影并确认 `eval/scorer.py` 端到端接受 `"1.1"`。复跑全量离线回归（含模型、报告、评测打分器与敏感哨兵测试）与 6.2 真 YASA 集成，全部 `PASSED` 且 **0 skipped** 后勾选。

## Workflow follow-up

- 所有必做项完成且 `AuditReport 1.1` 契约冻结复测通过后，同步 5 份能力规格至 `openspec/specs/` 并归档 `bounded-audit-agent`；6.3 不作为归档阻断条件。
