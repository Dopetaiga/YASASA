# Tasks

## 1. WSL2 工程骨架、配置与可变资产初始化

- [x] 1.1 在当前 Linux/WSL2 原生文件系统 Git 工作树根目录配置 Python 3.12、`uv`、`pydantic>=2`、`pydantic-settings`、`pyyaml`、`httpx`、`typer`、`jinja2`、`pytest`、`ruff`。初始化 `pyproject.toml`、`src/yasa_agent/`、`artifacts/` 和 CLI entry point `yasa-agent`，生成并提交锁文件，验证 `uv lock --check && uv sync --locked && uv run yasa-agent --help`
- [x] 1.2 按 design 第 3 节实现 Pydantic v2 全部契约，包括 `RunStatus`、`VerdictStatus`、`RuleManifest`、`TraceHop`、`NormalizedFinding`、`SliceSummary`、`ContextSlice`、`EvidenceCitation`、`ChecklistItem`、`AuditVerdict`、`ScanDiagnostics`、`RunTelemetry` 及完整唯一版本根 `AuditReport`（`1.0-draft`）。实现 `src/yasa_agent/config.py`，导出 JSON Schema，测试成功、部分完成及诊断样例往返和 `CLI > 环境变量 > YAML > 默认值` 优先级，执行 `uv run pytest tests/test_models_config.py`
- [x] 1.3 编写初始版本化可变资产包：`artifacts/rules/python_mvp_cwe.json`（覆盖 CWE-78 命令注入、CWE-22 路径遍历、CWE-918 SSRF 常用 Python Sink 与示例 Sanitizer）以及 `artifacts/playbooks/prefilter_v1.md`、`artifacts/playbooks/critic_v1.md`（明确先证伪 5 维度与禁止生成利用载荷约束）；补充规则/模板加载与 SHA-256 指纹校验单测并执行 `uv run pytest tests/test_artifacts.py` 通过

## 2. 确定性 YASA Python 执行适配层（`yasa-python-runner`）

- [x] 2.1 在目标外构建物理隔离临时副本，测试默认排除与范围覆盖，始终排除 `.git/`、`.yasa-cache/` 和报告输出。校验复制及回映路径边界，跳过越界、断裂或循环链接并记录 `skipped_symlinks`。分别在成功、失败、超时前后比较原仓文件清单及内容指纹，执行 `uv run pytest tests/test_runner_staging.py`
- [x] 2.2 实现 `YasaPythonRunner` 进程管理，为所有 `yasa` 调用指定独立可写临时 `cwd`，检查工具权限、`start_new_session=True`、引擎内部 `YASA_EP_MEM_LIMIT_DELTA_MB` 注入及记录、超时、有界日志和清理诊断。用模拟子进程测试正常退出、异常、忽略终止信号、`SIGTERM -> SIGKILL -> waitpid` 回收与无目录污染，执行 `uv run pytest tests/test_yasa_runner.py`。在 WSL2 独立临时目录真跑复验设计证据表，记录工具版本、内存参数实际行为、日志及两类产物字段，未确认项如实标注
- [x] 2.3 用入库脱敏样例 `tests/fixtures/` 验证 SARIF、`scan_summary.json` 和解析失败日志的归一化、五元组去重与 `finding_id` 一致性及 `duplicate_count`。覆盖有效零条、解析失败 `PARTIAL` 与产物均缺失、损坏、矛盾或结果无法确认的 `INVALID_OUTPUT`，执行 `uv run pytest tests/test_sarif_normalizer.py`

## 3. Python AST 最小上下文切片器（`ast-context-slicer`）

- [x] 3.1 实现基于 Python `ast` 的跨文件跳点切片器：按 `codeFlows` 跳点定位最小外层函数/类方法、收集所在文件相关 `import`、保留覆盖跳点的外层控制流条件头及行号映射，支持模块顶层跳点窗口；验证装饰器、`async def`、类方法、模块顶层与超长函数（>120 行）的行号及省略区标注，不要求片段独立解析。执行 `uv run pytest tests/test_ast_slicer.py` 通过
- [x] 3.2 实现单告警 12,000 字符硬上限（优先保留 Source 与 Sink 帧并标记 `truncated=true`）以及源文件语法错误/编码异常时的行窗口纯文本兜底（`fallback_mode="line_window"`）；测试预算边界、语法与编码失败、字符数、Token 估算、压缩比及回退标志并执行 `uv run pytest tests/test_ast_slicer_fallback.py` 通过

## 4. 标准 OpenAI-Compatible 分层模型网关（`tiered-model-gateway`）

- [x] 4.1 实现基于 `httpx` 的标准 OpenAI-Compatible `POST /chat/completions` JSON 客户端与分层路由器（`fast`/`strong` 层级、支持 `base_url`/`api_key` 对接 Magpie 或任意标准 API、429/5xx/超时指数退避重试与多端点 Fallback 降级链）；使用 mock HTTP transport 编写单测验证空响应、截断、限流切换、5xx、超时与全失败报错，执行 `uv run pytest tests/test_gateway_routing.py` 通过
- [x] 4.2 实现请求预算管理与 Pydantic JSON Schema 校验，验证 Markdown 围栏剥离，格式修复最多 2 次。用 mock 验证每次真实请求（含传输重试、Fallback、Schema 修复、重审）计入 `max_llm_calls`，请求前预留 `estimated_prompt_tokens + max_output_tokens`，检查在途额度与 `max_total_tokens`，按 `usage` 结算，缺失时非零估算。覆盖 `actual/mixed/estimated/none`、拒发与熔断，执行 `uv run pytest tests/test_gateway_schema_budget.py`
- [x] 4.3 实现 SQLite 缓存并验证唯一键 `sha256(repo_fingerprint | rule_bundle_hash | finding_id | stage | playbook_hash | resolved_model_id | prompt_params_hash | schema_version)`。覆盖过滤清单指纹、脏工作树、非 Git 目录、同层切换模型失效、参数与规则变更、命中零新增费用，断言缓存与日志无 API Key 或认证头，执行 `uv run pytest tests/test_gateway_cache.py`

## 5. 不可变状态机、逆向反证 Critic 与证据验真（`falsification-audit-pipeline`）

- [x] 5.1 实现确定性源码证据验真器（`EvidenceVerifier`）：校验每条 `EvidenceCitation` 的文件存在性、行号有效范围及 ±2 行容差内的符号/片段真实匹配，记录 `hallucination_rejected` 标志；补充路径不存在、越界行号、虚假符号拦截单测并执行 `uv run pytest tests/test_evidence_verifier.py` 通过
- [x] 5.2 实现状态机异常处理，用 mock 网关验证诊断流转。只有扫描 `COMPLETED` 且有效空结果才正常短路，`INVALID_OUTPUT`、`ENGINE_ERROR`、`TIMED_OUT` 单独报告。`ModelGatewayError` / `SCHEMA_VALIDATION_FAILED` 记单条 `LLM_ERROR`。断言它与 `BUDGET_SKIPPED` 的可空字段、`error_reason`、运行级 `PARTIAL`、其他条目保留、`verification_status` 和 `hallucination_rejected_count` 按条计数，执行 `uv run pytest tests/test_audit_pipeline.py`

## 6. CLI 入口与自包含审计报告（`audit-cli-reporting`）

- [x] 6.1 从 `AuditReport` 导出 `audit_report.json`（`1.0-draft`）、`audit_report.md` 与离线 `audit_report.html`。核验摘要、2 分钟清单、异常与覆盖警示、分层账单，测试 Jinja2 `autoescape=True` 防 XSS、Markdown 围栏与原始 HTML 转义、模拟凭据及认证头脱敏，执行 `uv run pytest tests/test_reporting.py`
- [x] 6.2 实现 CLI，在 `README.md` 说明 Linux/WSL2 配置和离线自检。验证 `yasa-agent doctor` 和 `audit` 的退出码 0/1/2/3/4/5 及写入失败优先级。测试默认离线、`--offline`、显式 `--check-api`（mock HTTP）、参数冲突、免 Key 本地端点、缺失依赖、独立临时 `cwd` 与目标及调用目录零新增 `logs/`，检查输出文件与终端脱敏，执行 `uv run pytest tests/test_cli.py`

## 7. 端到端验收与归档前冻结

- [x] 7.1 **必过 · 离线确定性回归**。固定入库脱敏 fixture、模拟引擎和 mock 网关，无需真实工具、网络或密钥。核对完整、部分完成及失败报告、重复运行缓存与账单。执行完整 `uv run pytest` 和 `uv run ruff check .`，两者均须通过
- [x] 7.2 **必过 · 本地 WSL2 真实 YASA 集成**。用独立临时工作目录和 mock 网关，在合成多文件 FastAPI 样例与含解析失败样本的真实开源 Python 切片上核验原仓指纹不变、零新增 `logs/`、解析失败披露、内存参数记录、超时回收和离线 HTML / Markdown 可读性。留存脱敏验收记录，不依赖真实模型服务
- [x] 7.3 **可选在线实验记录与必做版本冻结**。真实 OpenAI-Compatible API / Magpie 联调可跳过，若执行则记录模型、耗时、Token 成本与结果摘要。失败或跳过均不阻塞离线回归或归档。7.1 与 7.2 均通过后，归档前必须将 `AuditReport.schema_version` 默认输出冻结为 `"1.0"`，同步 JSON Schema 和样例，复跑 `uv run pytest tests/test_models_config.py tests/test_reporting.py`。仅在完成冻结后勾选本项

## Workflow follow-up

- 两项必过门禁通过且版本冻结后，按 OpenSpec 流程归档 `mvp-static-audit-core` 并同步主 specs。
- 后续 Change 2 使用冻结的对外契约。
