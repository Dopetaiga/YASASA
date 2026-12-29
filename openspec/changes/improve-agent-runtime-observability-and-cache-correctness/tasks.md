# Tasks

在 Linux/WSL2 工作树根目录执行，单项预计不超过两小时。第 1–6 组为离线必过项，第 7 组只在具备条件时执行。新增测试使用合成数据，禁止依赖本机实跑目录。

## 1. 第一阶段 · 严格缓存读写

- [x] 1.1 在 `tests/test_agent_critic.py` 增加含非空 `read_file_lines` 区间的最小会话，先确认严格回读出现 `tuple_type`，再局部修复 JSON 整数对适配。用 `.venv/bin/pytest -q --ignore-glob='tests/*_wsl_integration.py' tests/test_agent_critic.py tests/test_models_config.py` 验证 null、合法对、倒序、错误长度、布尔和字符串，区分 `info.mode` 的 JSON 数组和预解码 Python dict（严格模式只接受 tuple），保留内部文本适配与报告约束。
- [x] 1.2 在 `GatewayCache` 内用 `_lock` 保护 `read_invalid`、`write_invalid`、`excluded` 及命中计数。用 `.venv/bin/pytest -q --ignore-glob='tests/*_wsl_integration.py' tests/test_gateway_cache.py tests/test_agent_critic.py` 验证读坏仅一条 `READ_INVALID`、一次 miss，空查与策略排除独立，错误映射为 `invalid_json|tuple_type|schema`，禁记原文。
- [x] 1.3 统一网关有效输出限额解析及 Critic 参数摘要，启用定位时按 `agent_critic.py:183` 的同域 `matching_fast[0]` 取身份、推理参数和上限。用 `.venv/bin/pytest -q --ignore-glob='tests/*_wsl_integration.py' tests/test_gateway_tools.py tests/test_agent_critic.py tests/test_fast_locator.py` 验证默认与等值覆盖同键，父级或有效子级限额、完整初始内容、路由和策略变更失效，诊断开关不影响键。
- [x] 1.4 用临时 SQLite 冷写、关闭重开、禁止发送的传输桩回放，断言非空行区间、历史标记、轨迹、当前引用和防占位复验、零新增请求及结算。用 `.venv/bin/pytest -q --ignore-glob='tests/*_wsl_integration.py' tests/test_agent_critic.py tests/test_fast_locator.py tests/test_audit_pipeline.py` 同测复验失败、混合、回退、降级禁写及 PRE_FILTER 独立性。
- [x] 1.5 让 Agent 写前校验和 `persist_structured_cache()` 对称捕获 `ValidationError`。用 `.venv/bin/pytest -q --ignore-glob='tests/*_wsl_integration.py' tests/test_gateway_cache.py tests/test_gateway_schema_budget.py tests/test_agent_critic.py` 断言一次 `WRITE_INVALID`、旧行和本次有效结果保留、脱敏异常穿透。

## 2. 第一阶段 · 请求、循环与定位

- [x] 2.1 在 `Usage` 添加 `is_retry: bool`、`cached_tokens: int | None`，保留结束原因和有效上限。仅按原始实报 `type(x) is int` 且 `0 <= cached_tokens <= prompt_tokens <= total_tokens` 校验，拒绝布尔和合成 prompt。执行 `.venv/bin/pytest -q --ignore-glob='tests/*_wsl_integration.py' tests/test_gateway_schema_budget.py tests/test_gateway_tools.py` 覆盖缺失、零、超界、估算、length 和未知结束原因。
- [x] 2.2 按发送标记重试，经 `SettlementListener` 传递结算。`call_structured` 的 schema 修复新建 `call_id`，重置 `retry_index=0` 并保留 `fallback_index`。用 `.venv/bin/pytest -q --ignore-glob='tests/*_wsl_integration.py' tests/test_gateway_routing.py tests/test_gateway_schema_budget.py tests/test_eval_isolation.py` 断言超时、429、同域回退、预算拒发及离线锁，次数和 Token 与唯一账本一致。
- [x] 2.3 在 `agent/types.py`、`agent/loop.py` 补齐实际轮数，在 `LoopProtocolError`、`VERIFIER_FAILED`、`MAX_STEPS_EXCEEDED` 出口传 `trust_domain=active_domain`。执行 `.venv/bin/pytest -q --ignore-glob='tests/*_wsl_integration.py' tests/test_bounded_agent_loop.py tests/test_rsi_agent_patcher.py` 覆盖空轨迹、六类终止、尾步与预算异常，通用循环不改变进化行为。
- [x] 2.4 将定位诊断传到父级，按结算范围统计子请求，在预算抛出前保留已发生数据。用 `.venv/bin/pytest -q --ignore-glob='tests/*_wsl_integration.py' tests/test_fast_locator.py tests/test_agent_critic.py` 检查无同域、空轨迹超时、超步、合法提交、回退与脱敏异常，定位不可用不计裁剪，零请求时 `used_fallback_or_mixed=False` 且 `degraded=True`。
- [x] 2.5 在 Critic 映射中分离历史验真拒绝、历史引用拒绝和最终状态。运行 `.venv/bin/pytest -q --ignore-glob='tests/*_wsl_integration.py' tests/test_agent_critic.py tests/test_evidence_verifier.py tests/test_advisory_drafts.py` 验证修复通过、重审中断、仅占位失败与历史拒绝禁止披露，回放 `had_hallucination_rejection=False` 时 `verifier_rejected_once=None`。

## 3. 第一阶段 · 裁剪和时间核对

- [x] 3.1 在 `code_tools.py:628–642` 与 `fast_locator.py:376,402` 逐字段脱敏后序列化，含空片段 `else`，复测完整封套。在构造 `ToolTraceStep` 前统一成功裁剪状态及多重原因。执行 `.venv/bin/pytest -q --ignore-glob='tests/*_wsl_integration.py' tests/test_readonly_code_tools.py tests/test_fast_locator.py` 覆盖 120/121 行、4,000/4,001 字符、转义膨胀和真实错误，断言可解析且无成功 `OK + truncated`。
- [x] 3.2 在整轮交付处记录最终字符数和状态。执行 `.venv/bin/pytest -q --ignore-glob='tests/*_wsl_integration.py' tests/test_bounded_agent_loop.py` 验证 16,000 字符上限、批量跳过、重复调用、执行后替换保留原 `ok`、耗时和原因并追加 `TURN_LIMIT`，以及 1:1 调用闭合。
- [x] 3.3 在 `readonly_handler` 内层 `try/finally` 以 `time.monotonic_ns()` 累加，预算异常在计时后收口。用整次调查减验真纳秒计算 Critic 时间。执行 `.venv/bin/pytest -q --ignore-glob='tests/*_wsl_integration.py' tests/test_audit_pipeline.py tests/test_agent_critic.py tests/test_bounded_agent_loop.py`，用假时钟复核 CRITIC 153 ms 与验真 7 ms，含定位、预算中断和带旧耗时的缓存回放。
- [x] 3.4 将 CLI 的 `_elapsed_ms_since` 及所有起点、状态机各阶段改为整数单调纳秒，累计后统一 `// 1_000_000`。运行 `.venv/bin/pytest -q --ignore-glob='tests/*_wsl_integration.py' tests/test_cli.py tests/test_eval_cli.py tests/test_audit_pipeline.py`，验证亚毫秒示例、扫描间隙归入 `unattributed_ms`、阶段和不超过采样值且不会因取整退出 5。
- [x] 3.5 在 `_exec_read_lines`、`_exec_read_symbol` 按脱敏和 JSON 转义后长度预算。用 `.venv/bin/pytest -q --ignore-glob='tests/*_wsl_integration.py' tests/test_readonly_code_tools.py` 验证控制字符、引号、反斜杠及脱敏膨胀，确保封套和轨迹一致。

## 4. 第一阶段 · 附件与比较来源

- [x] 4.1 实现有界采集器，将 1.0 模型、`ComparisonProvenance` 和序列化器置于 `yasasa.runtime_diagnostics` 纯叶模块（仅标准库、`pydantic`、`yasasa.security`）。脱敏跳过 `Literal`，最终 JSON 经 `contains_unredacted_credential()` 复检。新增并运行 `.venv/bin/pytest -q --ignore-glob='tests/*_wsl_integration.py' tests/test_runtime_diagnostics.py`，往返规格样例，拒绝未知字段、异常类型和编号错配，覆盖 4,096 条、UTF-8 `2 * 1024 * 1024` 字节边界、128 字节头部余量与整条舍弃后计数进位、模拟敏感值零残留。
- [x] 4.2 在 audit 执行入口贯通会话、定位、观察、缓存和请求的运行内编号。用 `.venv/bin/pytest -q --ignore-glob='tests/*_wsl_integration.py' tests/test_runtime_diagnostics.py tests/test_security_redaction.py` 核对仅进入 `investigate` 才建会话，含回放及中途预算失败。预筛淘汰、`single_shot`、离线与事前跳过无会话，非循环真实请求 `session_id=null`，拒发无请求，无提示、路径、源码、凭据或原始错误文本。
- [x] 4.3 扩展 `RunBudgetLedger` 的结算事件，按基线计算 `retries`、`known_cache_requests`、`cached_tokens` 差量，组装独立比较记录。用 `.venv/bin/pytest -q --ignore-glob='tests/*_wsl_integration.py' tests/test_eval_models.py tests/test_eval_baselines.py tests/test_eval_isolation.py` 验证实报 0 与未知、三类缓存分账、基线隔离、载入 manifest 的 `pure_yasa_default` 必有 `workload_hash` 及冻结结构不变。
- [x] 4.4 由 `--runtime-diagnostics` 向 `write_reports()`、`write_eval_reports()` 注入可选构建回调，展示文件后采样并发布附件。执行 `.venv/bin/pytest -q --ignore-glob='tests/*_wsl_integration.py' tests/test_cli.py tests/test_eval_cli.py tests/test_report_imports.py tests/test_reporting.py tests/test_eval_reporting.py tests/test_run_metadata.py` 核对默认文件集、采样 185 ms 与终端 189 ms、链接拒绝、写失败退出 5 和顶层 JSON 最后发布。
- [x] 4.5 在 README 说明附件版本、空值、耗时范围、缓存来源和删除影响。用 `.venv/bin/yasasa audit --help`、`.venv/bin/yasasa eval --help` 校验用法，运行 `.venv/bin/pytest -q --ignore-glob='tests/*_wsl_integration.py' tests/test_report_imports.py tests/test_outcomes.py tests/test_feedback_cli.py tests/test_disclosure_packager.py` 验证消费者无需附件。
- [x] 4.6 向 `AuditPipeline` 注入基线作用域计数回调，按区间汇总 `physical_reads`、`bytes_read`、`read_hits`、`observation_hits`。运行 `.venv/bin/pytest -q --ignore-glob='tests/*_wsl_integration.py' tests/test_eval_baselines.py tests/test_eval_isolation.py tests/test_audit_pipeline.py`，验证关闭复用仍计实际读、跨基线不串计、明细舍弃不影响聚合，保持 `RunTelemetry` 不变。

## 5. 第二阶段 · 默认关闭的独立实验

- [x] 5.1 先建立固定有序合成工作负载、确定性响应桩和独立冷暖库。新增并运行 `.venv/bin/pytest -q --ignore-glob='tests/*_wsl_integration.py' tests/test_runtime_reuse_offline.py`，确认基线重复结果一致、外网零请求、真实 offline 硬锁不被替换。
- [x] 5.2 拆分提示的稳定前缀与动态后缀。执行 `.venv/bin/pytest -q --ignore-glob='tests/*_wsl_integration.py' tests/test_agent_critic.py tests/test_audit_pipeline.py tests/test_runtime_reuse_offline.py`，断言同配置不同条目的公共前缀字节增加，后缀变更令键失效，角色、尾步、修复、外发授权与脱敏不变。
- [x] 5.3 接入运行内 LRU。传入 `loop.active_trust_domain` 和不可变 `(run_id, snapshot_id, repo_fingerprint, language, trust_domain)`，键含 `normalized_rel_path`、授权策略、沙箱限额与文件身份。执行 `.venv/bin/pytest -q --ignore-glob='tests/*_wsl_integration.py' tests/test_readonly_tools_sandbox.py tests/test_runtime_reuse_offline.py`，验证文件替换、链接、`st_ino`、`st_mtime_ns`、`st_ctime_ns` 为零或不确定时旁路、白名单变更、超时和限额。两类命中按 `st.st_size` 扣 `max_remaining_scan_bytes`，`AuditPipeline` 在 `finally` 清空。
- [x] 5.4 仅对可验证完整依赖的相同行读取复用脱敏观察。执行 `.venv/bin/pytest -q --ignore-glob='tests/*_wsl_integration.py' tests/test_readonly_code_tools.py tests/test_runtime_reuse_offline.py` 检查 64 项与 2 MiB 淘汰、去重优先、重建调用上下文、错误与 `truncated=True` 不复用、实际域不同于 `routes[0]` 时的隔离和跨快照失效。
- [x] 5.5 加入独立开关的元数据笔记。用 `.venv/bin/pytest -q --ignore-glob='tests/*_wsl_integration.py' tests/test_runtime_reuse_offline.py tests/test_evidence_verifier.py tests/test_eval_isolation.py` 验证 32 条与 512 字符、顺序和授权复查、提示计费与摘要、幻觉仍拒绝、快照切换清空。
- [x] 5.6 笔记实验验收前运行 `.venv/bin/pytest -q --ignore-glob='tests/*_wsl_integration.py' tests/test_runtime_reuse_offline.py`。断言 `legacy`、`stable`、`reuse` 同输入有效会话暖回放零请求。`notes=True` 含组合从空笔记开始，条目 1 命中不回填，条目 2 缺少冷跑笔记时改键，分别验证新键命中零请求、未命中正常发送、预算拒发和真实离线模式跳过调查，禁止旧键复用。
- [x] 5.7 运行 `.venv/bin/pytest -q --ignore-glob='tests/*_wsl_integration.py' tests/test_runtime_reuse_offline.py -s`，对基线、各单变量和组合分别重复至少三次冷暖对比。单列笔记组暖跑未命中和新增请求，计入实验成本。在实验说明中记录中位耗时、调用、三类缓存及实报覆盖率。核对结论与安全边界不变、重复读取次数及字节下降，未证明收益的选项保持关闭。

## 6. 离线集成门禁（必过）

- [x] 6.1 执行 `.venv/bin/pytest -q --ignore-glob='tests/*_wsl_integration.py'`，确认全部离线回归通过，不访问外部端点。
- [x] 6.2 执行 `.venv/bin/ruff check src tests` 和 `.venv/bin/ruff format --check src tests`，两项均须退出 0。
- [x] 6.3 执行 `.venv/bin/pytest -q --ignore-glob='tests/*_wsl_integration.py' tests/test_change6_e2e_offline.py::test_historical_frozen_schemas_byte_sha256_unchanged tests/test_models_config.py::test_report_schema tests/test_eval_models.py::test_independent_reports_and_schemas`，逐一核对 `tests/test_change6_e2e_offline.py:60–86` 的 Audit 1.0/1.1/1.2、Eval 1.0/1.1、Evolution 1.0 六项 SHA-256，不修改锁或重生成冻结文件。
- [x] 6.4 执行 `git diff --exit-code HEAD -- artifacts/schemas artifacts/rules src/yasasa/runner/sink_fallback.py` 和 `git status --short --untracked-files=all`，确认冻结文件、检测与规则逻辑无变更，未提交实跑数据或凭据。执行 `/home/dopetaiga/.bun/bin/bun /home/dopetaiga/.bun/bin/openspec validate improve-agent-runtime-observability-and-cache-correctness --strict --json`，要求零错误、零警告。

## 7. 在线冒烟复测（可选，不阻塞离线验收）

- 仅在已有授权、同域路由、独立缓存、固定输入与受控预算时，对原两组工作负载分别按原配置加 `--runtime-diagnostics` 运行冷暖两次。比较合格会话回放、降级禁写、轮数、截断、阶段与终端差值、重试和供应商缓存实报覆盖。只保留脱敏汇总，不将未知记零，不要求整次运行零调用。未执行时标注未复测。
