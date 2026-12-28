# Tasks: Real-World Audit Precision, Attack-Surface Ranking, and Convergence Hardening (Change 7)

## 1. Channel B 轻量降噪、软风险分级、分层攻击面排序与资源预算闭合

- [x] 1.1 在 `src/yasa_agent/runner/sink_fallback.py` 中升级 `_match_py_sink`（仅对 HTTP/SSRF 类 3+ 段实例方法规则应用极简字典接收者黑名单，保留 `pathlib.Path.*`、`urllib.request.urlopen` 与非常规变量名 HTTP 客户端），修复 `_py_call_has_non_constant_arg` 死代码并实现 4 档软风险子分级（含 `["/bin/sh", "-c", ...]` 跨平台 basename、动态可执行文件、动态 `shell=`、`args=` 关键字、JS `{ shell: "/bin/sh" }`、`Path.open("w")` 与 `fs.promises.writeFile`）；补充单元测试验证 `uv run pytest tests/test_sink_fallback.py` 全绿。
- [x] 1.2 在 `src/yasa_agent/runner/sink_fallback.py` 中实现跨平台规范化与分词化 0-Token 攻击面热度分档（先判 `_is_low_priority_path` 得 `surface_rank=2`，再判分词与线性入站特征得 `0`）、生产/低优分层两阶段单文件多样性配额（生产池先完成 `<= 2`/文件 + 余量回填，再按需补低优池），并向 `sandbox.read_text()` 透传 `max_remaining_scan_bytes` 严守累计 `2 MiB` 与 500 文件尝试上限及协作式 `2.0s` 超时；在 `tests/test_sink_fallback.py` 补充 `dulwich` 风格混合仓排序、生产池防低优挤占、`author.py` 防误抬升及 2 MiB / 模拟时钟边界测试，验证 `uv run pytest tests/test_sink_fallback.py` 全绿。

## 2. 有界循环尾步协议闭合与默认步数扩容

- [x] 2.1 在 `src/yasa_agent/agent/types.py` 与 `src/yasa_agent/agent/loop.py` 中升级 `AGENT_LOOP_VERSION = "loop_v3"`，新增 Persona 无关的 `AgentLoopConfig.final_step_prompt_hint` 与显式布尔位 `last_step_was_verifier_repair`，尾步（`max_steps > 1` 且非修复轮）按 `messages[-1]["role"] != "user"` 追加或浅拷贝合并至末条 `user` 正文（杜绝 `user -> user` HTTP 400）；更新 `tests/test_bounded_agent_loop.py`（含 `:89` `loop_v3` 及单步、并行工具、双类修复反馈、`non_tool_hint` 合并、`INVALID_SCHEMA`、预算熔断与 `RedactionError` 穿透矩阵），并核验 `tests/test_fast_locator.py` 与 `tests/test_rsi_agent_patcher.py` 协议兼容，运行 `uv run pytest tests/test_bounded_agent_loop.py tests/test_fast_locator.py tests/test_rsi_agent_patcher.py` 全绿。
- [x] 2.2 将 `src/yasa_agent/config.py` 中 `Settings.critic_max_steps` 与 `src/yasa_agent/pipeline/agent_critic.py` 中 `BoundedCriticAgent.max_steps` 默认值由 `5` 调整为 `8`，同步更新 `src/yasa_agent/cli.py` `--critic-max-steps` 帮助文本与 `README.md`；在 `tests/test_models_config.py` 与 `tests/test_eval_config.py` 补充默认值 `8` 与 `CLI > env > YAML` 覆盖优先级及配置指纹测试，验证 `uv run pytest tests/test_models_config.py tests/test_eval_config.py tests/test_cli.py` 全绿。

## 3. 双模式轻量防占位守卫、验真后写缓存与幻觉语义隔离

- [x] 3.1 在 `src/yasa_agent/pipeline/verifier.py` 中升级 `VERIFIER_VERSION = "verifier_v2"` 并实现轻量两级 `check_verdict_substance(falsification_summary, remediation_suggestion, *, status)`（硬拦字面占位符/纯标点/`< 4` 有效字符，对 `FALSE_POSITIVE` 修复栏放行 `"N/A"`/`"None"`/`"无"` 且绝不误杀正常短结论与 SQL `"placeholders (?)"`）；在 `src/yasa_agent/pipeline/agent_critic.py` 中升级 `_AGENT_PROMPT_VERSION = "agent_prompt_v3"`、注入审计专属 `final_step_prompt_hint` 与初始禁占位说明、分离 `citation_rejected_once` 与 `STUB_SUMMARY_REJECTED`（不污染 `hallucination_rejected`）、并在首次提交与缓存命中复验双路径接入；补充测试验证 `uv run pytest tests/test_agent_critic.py tests/test_verifier_slice.py` 全绿。
- [x] 3.2 在 `src/yasa_agent/gateway/client.py` 中为 `call_structured()` 增加可选 `store_in_cache: bool = True` 与显式持久化方法，在 `src/yasa_agent/pipeline/state_machine.py` 的 `single_shot` Critic 路径（保留 `PRE_FILTER` 独立语义不变）接入 `check_verdict_substance()` 与**业务验真通过后再写缓存**及缓存命中复验，确保 `agent` 与 `single_shot` 双模式均不放行、不缓存占位或失实结论，且 `RedactionError` 全链路 Fail-Closed；补充双模式首次/重审/失败禁写/缓存命中与 `PRE_FILTER` 回归测试，验证 `uv run pytest tests/test_audit_pipeline.py tests/test_gateway_cache.py tests/test_eval_cli.py tests/test_rsi_engine.py` 全绿。

## 4. 整体验收、契约哈希锁定与可选真仓复测

- [x] 4.1 【必过门禁 · 离线全量回归、6 份冻结 Schema 哈希锁定与代码风格】更新 `tests/test_change6_e2e_offline.py`（`:111` `loop_v3` 并新增 `audit_report_v1.2.schema.json` 与 `eval_report_v1.1.schema.json` 固定 SHA-256 断言，实现全部 6 份冻结 Schema 字节零改动强锁定），运行 `uv run pytest --ignore-glob='tests/*_wsl_integration.py'`（核对 `passed > 0`、`failed == 0`、`skipped == 0`）、`uv run ruff check .`、`uv run ruff format --check src tests` 及 `openspec validate "realworld-audit-precision-and-ranking" --strict` 全部通过。
- [x] 4.2 【必过门禁 · WSL2 真机 YASA 集成】在 WSL2 Linux 原生环境运行 `uv run pytest tests/test_change6_wsl_integration.py`（核对实际执行 `passed > 0`、`failed == 0`、`skipped == 0`），并确认 `pgrep -a yasa` 无本次残留孤儿进程（无匹配退出码 1 视为干净）。
- [x] 4.3 【可选实验 · 在线真实开源仓复测】在本地兼容网关可用时，分别对 `dulwich/dulwich`（验证 `web.py`/`server.py`/`client.py`/`archive.py` 进入候选池且零 `handlers.get` 假 SSRF）与 `claude-agent-acp/src`（验证默认 8 步自主追完 `findTranscript` 且零 `"placeholder"` 占位通过）复跑 `yasa-agent audit`，记录前后对照数据至 `docs/benchmarks/change7_realworld_report.md`。

## Workflow follow-up

- 所有必过门禁通过后归档 Change 7（同步 3 份增量规格至 `openspec/specs/`，复核主规格无退化并校验 `openspec validate --specs --strict` 13/13 全绿），更新 `docs/roadmap.md`。
