# Tasks

## 1. 契约、白名单清单读取与锚点验真（叶模块与单元测试）

- [x] 1.1 新增纯叶模块 `src/yasasa/recon/schemas.py`（仅依赖标准库、`pydantic` 与 `yasasa.security`），定义 `RULE_OVERLAY_SCHEMA_VERSION = "rule_overlay_v1"`、`RuleOverlay`、`OverlaySourceRule`、`OverlaySinkRule`、`OverlaySanitizerRule`、`OverlayEntrypointRule`、`RuleOverlaySummary`、`serialize_rule_overlay()`（含 `extra="forbid"`、`strict=True`、数量上限 `20/30/20/20` 与合计 `<= 60`、`64 KiB` 字节上限、CWE/标识符正则校验、非占位 `rationale` 校验及 `python/javascript/go/java/php` 前向兼容枚举）及 `tests/test_recon_schemas.py`；运行 `uv run pytest tests/test_recon_schemas.py` 验证合法往返及各类超限/缺失/占位/未脱敏凭据拒绝。
- [x] 1.2 新增 `src/yasasa/recon/manifest.py` 实现 Stage 0 专用只读白名单清单发现与读取（`discover_manifest_files()`、`read_project_manifest()`，复用 `dir_fd + O_NOFOLLOW + fstat`、`via_symlink=False`、敏感文件名排除、单文件 `64 KiB` / 累计 `256 KiB` 上限与 `redaction_v3`，不改动 `StagingView.model_accessible_files` 与 `ACCESS_POLICY_VERSION`）及 `tests/test_recon_manifest.py`；运行 `uv run pytest tests/test_recon_manifest.py` 验证 `pyproject.toml`/`package.json`/`go.mod` 允许读取而 `.env`/`config/secrets.yaml`/仓内符号链接均返回 `DENIED_POLICY`。
- [x] 1.3 新增 `src/yasasa/recon/verifier.py` 实现 `RuleOverlayVerifier`（复用 `safe_read_file_bytes`、`dir_fd + O_NOFOLLOW + 262_144`、±2 行容差核验 `anchor_file:anchor_line` 与 `anchor_symbol_or_quote` 在 `model_accessible_files` 内）及 `tests/test_recon_verifier.py`；运行 `uv run pytest tests/test_recon_verifier.py` 验证真实锚点通过、幻觉路径/越界行/失配符号/未授权文件均被拒绝且 `RedactionError` 穿透中止。

## 2. 确定性规范合并与 Runner 接入

- [x] 2.1 新增 `src/yasasa/recon/merge.py` 实现 `merge_rule_overlay(base_bundle, overlay) -> RuleBundle` 与 `compute_rule_overlay_hash(overlay)`（去重、规范键升序排序、产出 `effective_rule_bundle_hash`、`rule_manifest.rule_files` 仅含逻辑名 `"rule_overlay.json"` 不含宿主临时路径，并对未验证的自定义 `entrypoints` 形态提供安全跳过与计数），配套 `tests/test_recon_merge.py`；运行 `uv run pytest tests/test_recon_merge.py` 验证不同顺序输入产出逐字节一致的 `merged_rules.json` 与哈希且 `artifacts/rules/` SHA-256 零改动。
- [x] 2.2 在 `src/yasasa/runner/executor.py` 与 `src/yasasa/runner/sharding.py` 为 `run_scan()` 和 `run_sharded_scan()` 增加可选 `rule_bundle_override: RuleBundle | None = None` 参数（未传时行为零变化），并补测 `tests/test_runner_overlay_override.py`；运行 `uv run pytest tests/test_runner_overlay_override.py` 验证合并规则正确写入 `work_dir/merged_rules.json` 且不泄漏临时目录路径。

## 3. Stage 0 有界侦察 Agent 与 Playbook

- [x] 3.1 新增 `artifacts/playbooks/recon_v1.md`（不修改既有 `critic_v1.md`/`prefilter_v1.md`，且不改变既有 `DEFAULT_PLAYBOOK_RELATIVE_PATHS` 下默认 `playbook_hashes` 契约），明确只读侦察优先级（目录与清单 → 框架导入/装饰器 → HTTP/子进程/文件 I/O 包装函数 → 谨慎保守的 Sanitizer 规则）、防御性静态边界与禁止占位说明；通过 `uv run pytest tests/test_recon_agent.py` 中的 Playbook 加载与哈希测试验证。
- [x] 3.2 新增 `src/yasasa/recon/agent.py` 实现 `BoundedRepoReconAgent`，复用不可变 `BoundedAgentLoop`（`loop_v3`）、`BudgetTracker`、`StagingFileSandbox`、`redaction_v3`、信任域锁定与可选 `GatewayCache`（`stage="RULE_RECON"`，写前验真、无 Fallback/混合模型、命中后重新执行 `RuleOverlayVerifier` 复验），暴露 5 项既有只读工具 + `read_project_manifest` + `submit_rule_overlay`；在 `tests/test_recon_agent.py` 覆盖正常收敛、锚点首次幻觉后 1 次修复重审、二次失败优雅回退 `FALLBACK_BASE`、超步/预算熔断/缺 `strong` 端点回退、`RULE_RECON` 缓存命中复验及 `RedactionError` Fail-Closed 穿透，运行 `uv run pytest tests/test_recon_agent.py` 全过。

## 4. 状态机编排、缓存隔离与配置/CLI/报告发布

- [x] 4.1 在 `src/yasasa/config.py` 与 `src/yasasa/eval/config.py` 新增 `rule_overlay_mode: Literal["off", "auto"] = "off"` 与 `recon_max_steps: Annotated[int, Field(ge=1, le=12), Strict()] = 6`（同步更新 `_STRICT_INT_KEYS` 与 `_INT_SETTINGS_KEYS` 保证 `doctor --config` 兼容混合 YAML 且严拒 `bool`/越界/未知字段），补测配置优先级与 `doctor --config` 校验；运行 `uv run pytest tests/test_config.py tests/test_change6_e2e_offline.py -k "config or doctor"`（或对应新增用例）。
- [x] 4.2 在 `src/yasasa/pipeline/state_machine.py` 接入可选 `RECON` 阶段（`INIT -> [RECON] -> SCAN -> SLICE -> PRE_FILTER -> CRITIC -> VERIFY_EVIDENCE -> REPORT`）：`auto` 且非 `--offline` 时运行 Stage 0 并记录互斥 `stage_timings_ms["RECON"]`，将通过验真的 `rule_overlay.json` 仅写入运行隔离临时目录（`finally` 清理，不提前创建 `<output_dir>/<run_id>/`）；非空 overlay 生效时向 `compute_finding_rule_hash()` 传合并后规则并向 `extra_cache_parts` 注入 `rule_overlay_hash`（`off`/回退时省略以保留历史缓存键）；补测 `tests/test_pipeline_rule_overlay.py` 并运行 `uv run pytest tests/test_pipeline_rule_overlay.py` 验证状态流转、缓存隔离、回退继续 `SCAN` 与 `RedactionError` 中止。
- [x] 4.3 在 `src/yasasa/report/__init__.py` 为 `write_reports()` 新增可选叶回调 `overlay_builder: Callable[[], str] | None = None`（在 `run_dir.mkdir(exist_ok=False)` 与展示文件写出之后、`audit_report.json` 之前通过 `_stage_and_replace()` 原子发布 `<output_dir>/<run_id>/rule_overlay.json`，经符号链接、脱敏与 `contains_unredacted_credential()` 复检，不引入执行层依赖），并在 `src/yasasa/cli.py` 暴露 `--rule-overlay`、`--recon-max-steps` 与终端摘要 overlay 状态/条数/回退原因；补测 CLI 参数拦截、原子发布顺序与写失败退出 5，运行 `uv run pytest tests/test_report_imports.py tests/test_pipeline_rule_overlay.py` 验证隔离与发布顺序全过。

## 5. 离线确定性回归门禁（必过门禁）

- [x] 5.1 运行完整离线确定性回归与静态检查门禁：`uv run pytest`、`uv run ruff check .`、`uv run mypy src`，重点确认 `tests/test_change6_e2e_offline.py` 中 6 份冻结 Schema SHA-256 零改动、`tests/test_report_imports.py` 隔离零退化、`artifacts/rules/` 文件字节未变，且默认 `rule_overlay_mode="off"` 与 `--offline` 下 LLM 调用数为 0。

## 6. 受控 A/B 验证实验（离线模拟必过 + 在线实验可选）

- [x] 6.1 **【离线必过门禁】** 在 `tests/test_rule_overlay_ab_offline.py` 构造模拟 `mcp_bridge.py:75`（`httpx.AsyncClient.get`）的迷你靶仓与 Mock HTTP 响应，离线验证 `--rule-overlay off`（基础规则仍缺 `httpx.AsyncClient.get`）对比 `--rule-overlay auto`（Stage 0 产出锚点通过的 `rule_overlay_v1` 并注入 `merged_rules.json`），运行 `uv run pytest tests/test_rule_overlay_ab_offline.py` 全过。
- [x] 6.2 **【可选在线实验】** 使用本地已配置的 OpenAI-Compatible 端点与真实 `yasa` 二进制对 `crawl4ai/deploy/docker/` 执行受控 A/B 对比（输出至独立目录，不修改 `artifacts/rules/`）：基准组 `--rule-overlay off` vs 实验组 `--rule-overlay auto --recon-max-steps 6 --runtime-diagnostics`，核验 (a) 实验组是否在 `rule_overlay.json` 正确锚定并补齐 `httpx.AsyncClient.get`（对应基线漏报点 `mcp_bridge.py:75`）、(b) YASA 对合并后规则（含可选 `entrypoints`）的接受度与告警差异、(c) 总 Token 增量、耗时与误报率变化，将实测结论记录为后续是否保持默认 `off` 的依据。
  - **实测记录（`crawl4ai/deploy/docker/`，YASA v0.3.3）**：
    - Arm A（`--rule-overlay off`，run `1f1550fdb92545b3`）vs Arm B（`--rule-overlay auto`，run `5181db21a4eb4106`）：均 `COMPLETED`（`exit=0`、`0` parse failures）。
    - `RuleOverlay=APPLIED`（耗时 `33.9s`），`Sinks matched: 171 -> 179 (+8)`。
    - 自主发现并锚定：`httpx.AsyncClient.get`（`mcp_bridge.py:75`）、`httpx.AsyncClient.request`（`mcp_bridge.py:77`）、`os.open`（`artifacts.py:91`）、source `arguments`（`mcp_bridge.py:157`），以及 `3` 条默认安全跳过的自定义 `entrypoints`。
    - 零串缓存验证：Arm A `0/4` vs Arm B `0/5` cache hits。
    - 后续收敛：`merge.py` 已按 YASA 官方规则示例（`example-rule-config/*.json`）将 `scopeFile` / `scopeFunc` 归一化为 `"all"` 或带前导 `/` 的源码根相对路径（如 `"/deploy/docker/mcp_bridge.py"`），并修正 `include_entrypoints=True` 下的 `{attribute, filePath, functionName}` 结构（默认仍保持 `include_entrypoints=False`）。

## Workflow follow-up

- 完成必过离线门禁（第 1~5 组与 6.1）及人工审阅后，决定是否归档本变更并按 `openspec-archive-change` 执行同步与归档。
- 若 6.2 在线 A/B 验证表明 `entrypoints` 在当前 YASA 版本存在字段兼容限制，则在独立小迭代中收敛 `merge.py` 映射或记录观察结论。
