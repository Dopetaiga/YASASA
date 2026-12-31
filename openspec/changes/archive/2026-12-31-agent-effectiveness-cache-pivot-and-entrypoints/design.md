# Design

## Context

动机与范围见 [`proposal.md`](./proposal.md)。本设计严格基于 `main @ 3f6feba` 源码只读核实结果与 [`change10b_positive_control_report.md`](../../../docs/benchmarks/change10b_positive_control_report.md) 实测记录，不涉及 Java/Go/PHP、`tree-sitter`、`tsconfig.json paths`、`run_yasa_targeted`、`artifacts/schemas/`、`artifacts/rules/`、`runtime_diagnostics.json 1.0` 或 `loop_v3` 内核改动。

### Immutable Core 与 Mutable Artifacts 边界

- **Immutable Core（本变更只做确定性缺陷修复、契约显式版本化与安全加固，不引入自修改逻辑）**：
  - 保持 [`src/yasasa/agent/loop.py`](../../../src/yasasa/agent/loop.py)（`loop_v3`）、[`src/yasasa/runtime_diagnostics.py`](../../../src/yasasa/runtime_diagnostics.py)（`1.0`）、[`src/yasasa/runner/staging.py`](../../../src/yasasa/runner/staging.py)（`model_access_v3`）、[`src/yasasa/security/redaction.py`](../../../src/yasasa/security/redaction.py)（`redaction_v4`）与 [`src/yasasa/pipeline/verifier.py`](../../../src/yasasa/pipeline/verifier.py)（`verifier_v2`）零改动。
  - 6 份冻结 Schema（`artifacts/schemas/`）与 2 份基础规则包（`artifacts/rules/`）字节 SHA-256 锁定零改动。
  - 在纯叶模块 [`src/yasasa/caseboard/schemas.py`](../../../src/yasasa/caseboard/schemas.py) 中直接扩展 `caseboard_v1`（不建 `caseboard_v2` 兼容层），并在 [`src/yasasa/tools/sandbox.py`](../../../src/yasasa/tools/sandbox.py) 升级 `TOOL_IMPL_VERSION = "tools_v4"`（仅用于缓存键隔离）。
- **Mutable / Ephemeral Artifacts**：
  - 运行期 `rule_overlay.json`（`rule_overlay_v1`）仍仅写入目标仓外隔离临时目录并在 `finally` 清理；开启 `rule_overlay_include_entrypoints` 仅影响临时合并后的 `RuleBundle`，不写入 `artifacts/rules/`。
  - 扩样阳性对照评测结果仅输出至临时 `eval_runs/`（不提交 Git）。后续受控 RSI（Change 2 / `evolve`）仍通过独立规则/Playbook 资产演进接入，无需重构核心。

### 源码实证基线（`main @ 3f6feba`）

| 主题 | 已核实代码位置与现象 | 证据来源分类 |
| --- | --- | --- |
| 调查器缓存断链 | `investigator.py:281-318` 定义 `build_hypothesis_cache_key()`，`463-478` 计算 `cache_key` 并回传结果对象，但全文件零调用 `gateway.cache.get()` / `persist_structured_cache()` / `exclude()` | 源码直接核实 |
| `max_output_tokens` 漏传 | `investigator.py:300-307` 构造 `BoundedCriticAgent(...)` 时未透传 `max_output_tokens`，导致 `2048` 与 `8192` 可能碰撞同一缓存键 | 源码直接核实 |
| Locator 降级未追踪 | `investigator.py:625-642` 调用 `fast_locator.locate()` 后丢弃 `loc_res.degraded` 与 `loc_res.used_fallback_or_mixed`（对比 `agent_critic.py:497-501` 已追踪） | 源码直接核实 |
| `cache_hit` 硬编码 | `investigator.py:374` 与 `agent_orchestrator.py:98` 均硬编码 `cache_hit=False` | 源码直接核实 |
| `pivots=0` 摩擦点 | ① `investigator.py:436-460` 未展示父/全局剩余配额与 `OPEN` 兄弟假设（`digest.py:19-27` 仅渲染 `_CONCLUDED_STATUSES`）；② `investigator.py:418-421` 在 `depth == 1` 或配额归零时仍暴露 `propose_hypothesis`；③ 触发说明仅提及泛型 `spawn`/`Popen`/`execute`；④ `loop.py:140-141,258,345` 规定 `step == max_steps` 为 terminal-only 且禁止与终止工具混用 | 源码核实 + Task 7.3 报告（6 轮 `pivots=0`） |
| `include_entrypoints` 未接线 | `merge.py:86,155` 已实现 `include_entrypoints: bool = False` 与 `{attribute, filePath, functionName}` 输出，但 `state_machine.py:470,540` 均未透传；`config.py` / `cli.py` 无开关 | 源码直接核实 |
| `read_symbol_definition` 截断 | `code_tools.py:890-900,915-925` 对大类/长函数无条件按 `MAX_READ_LINES = 120` 切片；`577-605` 最多 3 个定义共享 `4_000` 字符封套；`165-171,850` 忽略 `Class.method` 限定名直接按裸叶名匹配且无 `original_end_line`/`next_start_line`/方法大纲；`953` 扫描触顶会附带 `RESOURCE_LIMIT` | 源码直接核实（Task 7.3 报告确认 Python/TS 空命中率 `0.0%`；「Python 5/5 截断」系父级诊断摘要，待扩样复验） |
| `early_stopped` 状态含糊 | `agent_orchestrator.py:336-340` 调用 `store.mark_early_stopped()` 后直接 `break`，剩余未调查假设保持 `status="OPEN"`、`drop_reason=null` | 源码直接核实 |

## Goals / Non-Goals

**Goals:**

1. 完成 `HypothesisInvestigator` 对 SQLite `GatewayCache` 的完整、防污染、0-Token 复验回放闭环，暖跑零请求复用且绝不串缓存或盲目重放白板状态写入。
2. 消除 `propose_hypothesis` 的不可见配额、无效工具暴露与窄触发说明，在不放宽任何硬上限的前提下促成有效 `depth=1` 派生。
3. 为 `rule_overlay_v1` 合并链路提供默认关闭、受锚点校验与缓存隔离保护的 `include_entrypoints` opt-in 开关，支持 `crawl4ai/deploy/docker` Channel A A/B 验证。
4. 在不引入 `tree-sitter` 且不放宽任何沙箱/封套上限的前提下，为 `read_symbol_definition` 提供 `Class.method` 优先匹配、真实跨度提示与超大 Python 类方法大纲。
5. 将早停后未调查假设显式收敛为 `DROPPED_EARLY_STOP`（直接扩展 `caseboard_v1`，零多版本兼容包袱），保持 `caseboard.json` 无歧义。
6. 给出可执行的 6–8 仓 Python + JS/TS 锁定 `pre-patch` 阳性对照评测矩阵与晋升门禁。

**Non-Goals:**

- 不更改 `HypothesisInvestigator` 的默认 `INVESTIGATOR_MAX_STEPS = 10`（避免单假设 Token 膨胀，通过隐藏无效工具与步骤提示消除浪费）。
- 不更改 `MAX_PIVOTS_PER_PARENT = 2`、`MAX_GLOBAL_PIVOTS = 3`、`MAX_HYPOTHESES = 24`、`MAX_ACTIVE_INVESTIGATIONS = 8`。
- 不更改 `AuditReport 1.2`、`ToolTraceStep` 或 `runtime_diagnostics.json 1.0` Schema（`CacheEvent.stage` 保持 `"CRITIC"`）。
- 不在未完成扩样在线对照前切换 `--audit-profile` 发布默认值。

## Decisions

### Decision 1：`HypothesisInvestigator` 磁盘缓存契约与写排除规则

- **数据契约**：在 `src/yasasa/pipeline/investigator.py` 新增严格 Pydantic v2 模型 `CachedHypothesisSession`：
  ```python
  class CachedHypothesisSession(BaseModel):
      model_config = ConfigDict(extra="forbid", strict=True, hide_input_in_errors=True)
      schema_version: Literal["hypothesis_cache_v1"] = "hypothesis_cache_v1"
      submission: HypothesisVerdictSubmission
      frozen_trace: list[ToolTraceStep] = Field(default_factory=list)
      had_hallucination_rejection: bool = False
  ```
- **缓存键修复与版本隔离**：
  - 将 `build_hypothesis_cache_key()` 中的 `playbook_hash` 由 `sha256(b"agent_investigator_v1")` 升级为 `sha256(b"agent_investigator_v2")`，`CacheContext.schema_version` 改为 `"hypothesis_cache_v1"`，`CacheContext.stage` 保持 `"CRITIC_AGENT"`。
  - 修复漏传参数：向 `BoundedCriticAgent(...)` 显式透传 `max_output_tokens=self.max_output_tokens` 与 `locator_max_output_tokens=None`（如后续支持独立 locator 输出上限须一并透传）。
  - `extra_cache_parts` 固定包含 `caseboard_digest_hash` 与 `hypothesis_hash`；**仅当 `rule_overlay_include_entrypoints=True` 时**追加 `"include_entrypoints": True`（默认 `False` 时省略以保持既有键语义兼容）。
- **读回放与 0-Token 复验**：
  - 在 `HypothesisInvestigator.investigate()` 启动 `BoundedAgentLoop` 前调用 `self.gateway.cache.get(cache_key, CachedHypothesisSession, primary_model, stage="CRITIC")`。
  - 命中后执行 `verify_hypothesis_evidence(...)` 与 `check_verdict_substance(...)`（严格 0 Token）：
    - 通过：返回 `HypothesisInvestigationResult(..., status=sub.status, verification_status="PASSED", cache_hit=True, pivots_spawned=0, steps_used=0, tokens_used=0, llm_calls_used=0)`，**不向 live `CaseboardStore` 写入任何历史 `record_helper_note` 或 `propose_hypothesis`**。
    - 失败：调用 `self.gateway.cache.exclude("CRITIC")`，降级返回 `status="NEEDS_REVIEW"`, `verification_status="FAILED"`, `cache_hit=True`, `hollow_redacted_downgrade=ver_res.hollow_redacted`。
  - 诊断与报告：`investigator.py` `_finish()` 发射 `cache_hit=result.cache_hit`；`agent_orchestrator.py` `map_active_results_to_audit_entries()` 透传 `cache_hit=res.cache_hit`；`HypothesisInvestigationResult` 新增 `cache_hit: bool = False`。
- **写回排除条件（任一成立即只调用 `self.gateway.cache.exclude("CRITIC")`，绝不写入）**：
  1. `cache_key is None`；
  2. `loop_out.terminated_reason != "SUBMITTED"` 或 `loop_out.payload is None`；
  3. `loop_out.mixed_model` 或 `loop_out.pinned_endpoint_index != 0`；
  4. `locator_degraded_or_fallback`（通过新增布尔追踪 `if loc_res.degraded or loc_res.used_fallback_or_mixed: locator_degraded_or_fallback = True`）；
  5. `sub.status` 属于 `DROPPED_*` 或 `ver_res.passed` 为 `False`；
  6. `pivots_spawned > 0`（防止暖跑跳过父假设的 `propose_hypothesis` 导致已发现的 `depth=1` 子假设静默丢失）。
- **关于 `record_helper_note` 的权衡**：
  - *方案 A*：排除所有调用过 `record_helper_note` 的会话 → 会导致常规审计中暖跑大量 miss，削弱缓存收益。
  - *方案 B（采纳）*：允许缓存仅产出已验真 verdict（且 `pivots_spawned == 0`）的会话，但命中时**绝不**将旧 helper note 盲目写回 live `Caseboard`。下游假设的缓存键已包含 `caseboard_digest_hash`，一旦前置假设暖跑未重写笔记导致 digest 变化，下游自动 miss 重算，严格安全无污染。
- **遥测约束**：复用 `stage="CRITIC"` 发射 `cache_events`（`MISS`/`HIT`/`STORED`/`EXCLUDED`/`READ_INVALID`/`WRITE_INVALID`），**零修改** `runtime_diagnostics.json 1.0`。

### Decision 2：受控 `Pivot` 激活方案（零放宽硬上限）

- **根因结论**：Task 7.3 全部 6 轮 `pivots=0` 并非 `store.propose_hypothesis()` 拒绝逻辑故障，而是调查器缺少可用性/配额/兄弟队列上下文、对不可派生场景仍暴露工具、且触发描述过窄。
- **改进设计**：
  1. **条件工具暴露**：计算 `parent_remaining = MAX_PIVOTS_PER_PARENT - store.pivots_for_parent(hypothesis.id)` 与 `global_remaining = MAX_GLOBAL_PIVOTS - store.global_pivots_accepted`。仅当 `hypothesis.depth == 0 and parent_remaining > 0 and global_remaining > 0` 时将 `propose_hypothesis` 加入 `tools_all` 与 `active_readonly_tools`；否则隐藏（`tools_all` 变化已自动进入缓存键哈希）。
  2. **动态配额与兄弟队列摘要**（仅在可派生时注入 Prompt，经过 `redact_text` 与控制字符/尖括号中和，硬上限 `<= 900` 字符，不挤占 `CaseboardDigest` 的 `2_500` 字符预算）：
     - 展示：`depth=0`、`parent_remaining`、`global_remaining`、`remaining_investigation_slots`（如传入 `remaining_investigations`）、以及最多 8 条当前 `OPEN`/`IN_PROGRESS` 兄弟锚点一行摘要（`file_path:line_start | vuln_class`），避免重复提议或误判已入队入口。
     - 明确提醒：必须在 `step < max_steps`（第 1–9 步）且不与 `submit_hypothesis_verdict` 混用的轮次调用；重复位置会被去重器安全拒绝而不扣配额。
  3. **扩展防御性触发场景**（替代仅提 subprocess 的旧描述）：
     - 底层执行/文件/网络/命令包装器（如 `Popen`/`spawn`/`git` 参数拼接、`open`/`send_file`、`httpx.get`）→ 派追独立未入队的公开 API 调用入口；
     - 已通过 `record_helper_note(verdict="unsafe_bypassable")` 确认可绕过的共享校验/净化函数 → 派追同仓其他独立高危调用方；
     - 调查路径/参数注入时发现同文件或同模块另一未入队高危兄弟入口（例如与 `submodule` 并列的 `Repo.clone` / `clone_from`）→ 派追 `depth=1` 独立假设。
     - **反刷屏约束**：禁止对相同 `(file, line_bucket, vuln_class)`、纯文档/测试或低风险辅助代码派生；保留 `depth <= 1`、`parent <= 2`、`global <= 3` 硬锁不变。
- **替代方案对比**：提高 `INVESTIGATOR_MAX_STEPS`（如 10 → 14）虽能给最后一步多留空间，但会线性抬高单假设 Token 上限；本设计先维持 `10` 步并通过条件暴露与第 1 步配额提示解决根因，待扩样实测后再评估是否需要调步。

### Decision 3：`rule_overlay_include_entrypoints` opt-in 接线与 YASA 集成契约

- **配置与 CLI**：
  - [`src/yasasa/config.py`](../../../src/yasasa/config.py)：新增 `rule_overlay_include_entrypoints: StrictBool = False`，加入 `_STRICT_BOOL_KEYS`（[`src/yasasa/eval/config.py`](../../../src/yasasa/eval/config.py) 的 `_BOOL_SETTINGS_KEYS` 自动继承，因此 `doctor --config` 与 `YASASA_RULE_OVERLAY_INCLUDE_ENTRYPOINTS` 严格一致）。
  - [`src/yasasa/cli.py`](../../../src/yasasa/cli.py)：`yasasa audit` 新增三态参数 `overlay_entrypoints: Annotated[bool | None, typer.Option("--overlay-entrypoints/--no-overlay-entrypoints", ...)] = None`（缺省 `None` 不覆盖 YAML/环境变量），映射至 `cli_overrides["rule_overlay_include_entrypoints"]`。
- **合并与 YASA 入口结构**（沿用 WSL2 已验证契约，[`merge.py:154-166`](../../../src/yasasa/recon/merge.py#L154-L166)）：
  - `state_machine.py:470`（`MAP`）与 `state_machine.py:540`（`RECON`）透传 `include_entrypoints=self.settings.rule_overlay_include_entrypoints`。
  - 开启时产出 YASA 原生格式：`{"attribute": ep.kind, "filePath": "/rel/posix/path", "functionName": ep.func_name}`；关闭时保持既有行为（全部写入 `skipped_entrypoints`，合并规则与哈希逐字节不变）。
  - `RuleOverlayVerifier` 继续逐条验证 `entrypoints[].file_path in model_accessible_files` 与 `anchor_file:anchor_line ± 2` 匹配，上限保持 `MAX_OVERLAY_ENTRYPOINTS = 20`、`MAX_OVERLAY_TOTAL_RULES = 60`。
- **Prompt 与缓存隔离**：
  - `BoundedMapAgent` / `BoundedRepoReconAgent` 接受可选参数 `include_entrypoints: bool = False`。仅当 `True` 时在 Prompt 附加一行简洁提示（鼓励为非标准入口框架如 MCP/FastMCP/自定义 CLI 分发器锚定 `entrypoints`），并在 `RULE_RECON` 缓存键摘要中追加 `{"include_entrypoints": True}`；为 `False` 时省略提示与键项，保证默认缓存键逐字节不变。
  - **待复验观察**：`crawl4ai/deploy/docker/mcp_bridge.py:75` 启用 `include_entrypoints=True` 后是否实际提升 YASA v0.3.3 Channel A 命中率，须在在线 A/B 实验中验证。

### Decision 4：轻量降低 `read_symbol_definition` 截断率（无 `tree-sitter`）

- **约束保留**：`MAX_SINGLE_FILE_BYTES = 262_144`、`MAX_TOOL_OUTPUT_CHARS = 4_000`、`MAX_READ_LINES = 120`、`MAX_AST_DEPTH = 64`、`MAX_AST_NODES = 10_000` 与 `StagingFileSandbox` 全部不变。
- **Schema 向后兼容扩展**：为 `read_symbol_definition` 增加可选参数 `mode: {"type": "string", "enum": ["auto", "outline", "body"]}`（缺省 `"auto"`）。
- **核心算法改进**（[`src/yasasa/tools/code_tools.py`](../../../src/yasasa/tools/code_tools.py)）：
  1. **限定名优先匹配**：若 `symbol` 含 `.`（如 `Repo.clone`），先在 Python AST 中匹配外层 `ClassDef.name == owner` 下直属的 `FunctionDef`/`AsyncFunctionDef`/`ClassDef`（`name == member`）；若命中则仅返回精确限定结果，避免混入无关同名函数挤占 `4_000` 字符封套；未命中再回退原有裸叶名扫描。
  2. **超大 Python `ClassDef` 方法大纲（`outline` / `auto` 模式）**：
     - 触发条件（项目约定经验阈值）：`mode == "outline"`，或 `mode == "auto"` 且 `ClassDef` 跨越行数 `> 40` 或格式化字符数 `> 1_800`。
     - 输出内容：类定义头行（含装饰器/基类签名）、可选首行 docstring 摘要、以及按行号升序排列的方法大纲列表（每项 `- L<start>-L<end>: [async ]def <name>(<truncated_args>)`，最多 `25` 项；超出时附 `omitted_methods` 计数）。标记 `"view_mode": "outline"`，此时不再因类体超过 120 行而触发无意义的 `LINE_LIMIT` 截断！
     - 若模型确实需要完整源码，可指定 `mode="body"` 或直接按大纲给出的精确行号调用 `read_file_lines`。
  3. **真实跨度与续读提示**：每个 `definitions[]` 条目补充：
     - `original_end_line: int`（AST 实际结束行）；
     - `total_lines: int`（`original_end_line - start_line + 1`）；
     - `next_start_line: int | None`（仅正文被行/字符截断时填入 `end_line + 1` 或安全续读行号，否则 `null`）；
     - `truncation_hint: str | None`（被截断时提示 `read_file_lines(file_path=..., start_line=..., end_line=...)`）。
  4. **避免伪 `RESOURCE_LIMIT`**：仅在 `definitions` 为空（或未达到 `3` 个结果上限）且扫描被 `max_scan_files` / `max_scan_bytes` 打断时才标记 `RESOURCE_LIMIT`。
- **版本升级决策**：
  - *对比*：保留 `tools_v3` 会使旧 SQLite 缓存与新 `"auto"` 输出语义碰撞；
  - *采纳*：升级 `TOOL_IMPL_VERSION = "tools_v4"`（同步更新 `tests/test_change6_e2e_offline.py:118` 与 `AGENTS.md`）。因 `BoundedCriticAgent._policy_version_hash()` 纳入 `TOOL_IMPL_VERSION`，新旧工具输出自动隔离不串缓存。

### Decision 5：诚实早停语义（直接在 `caseboard_v1` 新增 `DROPPED_EARLY_STOP`）

- **方案对比**：
  - *方案 A（维持 `OPEN` + 仅改摘要）*：无 Schema 变更，但单条假设 `status="OPEN", drop_reason=null` 语义模糊，下游程序解析 `caseboard.json` 时容易误判为中断或未调度 bug。
  - *方案 B（采纳：直接扩展 `caseboard_v1`，不搞 `caseboard_v2` 兼容层）*：`caseboard.json` 非 6 份冻结 Schema 之一，刚刚落地且无任何外部下游消费者，直接原地新增枚举最简单干净。
- **具体契约变更**（[`src/yasasa/caseboard/schemas.py`](../../../src/yasasa/caseboard/schemas.py)）：
  - `CASEBOARD_SCHEMA_VERSION` 保持 `"caseboard_v1"`；
  - `HypothesisStatus` 直接新增 `"DROPPED_EARLY_STOP"`，不新增 `CaseboardReportV1` 或双版本 `parse_caseboard_json()`；
  - `store.py` 新增 `mark_remaining_early_stop_dropped(reason: str) -> int`，将所有剩余 `OPEN` 假设更新为 `status="DROPPED_EARLY_STOP"`、`drop_reason=redact_text(reason)[:200]`；将 `"DROPPED_EARLY_STOP"` 加入 `_DROPPED_STATUSES` 与 `digest.py` 的 `_CONCLUDED_STATUSES`；
  - `agent_orchestrator.py` 在 `store.mark_early_stopped(...)` 后紧接调用 `store.mark_remaining_early_stop_dropped(reason)`；
  - `state_machine.py:690` 保持仅检查 `h.status == "DROPPED_GLOBAL_BUDGET"` 触发 `PARTIAL`（`DROPPED_EARLY_STOP` 仍维持 `COMPLETED`）；
  - `review_queue.md` 页眉增加 `Dropped (Early Stop): N`，正文仍只列出 `CONFIRMED` / `NEEDS_REVIEW`；`cli.py` `Caseboard:` 摘要行追加 `dropped_early_stop=N | pivots=M`。

### Decision 6：扩样锁定 `pre-patch` 阳性对照评测设计（晋升门禁）

- **目标样本集（6–8 个 Python + JS/TS 锁定 `pre-patch` SHA 仓库，纯防御性静态盲测，零 CVE/函数名注入）**：
  - 既有 3 仓回归：`encode/starlette`（CVE-2023-29159，CWE-22）、`gitpython-developers/GitPython`（CVE-2022-24439，CWE-78/88）、`steveukx/git-js`（CVE-2022-24066，CWE-78/88）。
  - 新增 3–5 仓候选（执行前锁定 `fix^` SHA 与预期锚点）：`unclecode/crawl4ai`（`deploy/docker` 子目录，`mcp_bridge.py:75` SSRF，专门用于 `include_entrypoints` `False` vs `True` Channel A A/B 对照）+ 2–4 个独立公开已修复的 Python/JS/TS Web/CLI 安全漏洞 `pre-patch` 提交（覆盖至少 CWE-22、CWE-78/88、CWE-918 与 1 个 JS/TS 原型污染/命令注入/路径遍历）。
- **每仓运行模式**：
  - **冷跑（独立临时 `cache_path`）**：观测首轮完整行为；
  - **暖跑（复用冷跑 `cache_path`）**：校验无 pivot/无降级会话的 `cache_hit=True`、LLM 调用与 Token 节省率及 0-Token 复验零失败；
  - **A/B 切片（`crawl4ai/deploy/docker`）**：`--overlay-entrypoints` 关闭 vs 开启，对照 `RuleOverlay` `entrypoints_count`、`skipped_entrypoints_count` 与 YASA Channel A `findings` 命中情况。
- **观测指标**：总体阳性对照命中率、**直接锚点命中率**（不含间接绕行路径）、有效可核对线索数及密度（`valid_verifiable_leads_per_100k_tokens`）、`pivots_spawned` 数量与人工判定有效率、暖跑请求/Token 节省率、`read_symbol_definition` 截断率、`cache_events` 分布、`caseboard.json` / `review_queue.md` 无未脱敏凭据。
- **晋升为默认档位的最低量化门禁（全部满足前 `--audit-profile default` 维持发布默认）**：
  1. 扩样总体命中率 `>= 75%` 且 **直接锚点命中率 `>= 60%`**（不依赖单一仓或间接路径）；
  2. `valid_verifiable_leads_per_100k_tokens` 不低于 Task 7.3 基线 `0.250`；
  3. 暖跑可缓存会话零请求复用率 `>= 90%`（排除 `pivots_spawned > 0` 与降级会话），零串缓存与零复验假阳性；
  4. `read_symbol_definition` Python 截断率相对改前显著下降（目标 `< 30%`）且空命中率保持 `< 10%`；
  5. 全部运行通过 `AuditReport 1.2`、`caseboard_v1`、`runtime_diagnostics.json 1.0` 严格校验与脱敏零泄漏复检，`pgrep -a yasa` 为空。

## 资源限制与安全边界区分

| 类别 | 项目 | 状态分类 | 保障范围与限制 |
| --- | --- | --- | --- |
| 沙箱与工具上限 | `262_144` B 单文件、`2 MiB` / `500` 文件累计扫描、`4_000` 字符输出、`120` 行、`MAX_AST_DEPTH=64`、`MAX_AST_NODES=10_000`、`2.0s` 协作超时 | **项目约定（源码固化）** | 本变更完全保留，不放宽任何上限 |
| 缓存与隔离 | `extra_cache_parts` 隔离、`max_output_tokens` 修复、Locator 降级与 `pivots_spawned > 0` 禁写、`tools_v4` / `agent_investigator_v2` 版本隔离 | **项目约定（待离线单测验证）** | 无法防止上游模型自身非确定性输出，但可严格避免错配与污染复用 |
| 大类大纲阈值 | Python `ClassDef` `> 40` 行或 `> 1_800` 字符触发 `outline`、最多 `25` 项方法 | **项目约定（经验默认值）** | 保障输出留有足够余量容纳签名与续读提示，待扩样验证是否过早折叠 |
| Task 7.3 命中率与空命中率 | 总体 `1/3 -> 3/3`、线索密度 `0.105 -> 0.250`、符号空命中率 `0.0%`、6 轮 `pivots=0` | **本机实测（已提交报表）** | 样本仅 3 仓，存在小样本方差，不能单独支撑切换发布默认 |
| Python 符号 `5/5 TRUNCATED` 与 `crawl4ai` Channel A 增益 | 父级诊断摘要提及 5/5 截断；`mcp_bridge.py:75` 启用 `include_entrypoints` 后的 Channel A 效果 | **待复验观察** | 须在 Task 组 6 在线基准中以原始 `runtime_diagnostics.json` 与 `audit_report.json` 复测确认 |

## Risks / Trade-offs

- **[Risk] `caseboard_v1` 新增枚举影响旧本地运行产物** → 仅影响 gitignored 的 `eval_runs/` 历史实验产物；仓库测试与消费方在同一 PR 中同步更新，零运行时兼容代码负担。
- **[Risk] `pivots_spawned > 0` 禁写缓存降低部分暖跑命中率** → 权衡诚实性优先于缓存率：若缓存了曾派生子假设的父会话而不重放派生，暖跑会静默丢失 `depth=1` 漏洞线索。文档与指标中单独统计可缓存会话的命中率与因 pivot 排除的会话数。
- **[Risk] `outline` 视图可能隐藏类属性/类变量或 `__init__` 细节导致模型多走 1 次 `read_file_lines`** → 在 `outline` 视图保留类头注释与顶层字段/关键签名，且明确给出 `read_file_lines(file_path, start_line, end_line)` 续读坐标与 `mode="body"` 逃生阀；在扩样基准中同步观测平均步数与截断率。
- **[Risk] `rule_overlay_include_entrypoints=True` 引入噪声入口导致 YASA 扫描时间上升或超时** → 默认保持 `False`（opt-in），受 `MAX_OVERLAY_ENTRYPOINTS = 20` 与 `RuleOverlayVerifier` 锚点校验双重约束，并继续受 `--timeout` / `--shard-by-subdir` 保护。
- **[Risk] `propose_hypothesis` 触发提示过强可能引起无意义派生（spam）** → 严格保留 `depth <= 1`、`MAX_PIVOTS_PER_PARENT = 2`、`MAX_GLOBAL_PIVOTS = 3`、`dedup` 去重及 Prompt 反刷屏约束，在基准中人工审查派生有效率。
- **[Risk] `TOOL_IMPL_VERSION = "tools_v4"` 使现有 `CRITIC` 磁盘缓存一次性失效** → 属预期版本隔离，防止新旧工具返回结构混用；在 `AGENTS.md` 与 Migration Plan 中显式说明。

## Migration Plan

1. 按离线 Task 组 1–5 顺序分步落地代码与确定性单元测试，每组单独通过 `.venv/bin/pytest` 与 `.venv/bin/ruff`。
2. 保持 `--audit-profile default` 与 `rule_overlay_include_entrypoints=False` 作为发布默认，因此现有默认用户行为除 `TOOL_IMPL_VERSION` 缓存重建外零破坏。
3. 回滚策略：任意新行为均可通过开关（`--no-overlay-entrypoints`、`--no-early-stop`）或回退对应提交独立撤回；`artifacts/schemas/` 与 `artifacts/rules/` 全程零改动，无数据迁移负担。
4. 仅在完成 Task 组 6 离线/在线扩样验证并全部满足晋升门禁后，才另开 Change 讨论是否调整 `--audit-profile` 默认值。
