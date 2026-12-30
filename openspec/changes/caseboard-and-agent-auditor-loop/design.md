# Design: `caseboard-and-agent-auditor-loop`（Change 10b）

## 1. Immutable Core 与演进层分层

本变更严格延续 **Immutable Core + Versioned/Ephemeral Artifacts** 架构，与 Change 9 `rule_overlay_v1`、Change 10a `model_access_v3` / `redaction_v4` 正交衔接：

- **Immutable Core（零改动）**：
  - 6 份冻结 Schema（`artifacts/schemas/*.json`）与 2 份基础规则包（`artifacts/rules/{python,js_ts}_mvp_cwe.json`）。
  - `runtime_diagnostics.json 1.0`（`src/yasasa/runtime_diagnostics.py` 严格 `extra="forbid"`）与 `AuditReport 1.2` `ToolName`（`src/yasasa/models/contracts.py:29-36`）。
  - `StagingFileSandbox`（`dir_fd + O_NOFOLLOW`、`262_144` B 单文件上限、无软链源头排除）、`PR_SET_PDEATHSIG(SIGKILL)` 子进程隔离、`redaction_v4` Fail-Closed 脱敏底座。
  - `src/yasasa/tools/runtime_memory.py` `SnapshotMemory`：源码已核实仅 105 行，为 `read_file_lines` 物理读 LRU（64 项 / 2 MiB），保持专职读去重不变。
  - `src/yasasa/gateway/budget.py` `BudgetTracker`：不侵入全局核心逻辑，仅通过其既有 `add_settlement_listener()` 挂接调度层子帽视图。
- **新增 / 演进层（Change 10b）**：
  - `src/yasasa/caseboard/`（`schemas.py`、`store.py`、`digest.py`、`dedup.py`、`__init__.py`）：共享白板与裁剪/去重叶模块。
  - `src/yasasa/pipeline/scoped_budget.py`：`ScopedBudgetView` 双维子帽（Token + `max_llm_calls`）。
  - `src/yasasa/pipeline/signal_scorer.py`：0-Token `Signal Scorer`。
  - `src/yasasa/pipeline/hypothesis_planner.py`：`HypothesisPlanner` + 确定性 `priority` 公式 + `unselected_signals` 归因。
  - `src/yasasa/pipeline/investigator.py`：基于 `loop_v3` 的假设驱动调查器 + 状态写入工具路由 + 冻结枚举过滤 + 早停控制。
  - `src/yasasa/pipeline/falsifier.py`：可选 `--enable-falsifier` 单次反证复核器。
  - `src/yasasa/pipeline/agent_orchestrator.py`：`--audit-profile agent` 端到端状态机入口（`default` 模式路径零修改）。
  - `src/yasasa/report/_caseboard.py` 与 `src/yasasa/report/_advisory.py`：`caseboard.json` / `review_queue.md` 原子发布与 `agent_hypothesis` / `agent_pivot` 通道声明。
  - `src/yasasa/config.py` & `src/yasasa/cli.py`：二元 `--audit-profile default|agent`、`map_model_tier` 及独立子开关覆盖。

## 2. 架构流程与状态机

```mermaid
flowchart TB
    INIT["Stage 1: INIT & STAGING (0 Token)<br/>model_access_v3 + redaction_v4"]
    INIT -->|"default (发布默认)"| LEGACY["原有流水线 (CACHE 键字节级不变)"]
    INIT -->|"agent"| MAP["Stage 2: MAP (扩展 RECON)<br/>map_model_tier=strong, max_steps=6"]
    MAP --> INST["Stage 3: 确定性仪器 (0 Token)<br/>Ch A: YASA + RuleBundle | Ch B: Sink Radar | Signal Scorer (<=2/dir)"]
    INST --> PLAN["Stage 4: HYPOTHESIZE (strong)<br/>Ch A 全部 + Top-20 Ch B + 信号点 -> K_init<=5<br/>未入围 -> unselected_signals"]
    PLAN --> BOARD["Shared Caseboard (caseboard_v1)<br/>entry<=50 | boundaries<=20 | helpers<=50 | hyp<=24"]
    BOARD --> DISPATCH["按 priority 降序出队<br/>CaseboardDigest (<=2500 chars)"]
    DISPATCH --> INV["Stage 5: Investigator (loop_v3, max_steps=10)<br/>只读(5)+Locator+record_helper_note+propose_hypothesis"]
    INV --> STOP{"停机?<br/>总预算耗尽 / 队列空 / 达 8 个假设 /<br/>连续 3 个 DISPROVED 且未派生"}
    STOP -->|"继续"| DISPATCH
    STOP -->|"结束"| VER["Stage 6: VERIFY (verifier_v2, 0 Token)"]
    VER --> FALS["可选 FALSIFIER (CONFIRMED 1 次)"]
    FALS --> OUT["原子发布 (双端脱敏)<br/>caseboard.json / review_queue.md /<br/>audit_report.json 1.2 (agent_hypothesis|agent_pivot)"]
```

## 3. 核心契约：`caseboard_v1`（纯叶模块 `src/yasasa/caseboard/schemas.py`）

遵循 `tests/test_report_imports.py` 叶模块隔离规范：**仅允许导入 stdlib、`pydantic`、`yasasa.security`**，严禁导入 `pipeline`、`gateway`、`runner`、`tools` 或 `cli`。

```python
CASEBOARD_SCHEMA_VERSION = "caseboard_v1"

Archetype = Literal["web_api", "cli_local", "library_protocol", "agent_mcp", "mixed"]
HypothesisOrigin = Literal["yasa", "sink_radar", "agent_map", "pivot"]
PlannerTier = Literal["critical", "high", "medium"]
HypothesisStatus = Literal[
    "OPEN",
    "IN_PROGRESS",
    "CONFIRMED",
    "NEEDS_REVIEW",
    "DISPROVED",
    "DROPPED_SINGLE_CAP",
    "DROPPED_GLOBAL_BUDGET",
    "DROPPED_DEDUP",
]
HelperVerdict = Literal["safe_sanitizer", "unsafe_bypassable", "neutral", "unknown"]
UnselectedReason = Literal["MERGED", "LOW_RISK", "DUPLICATE", "BELOW_PREFILTER_CUTOFF"]
```

关键模型与字段约束（全部 `extra="forbid"`）：

- `AnchorRef`: `file_path: str`, `line_start: int >= 1`, `line_end: int >= line_start`, `symbol: str | None = None`。
- `EntrySurface`（上限 `50`）: `id`, `file_path`, `line_start`, `line_end`, `kind`, `auth_note: str (max_length=200)`。
- `TrustBoundary`（上限 `20`）: `id`, `name (max_length=120)`, `untrusted_source (max_length=200)`, `privileged_sink (max_length=200)`, `evidence_anchor: AnchorRef | None`。
- `HelperNote`（上限 `50`）: `file_path`, `symbol`, `verdict: HelperVerdict`, `summary (max_length=300)`, `line_start`, `line_end`, `last_referenced_seq: int >= 0`。
- `HypothesisRecord`（总记录上限 `24`，含 `DROPPED_*`）:
  - `id: str`（16 位小写 hex）、`parent_id: str | None`、`depth: Literal[0, 1]`
  - `title (max_length=160)`、`vuln_class (max_length=64)`、`origin: HypothesisOrigin`
  - `planner_tier: PlannerTier`、`priority: int (ge=1, le=100)`
  - `status: HypothesisStatus`、`drop_reason: str | None (max_length=200)`
  - `attacker_premise (max_length=400)`、`expected_failure (max_length=400)`
  - `seed_files: list[str]`、`seed_anchors: list[AnchorRef]`
  - `dedup_file: str`、`dedup_symbol: str | None`、`dedup_line_bucket: int`（`line_start // 10`）
  - `steps_used: int`、`tokens_used: int`、`llm_calls_used: int`
  - `verdict_summary: str | None (max_length=600)`、`verified_citations: list[AnchorRef]`
- `UnselectedSignal`: `source: Literal["yasa", "sink_radar", "signal_scorer"]`, `file_path`, `line_start`, `vuln_class`, `reason: UnselectedReason`, `merged_into_hypothesis_id: str | None`。
- `CaseboardReport`: `schema_version: Literal["caseboard_v1"]`, `run_id`, `repo_archetype: Archetype`, `map_fallback_reason: str | None`, `budget_profile: Literal["quota_a", "quota_b"]`, `early_stopped: bool`, `early_stop_reason: str | None`, `entry_surfaces`, `trust_boundaries`, `reviewed_helpers`, `hypotheses`, `unselected_signals`。

> **关于 `unselected_signals` 归宿**：因 `runtime_diagnostics.json 1.0` 为严格 `extra="forbid"` 冻结附件（Change 10a 已确认不改动），`unselected_signals` 的权威落盘位置为 `caseboard.json`（`caseboard_v1`），严禁向 `runtime_diagnostics.json 1.0` 注入未注册键。

### 3.1 `reviewed_helpers` 淘汰与 `CaseboardDigest` 裁剪

- 写入 `reviewed_helpers` 超过 50 条时，按以下确定性优先级淘汰 1 条：
  1. `verdict in {"unknown", "neutral"}` 中 `last_referenced_seq` 最小者；
  2. `verdict == "safe_sanitizer"` 中 `last_referenced_seq` 最小者；
  3. `verdict == "unsafe_bypassable"` 中 `last_referenced_seq` 最小者。
- `CaseboardDigest` 总长度严格 `<= 2,500` 字符（以不可信边界标签 `<caseboard_digest untrusted="true">...</caseboard_digest>` 包裹，禁止原样回灌原始 JSON）：
  1. `repo_archetype` 与 `trust_boundaries`（精简一行式）；
  2. 与当前假设 `seed_files` 同目录或直接导入且 `verdict == "unsafe_bypassable"` 的 helper；
  3. 其余 `unsafe_bypassable` / `safe_sanitizer` helper（按 `last_referenced_seq` 降序）；
  4. 已结案假设的一行摘要（`status | vuln_class | seed_file:line | title`）。

### 3.2 去重键（`src/yasasa/caseboard/dedup.py`）

拆分三字段：
- `dedup_file`: 规范化相对 POSIX 路径。
- `dedup_symbol`: 规范化符号名或 `None`。
- `dedup_line_bucket`: `line_start // 10`（非负整数）。

判重规则：同 `dedup_file` + 同归一化 `vuln_class` 下：
- 若两侧 `dedup_symbol` 均非空且相等 → 重复（`DROPPED_DEDUP`）；
- 若任一侧 `dedup_symbol` 为 `None` 且 `dedup_line_bucket` 相等 → 重复（`DROPPED_DEDUP`）；
- 若两侧 `dedup_symbol` 均非空且不等 → 仅在 `dedup_line_bucket` 相同且锚点行区间重叠时判重复，否则保留。

## 4. 两档预算配额与 `ScopedBudgetView`

```text
任意档位不变量: 最大假设数 (8) × 单假设上限 <= INVESTIGATE 总子帽
双维管控: 同时约束 total_tokens 与 max_llm_calls，任一超限即局部拒绝
```

| 阶段 | 模型层 | 步数 / 数量上限 | 配额 A（默认关 `FALSIFIER`） | 配额 B（开 `--enable-falsifier`） | 超帽/失败行为 |
| --- | --- | --- | --- | --- | --- |
| `INIT & STAGING` | 无 | 无 | 0% | 0% | `RedactionError` / 沙箱违规立即中止 |
| `MAP` | 默认 `strong`（可覆盖 `fast`） | 最多 6 步 | 10% | 10% | 回退 `mixed` 原型 + 基础规则包 |
| `INSTRUMENTS` | 无 | 同现行分片超时 | 0% | 0% | 单通道降级 |
| `HYPOTHESIZE` | `strong` | 1 次结构化调用（最多 2 步） | 10% | 10% | 退化为按 Ch A + 信号密度取 Top-5 |
| `INVESTIGATE` | `strong`（`FastCodeLocator` 用 `fast`） | `K_init <= 5`、`pivot <= 3`、总 `<= 8`；单假设 `<= 10` 步（含 `<= 1` 次验真修复） | 总 **80%**；单假设 **10%**（`8×10%=80%`） | 总 **65%**；单假设 **8%**（`8×8%=64%<=65%`） | 单帽超限→`DROPPED_SINGLE_CAP`；全局不足→`DROPPED_GLOBAL_BUDGET` |
| `VERIFY` | 无 | 确定性逐条核验 | 0% | 0% | 不匹配→`NEEDS_REVIEW` |
| `FALSIFIER` | `strong` | 仅 `CONFIRMED`，单条 1 次 | 0% | **15%** | 失败保留 `NEEDS_REVIEW` |

### `ScopedBudgetView` 实现契约

- 通过 `BudgetTracker.add_settlement_listener()` 按线程/活跃作用域 ID 累计该阶段或单假设已结算 `tokens` 与 `llm_calls`（`in_flight` 预留计入）。
- 每次调用前先检查本作用域剩余（Token 与 `llm_calls`），再委托全局 `BudgetTracker`：
  - 若本作用域超限 → 抛 `ScopedBudgetExceededError`（继承自内部局部异常，**绝不置位全局 `BudgetTracker.budget_tripped`**）。
  - 若全局 `BudgetTracker` 剩余不足以开启下一假设或抛出 `BudgetExceededError` → 其余未执行 `OPEN` 假设标 `DROPPED_GLOBAL_BUDGET`，进入 Stage 6 `VERIFY` 收尾发布。
- `llm_calls` 分配按同比例向下取整，至少保证 `MAP >= 1`、`HYPOTHESIZE >= 1`、`INVESTIGATE` 每假设至少 `2`（若全局 `max_llm_calls` 过小则在启动时直接记录降级或回退）。

## 5. `priority` 确定性公式与 `Signal Scorer`

- `HypothesisPlanner` 输出离散档位 `planner_tier`（严禁模型直接决定任意整数权重）：
  - `tier_base`: `critical=70`, `high=50`, `medium=30`
  - `origin_weight`: `yasa=15`, `pivot=10`, `sink_radar=8`, `agent_map=5`
  - `signal_bonus`: `0..15`（来自 0-Token `Signal Scorer` 归一化得分）
  - `same_dir_penalty`: 同父目录已有未结案（`OPEN` / `IN_PROGRESS`）假设则 `-5`，否则 `0`
  - `priority = max(1, min(100, tier_base + origin_weight + signal_bonus - same_dir_penalty))`
  - 平局破除键：`(seed_files[0], seed_anchors[0].line_start, id)` 升序。
- `Signal Scorer`（0 Token）：按 `repo_archetype` 匹配路由/CLI/协议/MCP 入口与危险 API 模式，按文件密度打分，**同一父目录最多选取 2 个信号点**，避免大型目录 monopolize 配额。

## 6. `Investigator`、`loop_v3` 工具协议与冻结枚举隔离

- 状态写入工具（仅在 `Investigator` 非终端轮暴露，**严禁与 `submit_hypothesis_verdict` 同轮混用**）：
  1. `record_helper_note(file, symbol, verdict, summary, line_start, line_end)`：校验 `file in model_accessible_files`、`summary <= 300`（经 `redaction_v4` 脱敏）、`line_start <= line_end`。
  2. `propose_hypothesis(title, vuln_class, planner_tier, attacker_premise, expected_failure, seed_file, line_start, line_end, target_symbol=None)`：校验当前父假设 `depth == 0`（严禁 `depth >= 2`）、单父已派生 `< 2`、全局已派生 `< 3`、总记录 `< 24`、`seed_file in model_accessible_files`、去重未命中（命中仍返回结构化拒绝并记 `DROPPED_DEDUP`）。
- **冻结枚举硬性过滤（核心不变量）**：
  - `src/yasasa/models/contracts.py:29-36` `ToolName` 与 `src/yasasa/runtime_diagnostics.py:92-99` `Observation.tool_name` 为 strict 枚举；
  - `record_helper_note` 与 `propose_hypothesis` 在 `loop.py` / `investigator.py` 上报 `runtime_diagnostics.json 1.0` `Observation` 时**跳过上报**，在映射为 `audit_report.json 1.2` `investigation_trace` 时**过滤剔除**；仅保留 5 只读工具 + `locate_code_context` + `submit_verdict`。
- 停机门禁：
  - 总预算耗尽 / 队列空 / 已调查假设达 8 个 / 连续 3 个出队假设结案为 `DISPROVED` 且期间未派生任何新假设（`--no-early-stop` 关闭早停）。
- `audit_report.json 1.2` 映射与 `_advisory.py`：
  - 仅映射已进入实质结果态（`CONFIRMED` → `HIGH_CONFIDENCE`、`NEEDS_REVIEW` → `NEEDS_REVIEW_UNVERIFIED`、`DISPROVED` → `FALSE_POSITIVE`）的假设；`DROPPED_*` 仅保存在 `caseboard.json`。
  - `NormalizedFinding.checker_id` 使用 `"agent_hypothesis"`（`origin != "pivot"` 且非原 YASA/fallback ID 时）或 `"agent_pivot"`（`origin == "pivot"`），`hops` 允许为 `[]`（已核实符合 1.2 Schema）。
  - `src/yasasa/report/_advisory.py` `render_advisory_markdown()` 按 `checker_id` 补充明确透明度声明（区分 `agent_hypothesis` / `agent_pivot`、`deterministic_sink_fallback` 与静态污点分析）。
- `GatewayCache` 键隔离：
  - `agent` 模式下通过 `BoundedCriticAgent._build_cache_key(..., extra_cache_parts={"caseboard_digest_hash": ..., "hypothesis_hash": ...})` 隔离缓存；
  - `default` 模式传 `extra_cache_parts=None`，缓存键逐字节零改动。

## 7. 配置拆分集与 `doctor --config`

- `src/yasasa/config.py` 新增：
  - `audit_profile: Literal["default", "agent"] = "default"`
  - `map_model_tier: Literal["fast", "strong"] = "strong"`
  - `enable_falsifier: StrictBool = False`
  - `early_stop_disproved: StrictBool = True`
- 更新 `_STRICT_BOOL_KEYS`（加入 `enable_falsifier`、`early_stop_disproved`），保留 `doctor --config` 与混合 YAML 解析一致性；环境变量非法值 fail-closed 报错。

## 8. 实测工程注记与资源边界区分

- **本机实测事实（Change 10a / `fastmcp/server/auth` 离线核验）**：
  - `model_access_v3` 对 `fastmcp` 全仓从 475 解锁至 534 个文件（新增 59 个：`pyproject.toml`、`package.json`、`tsconfig.json`、`docker-compose.yml`、39 个 `.github/workflows/*.yml`、`credentials.py`、`client_credentials.py`、`token_cache.py`）；`fastmcp/server/auth` 下 39 个 `.py` 文件保持全放行，`--offline` 检出 14 条 `deterministic_sink_fallback` `CWE-918:SSRF` 候选，`ParseFailures=0`、`pgrep -a yasa` 空。
  - **已于 PR #13（`3f73e88`）合入修复的 Change 10a 缺陷**：① `redaction_v4` 在 3 个文件（`auth.py`、`oauth_proxy/proxy.py`、`providers/supabase.py`）因 `_AUTH` / `_ASSIGNMENT` 的 `\s` 跨行匹配各丢 1 行；② `_SECRET_LITERAL_ASSIGN` 169 次命中中 131 次（77.5%）为 Python `unquoted_ident` 变量赋值误伤；③ 既有 `_AUTH` 正则过度替换裸单词 `authorization` 及 `verifier_v2` 严格脱敏回退视图。Change 10b（目标 PR #14）直接基于 `3f73e88` 构建。
- **待复验观察**：Magpie 在线烟雾（本次核验时 `127.0.0.1:3425` 未监听）、TS/JS 符号工具空命中率与每 100k Token 有效可核对线索数须在 Phase 3 实测。
- **项目约定**：`CaseboardDigest <= 2,500` 字符、单文件 `<= 262_144` B、总假设 `<= 8`、记录上限 `24`、`helper <= 50`。

## 9. 两段式验收门禁与回滚策略

- **阶段 A（硬工程门禁，离线确定性必过）**：
  - `ruff check` / `ruff format --check`、`pytest`（含 `tests/test_report_imports.py`）、`pgrep -a yasa` 空、冻结 Schema SHA-256 零变动、零 `RedactionError` 逃逸、`default` 模式缓存键字节级零变化与既有正控（如 `createNodejsApp.js:11`）不回退。
- **阶段 B（效果基准门禁，在线实验，决定 Change 11 排期）**：
  - 既有靶标（`fastmcp/server/auth`、`dulwich`、`node-express-boilerplate`、`mcp/fetch` + `--skip-prefilter` 漏报对照）+ 3–4 个严格隔离的独立公开 `pre-patch` 阳性对照（锁定 `repo + commit + CVE/GHSA`）。
  - 目标指标：阳性对照至少 `50%` 命中 `CONFIRMED` 或 `NEEDS_REVIEW`；按来源输出唯一新增线索数、有效可核对线索数、**每 100k Token 有效可核对线索数**与 TS/JS 符号工具空命中率。
- **回滚策略**：默认保持 `--audit-profile default` 不切换即完成零风险回滚；Change 10b 与 10a 按独立 PR 粒度可单独回退。
