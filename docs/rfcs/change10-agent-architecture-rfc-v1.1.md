# RFC：yasasa Change 10 — 从静态流水线转向开源仓库审计 Agent（v1.1）

| 字段 | 值 |
| --- | --- |
| **状态** | Source-Verified（第 7 节已对照 `main @ 1a46ec8` 核实，待拆 OpenSpec Change 10a/10b） |
| **版本** | v1.1（含源码核对增补） |
| **日期** | 2026-12-29 |
| **仓库** | `Dopetaiga/yasasa` |
| **基线** | PR #11 已合并（`main @ 1a46ec8`） |
| **目标交付** | Change 10a（PR #12：视野解锁）+ Change 10b（PR #13：Agent 主循环） |
| **发布默认** | `--audit-profile default` 维持发布默认；`agent` 为 opt-in 实验开关 |

> **v1.0 → v1.1 修订摘要：**
> 1. 修正预算数学不自洽，补齐 `FALSIFIER` 开关两档联动配额，并将 `DROPPED_BUDGET` 拆分为 `DROPPED_SINGLE_CAP` 与 `DROPPED_GLOBAL_BUDGET`。
> 2. 明确 `VERIFY` 严格为 0 Token 确定性匹配；验真失败后的至多 1 次结构化修复重审归属 `INVESTIGATE` 阶段，计入单假设预算与步数。
> 3. 统一停机条件图文口径；派生深度上限明确为仅 `depth == 0` 可派生（子假设 `depth == 1`，禁止 `depth >= 2`）；去重键拆为 `dedup_file`、`dedup_symbol` 与 `dedup_line_bucket` 三字段。
> 4. 补充 `rule_overlay` 依赖说明（已由 Change 9 / PR #11 实测验证）；新增 `unselected_signals`、确定性 `priority` 公式、白板列表总量上限与 `CaseboardDigest` 截断优先级。
> 5. 收紧 `redaction_v4` 豁免规则（仅精确小写键名匹配，移除 `key_id` 以防放过 `access_key_id`），补充证据行占位符降级阈值与脱敏观测计数。
> 6. 定死 `MAP` 默认模型层（`strong`，可覆盖 `fast`）；补齐两段式验收门禁与回滚条件；精简 Mermaid 连线并明确 PR #12 / PR #13 的阻塞边界。

---

## 1. 目标定位、非目标与发布策略

### 北极星定位

**一个自带只读沙箱与静态分析仪器的、可复现的开源仓库防御性审计研究员（Autonomous Repo Auditor）。**

1. **假设驱动而非告警驱动**：不依赖 YASA 吐出完整污点链才启动分析；按仓库原型（Web/API、CLI/本地工具、协议/解析库、AI Agent/MCP）主动提出可证伪的安全假设。
2. **跨步骤共享认知与 Pivot（转向）**：调查 A 模块时发现公共 helper 的绕过或有效净化，写入共享 `Caseboard` 供后续复用；发现高危异常时可在预算内**派生新假设**继续追查。
3. **静态引擎降格为仪器**：YASA 与 0-Token Sink 雷达不再锁死召回上限，而是作为证据源与信号雷达为 Agent 供弹（Change 11 再升级为 Agent 可主动按需调用的工具）。

### 默认值与回滚策略

- `--audit-profile default` 维持现有流水线行为与发布默认地位；`--audit-profile agent` 作为 opt-in 实验开关提供，其内部子开关均支持独立覆盖。
- 仅维护 `default` 与 `agent` 二元 profile（放弃 `hunt` 命名）。
- 若 `agent` 在既定靶标上的有效召回低于 `default`，或出现预算失控、严重误报漂移，保持 `default` 不切换即完成回滚；Change 10a 与 Change 10b 相互独立，可按 PR 粒度回退。

### 明确非目标（Non-Goals，不进 Change 10）

- **不改动 6 份冻结 Schema**：新增产物一律通过独立 sidecar（`caseboard.json`、`review_queue.md`）输出，保持 `audit_report.json` 1.2 向后兼容。
- **不修改 YASA 引擎二进制源码**：复用 Change 9 / PR #11 验证的 `RuleBundle` / `rule_overlay` 合并能力（失败沿用 `FALLBACK_BASE`）。
- **暂不引入 `tree-sitter`**：先通过 `runtime_diagnostics.json` 量化 TS/JS 符号工具空命中率，视数据决定是否排入 Change 11。
- **暂不把 YASA 封装为主动工具（`run_yasa_targeted`）**：留待 Change 11。
- **不改动防御红线与安全底座**：不做 Exploit/Payload 生成、不做动态执行、不修改目标仓；`StagingFileSandbox`、`PR_SET_PDEATHSIG(SIGKILL)`、`BudgetTracker`、`EvidenceVerifier`、`BoundedAgentLoop` 全部保留复用。
- **暂不重构 `rsi/` 与 `eval/` 主流程**。

---

## 2. 目标架构图

```mermaid
flowchart TB
    subgraph INPUT["Stage 1: INIT & STAGING (0 Token)"]
        INIT["StagingView (model_access_v3)<br/>放行 .py/.js/.ts 业务源码 + 非敏感配置白名单<br/>排除 .env* / 私钥后缀 / 生产配置"]
    end

    subgraph AGENT_FLOW["--audit-profile agent (实验开关，全流程受 GUARDS 约束)"]
        direction TB

        subgraph MAP_STAGE["Stage 2: MAP (扩展原 Stage 0 RECON)"]
            MAP["RepoMapper (默认 strong，可覆盖 fast)<br/>读目录 / 清单 / 关键配置<br/>产出: 仓库原型 + 信任边界 + rule_overlay"]
        end

        subgraph INST["Stage 3: 确定性仪器层 (0 Token)"]
            direction LR
            CHA["Ch A: YASA v0.3.3<br/>合并 RuleBundle (Change 9 已验证)<br/>失败回退 FALLBACK_BASE"]
            CHB["Ch B: Sink Radar<br/>(deterministic_sink_fallback)"]
            SIG["Signal Scorer<br/>危险 API/入口密度打分<br/>同目录最多 2 个"]
        end

        subgraph PLAN["Stage 4: HYPOTHESIZE (立案排优)"]
            PLANNER["HypothesisPlanner (strong)<br/>融合 Map + 全部 Ch A + Top-20 Ch B + 信号点<br/>输出离散档位；公式算 priority (K_init <= 5)<br/>未入围项写入 unselected_signals"]
        end

        subgraph BOARD["Shared Caseboard (内存状态 + caseboard.json)"]
            direction LR
            CB_PROF["repo_profile &<br/>trust_boundaries (上限 20)"]
            CB_HELP["reviewed_helpers<br/>(上限 50)"]
            CB_QUEUE["Hypothesis Backlog<br/>(总记录上限 24)"]
        end

        subgraph LOOP["Stage 5: INVESTIGATE & PIVOT 循环"]
            DISPATCH["调度器: 按 priority 降序取 OPEN 假设<br/>构建有界 CaseboardDigest (<= 2.5k chars)<br/>+ 种子切片 (文件 + 直接同仓 helper)"]
            INV["Investigator (strong, 复用 loop_v3)<br/>假设驱动，非默认误报；含至多 1 次验真修复重审<br/>只读工具(5) + FastCodeLocator<br/>状态写入: record_helper_note / propose_hypothesis<br/>终止工具: submit_hypothesis_verdict"]
            STOP{"停机门禁?<br/>总预算耗尽 / 队列空 / 达 8 个假设 /<br/>连续 3 个出队假设结案为 DISPROVED<br/>且未派生任何新假设"}
        end

        subgraph OUT["Stage 6: VERIFY & REPORT (严出)"]
            VER["EvidenceVerifier (verifier_v2, 0 Token)<br/>纯确定性匹配 (兼容 redaction_v4 视图)<br/>含 [REDACTED] 行剥离后 < 8 有效字符降级 NEEDS_REVIEW"]
            FALS["(可选) Adversarial Falsifier<br/>仅对 CONFIRMED 条目做 1 次反证复核"]
            REP["原子发布 (落盘前统一脱敏)<br/>caseboard.json / review_queue.md /<br/>runtime_diagnostics.json / rule_overlay.json /<br/>audit_report.json (1.2 冻结 Schema)"]
        end
    end

    subgraph GUARDS["Shared Immutable Guardrails"]
        direction LR
        G1["StagingFileSandbox<br/>dir_fd + O_NOFOLLOW"]
        G2["BudgetTracker +<br/>ScopedBudgetView 子帽"]
        G3["redaction_v4<br/>Fail-Closed + 精确豁免<br/>+ 无引号 YAML/TOML"]
        G4["GatewayCache (SQLite)<br/>policy_v + digest_hash<br/>+ hypothesis_hash"]
    end

    INIT -->|"default (发布默认)"| LEGACY["原有流水线 (保持兼容)"]
    INIT -->|"agent"| MAP
    MAP -->|"写入画像 & 边界"| CB_PROF
    MAP -->|"merged RuleBundle"| CHA
    INIT --> CHB
    INIT --> SIG
    CHA & CHB & SIG & CB_PROF --> PLANNER
    PLANNER -->|"入队 (K_init <= 5)"| CB_QUEUE
    CB_QUEUE --> DISPATCH
    CB_PROF -.->|"摘要"| DISPATCH
    CB_HELP -.->|"摘要"| DISPATCH
    DISPATCH --> INV
    INV -->|"record_helper_note"| CB_HELP
    INV -->|"propose_hypothesis (去重 + 深度<=1)"| CB_QUEUE
    INV -->|"submit_hypothesis_verdict"| STOP
    STOP -->|"继续"| DISPATCH
    STOP -->|"结束"| VER
    VER --> FALS --> REP
    AGENT_FLOW -.->|"权限 / 预算 / 脱敏 / 缓存"| GUARDS
```

---

## 3. 阶段预算、优先级与停机规则

### 3.1 两档预算配额表

任意档位下 **`最大假设数 × 单假设上限 ≤ INVESTIGATE 总子帽`**（同时按 Token 与 `max_llm_calls` 校验子帽）：

| 阶段 | 模型层 | 步数 / 数量上限 | 配额 A：默认关闭 `FALSIFIER` | 配额 B：开启 `--enable-falsifier` | 异常回退策略 |
| --- | --- | --- | --- | --- | --- |
| `INIT & STAGING` | 无 | 无 | 0% | 0% | `RedactionError` / 沙箱违规立即中止 |
| `MAP` | 默认 `strong`（可覆盖 `fast`） | 最多 6 步 | 10% | 10% | 失败回退 `mixed` 原型 + 基础规则包 |
| `INSTRUMENTS` | 无 | 分片超时同现行 | 0% | 0% | 单通道失败降级，写入 `runtime_diagnostics` |
| `HYPOTHESIZE` | `strong` | 1 次结构化调用（最多 2 步） | 10% | 10% | 失败退化为按 Ch A + 信号密度取 Top-5 |
| `INVESTIGATE` | `strong`（`FastCodeLocator` 用 `fast`） | 初始 `<= 5`，派生累计 `<= 3`（总 `<= 8`）；单假设最多 10 步（含至多 1 次验真修复重审） | 总计 **80%**；单假设 **10%**（`8 × 10% = 80%`） | 总计 **65%**；单假设 **8%**（`8 × 8% = 64% <= 65%`） | 跑满自身配额/步数标 `DROPPED_SINGLE_CAP`；总预算不足标 `DROPPED_GLOBAL_BUDGET` |
| `VERIFY` | 无 | 逐条确定性核验（无模型调用） | 0% | 0% | 引文不匹配降级 `NEEDS_REVIEW_UNVERIFIED` |
| `FALSIFIER`（可选） | `strong` | 仅 `CONFIRMED`，单条 1 次 | 0% | **15%** | 失败保留 `NEEDS_REVIEW` |

- `VERIFY` 严格为 0 Token；验真失败后的至多 1 次结构化修复重审归属 `INVESTIGATE` 阶段，计入单假设预算与 10 步上限。

### 3.2 确定性 `priority` 与 `unselected_signals`

- `HypothesisPlanner` 输出离散档位 `planner_tier`（`critical` / `high` / `medium`），`priority` 由确定性公式计算并裁剪至 `1..100`：
  - `priority = tier_base + origin_weight + signal_bonus - same_dir_penalty`
  - 默认权重：`tier_base`（`70/50/30`）、`origin_weight`（`yasa=15, pivot=10, sink_radar=8, agent_map=5`）、`signal_bonus`（`0..15`）、`same_dir_penalty`（同父目录已有未结案假设扣 `5`）；平局键 `(seed_files[0], seed_anchors[0].line_start, id)`。
- 送进 Planner 的全部 Ch A + Top-20 Ch B 中未入围条目，记录 `MERGED` / `LOW_RISK` / `DUPLICATE`；其余 Ch B 批量记 `BELOW_PREFILTER_CUTOFF`，统一落入 `runtime_diagnostics.json` 的 `unselected_signals`。
- `agent` 模式下由 `HYPOTHESIZE` 替代 `PRE_FILTER`；`default` 模式继续保留 `PRE_FILTER` 与 `--skip-prefilter`。

### 3.3 停机与防发散规则

- 早停：按 `priority` 降序出队，**连续 3 个出队假设结案为 `DISPROVED` 且期间未派生任何新假设**即早停（提供 `--no-early-stop` 关闭）。
- 派生深度与数量：仅 `depth == 0` 可派生（子假设 `depth == 1`，严禁 `depth >= 2`）；单父最多 2 个，全局最多 3 个。
- 去重键：`dedup_file`、`dedup_symbol: str | None`、`dedup_line_bucket: int`（`line_start // 10`）；同文件+同类下有/无 `symbol` 且同桶视为重复（`DROPPED_DEDUP`）。
- 0-Token `Signal Scorer` 选种时，同父目录默认最多占 2 个名额。

---

## 4. 核心数据契约（`caseboard_v1`）与摘要裁剪

以独立强类型 Pydantic v2 模型落盘为 `{output}/{run_id}/caseboard.json`（不修改 6 份冻结 Schema）：

- `Archetype`: `"web_api" | "cli_local" | "library_protocol" | "agent_mcp" | "mixed"`
- `HypothesisOrigin`: `"yasa" | "sink_radar" | "agent_map" | "pivot"`
- `PlannerTier`: `"critical" | "high" | "medium"`
- `HypothesisStatus`: `"OPEN" | "IN_PROGRESS" | "CONFIRMED" | "NEEDS_REVIEW" | "DISPROVED" | "DROPPED_SINGLE_CAP" | "DROPPED_GLOBAL_BUDGET" | "DROPPED_DEDUP"`
- `HelperVerdict`: `"safe_sanitizer" | "unsafe_bypassable" | "neutral" | "unknown"`
- 上限：`entry_surfaces <= 50`、`trust_boundaries <= 20`、`reviewed_helpers <= 50`、`hypotheses <= 24`（含 `DROPPED_*`）。
- `reviewed_helpers` 淘汰顺序：`unknown`/`neutral`（按 `last_referenced_seq` 最小）→ `safe_sanitizer` → `unsafe_bypassable`。
- `CaseboardDigest` 确定性裁剪上限 **2,500 字符**，填充顺序：① `archetype` 与 `trust_boundaries`；② 同目录/直接导入且 `unsafe_bypassable` 的 helper；③ 其余 `unsafe_bypassable` / `safe_sanitizer`；④ 已结案假设一行摘要。

---

## 5. 关键安全边界与工具设计

### 5.1 状态写入工具（仅 `Investigator` 暴露，禁止与终止工具混用）

1. `record_helper_note(file, symbol, verdict, summary, line_start, line_end)`（限 `model_accessible_files`、`summary <= 300`）。
2. `propose_hypothesis(title, vuln_class, planner_tier, attacker_premise, expected_failure, seed_file, line_start, line_end, target_symbol=None)`（校验 `depth == 0`、单父 `<= 2`、全局 `<= 3` 与去重）。

### 5.2 二阶 Prompt 注入防护

- 禁止原样回灌 JSON（仅注入 `<= 2,500` 字符的 `CaseboardDigest`）；所有文本字段强类型限长；显式不可信边界标签包裹；落盘前与出站前双端经 `redaction_v4` 脱敏。

### 5.3 `redaction_v4`、`model_access_v3` 与 `EvidenceVerifier`

- **`redaction_v4`（同步 bump `REDACTION_POLICY_VERSION = "redaction_v4"`）**：
  - 补齐无引号 YAML/TOML 值与复合键名（`*_secret`、`*_password`、`*_passwd`、`*_token`、`*_key`）。
  - 仅脱敏字面量值，放行环境变量/表达式引用（`os.environ`、`process.env`、`getenv`、`${...}`）。
  - **精确小写键名豁免**（**移除 `key_id`**，保留 `primary_key`、`foreign_key`、`cache_key`、`sort_key`、`public_key`、`max_tokens`、`token_count`、`token_type`、`access_token_ttl`），且**不得绕过 `extra_secrets` 与 `_KNOWN_TOKEN_PREFIX`**（`sk-`、`ghp_`、`AIza`、`AKIA`）。
  - 增补观测项 `redacted_lines_count` 与 `redacted_files_count`。
  - 实现采用“键名捕获 + 回调判定函数 `sub(fn)`”，供 `Redactor.text()` 与 `contains_unredacted_credential()` 共用。
- **`EvidenceVerifier` 脱敏视图兼容**：
  - 优先匹配原始 staging 文本；不命中且窗口存在脱敏变化时，再对整段窗口经同一 `Redactor.text()` 脱敏后比对（防跨行不一致）。
  - **防空洞证据阈值（已按源码核对收紧）**：**仅当该引文行实际含 `[REDACTED]`（发生过脱敏替换）时**，要求剥离 `[REDACTED]` 后剩余 `>= 8` 个有效字符，否则强制降级 `NEEDS_REVIEW`（避免误杀 `return`、`x = y`、`auth()` 等合法短代码行）。
- **`model_access_v3`（同步 bump `ACCESS_POLICY_VERSION = "model_access_v3"`）**：
  - 同步更新 `src/yasasa/runner/staging.py` 与 `src/yasasa/recon/manifest.py` 中的两份 `_SENSITIVE_BASENAME_PATTERNS`（优先抽为共享常量）。
  - 放行普通 `.py`/`.js`/`.ts`/`.jsx`/`.tsx`/`.mjs`/`.cjs` 业务源码（不再误杀 `token.py`/`credentials.py`/`secret_store.py`/`password_utils.py`），继续拒绝私钥/证书后缀（`*.key`/`*.pem`/`*.p12`/`*.pfx`/`*.jks`/`*.keystore`/`id_rsa*`）。
  - 新增只读非敏感配置白名单（`package.json`、`tsconfig.json`、`pyproject.toml`、`setup.cfg`、`next.config.*`、`vite.config.*`、`docker-compose*.yml`、`.github/workflows/*.{yml,yaml}`），显式排除 `.env*`/`*secret*`/`*credential*`/`*prod*`/`*local*`。
  - **关键例外**：在 `staging.py` 的 `hidden_path` 检查前为 `.github/workflows/*.{yml,yaml}` 开精确例外（仍校验无软链、非 `.env*`、`< 256 KiB`）。
- **`GatewayCache` 键**：`agent` 模式复用 `extra_cache_parts` 注入 `caseboard_digest_hash` 与 `hypothesis_hash`，`default` 模式传 `None` 字节级零改动。

---

## 6. 分步落地计划与验收门禁

- **阶段 0（PR #11 + 本 PR）**：PR #11 已合并（`1a46ec8`）；本 PR 纯文档清理 `docs/architecture.md`、归档 Change 9、落地 `AGENTS.md` / `CLAUDE.md` / `GEMINI.md` 与本 RFC。
- **阶段 1（Change 10a / PR #12 — 视野解锁）**：`redaction_v4` + `EvidenceVerifier` 脱敏视图（含 `[REDACTED]` 限定 `< 8` 字符阈值）+ `model_access_v3`（含 `.github/workflows` 例外与共享敏感文件名常量）+ 诊断观测计数 + `fastmcp/server/auth` 回归。
- **阶段 2（Change 10b / PR #13 — `Caseboard` 与 `agent` 主循环）**：新建 `src/yasasa/caseboard/` + 调度层 `ScopedBudgetView` + 扩展 `MAP`（新增 `config.py` `map_model_tier: Literal["fast", "strong"] = "strong"`）+ 0-Token `Signal Scorer` / `HypothesisPlanner` + `Investigator`（过滤 `record_helper_note`/`propose_hypothesis` 不入冻结 `ToolName` 和 `Observation.tool_name`）+ `caseboard.json` / `review_queue.md` + `_advisory.py` 通道声明。
- **阶段 3（阳性对照验收，两段式门禁）**：
  - 既有靶标（`fastmcp/server/auth`、`dulwich`、`node-express-boilerplate`、`mcp/fetch` + `--skip-prefilter` 对照）+ 3–4 个严格隔离的独立公开 `pre-patch` 阳性对照（锁定 `repo + commit + CVE/GHSA`）。
  - 硬工程门禁：零崩溃、零 `RedactionError` 逃逸、`default` 召回不回退（`createNodejsApp.js:11` 保持命中）、`unselected_signals` 漏斗完整。
  - 效果基准（决定 Change 11 排期）：阳性对照至少 50% 命中 `CONFIRMED` 或 `NEEDS_REVIEW`；按来源输出唯一新增线索数、有效可核对线索数、**每 100k Token 有效可核对线索数**与 TS/JS 符号工具空命中率。
- **阶段 4（Change 11+ 候选）**：`run_yasa_targeted` 工具化、`tree-sitter` + `tsconfig.json` `paths` 展开、`merge.py` 受控放开 `include_entrypoints`、扩展 Java/Spring 与 Go/Gin。

---

## 7. 源码核对结论（已于 `main @ 1a46ec8` 全部核实）

| # | 核对项 | 源码事实 | 已定稿决策 |
| --- | --- | --- | --- |
| 1 | `tools/runtime_memory.py` 复用评估 | `SnapshotMemory` 仅 105 行，为 `read_file_lines` 物理读 LRU（64 项 / 2 MiB） | 新建 `src/yasasa/caseboard/`，继续复用 `SnapshotMemory` 做读去重 |
| 2 | `BudgetTracker` 子帽能力 | 无子预算支持；仅全局 `max_llm_calls`/`max_total_tokens` 与 `add_settlement_listener()`；`budget_tripped` 置位即杀全局 | 保留全局 `BudgetTracker`，调度层挂 `ScopedBudgetView`（超子帽抛局部异常，并同步管 `max_llm_calls`） |
| 3 | `loop_v3` 与状态写入工具 | `loop.py` 兼容状态写入且修复重审计入 `max_steps`；但 `Observation.tool_name`（`runtime_diagnostics.py:92-99`）与冻结 `ToolName`（`contracts.py:29-36`）均为 strict 枚举 | 状态写入工具跳过 `Observation` 上报，且映射 `audit_report.json 1.2` `investigation_trace` 时过滤掉它们 |
| 4 | `EvidenceVerifier` 脱敏视图 | `verifier.py:165-172` 当前直接读原始未脱敏 staging 文件 | 原文未中且含脱敏时再用 `Redactor.text()` 视图比对；`< 8` 字符降级仅对含 `[REDACTED]` 行触发 |
| 5 | `redaction_v4` 与 `staging.py` 耦合 | `staging.py:75` 拒 `.github/`；`recon/manifest.py:44-62` 存在第二份黑名单；`DEFAULT_EXCLUDED_DIRS` 不含 `scripts/`、`bin/`、`cli/` | 为 `.github/workflows/*.{yml,yaml}` 开精确例外、抽取共享敏感文件名列表、用回调 `sub(fn)` 实现精确豁免（不绕过 `extra_secrets`/`_KNOWN_TOKEN_PREFIX`） |
| 6 | `audit_report.json 1.2` 与 `GatewayCache` | `NormalizedFinding.checker_id` 为普通 `str`（`hops` 可为 `[]`）；`agent_critic.py:216` 已有 `extra_cache_parts` | `agent_hypothesis`/`agent_pivot` 兼容 1.2；`DROPPED_*` 留 `caseboard.json`；`_advisory.py` 补通道声明；`default` 缓存键字节级零改动 |
| 7 | Stage 0 `recon` 默认模型层 | `recon/agent.py:351` 当前默认已是 `tier="strong"` | `config.py` 新增 `map_model_tier: Literal["fast", "strong"] = "strong"` 并加入环境变量拆分集 |
