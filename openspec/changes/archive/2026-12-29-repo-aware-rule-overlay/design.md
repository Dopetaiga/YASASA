# Design

## Context

`yasasa` 当前通过确定性状态机 `INIT -> SCAN -> SLICE -> PRE_FILTER -> CRITIC -> VERIFY_EVIDENCE -> REPORT` 执行单仓静态审计（动机见 `proposal.md - Why`）。几个直接影响本设计的既有事实与约束：

- **规则加载与合并（`src/yasasa/artifacts.py`、`src/yasasa/runner/executor.py`、`src/yasasa/runner/sharding.py`）**：`load_rule_bundle()` 校验 JSON 对象/列表与 `checkerIds`/`entrypoints`/`sources`/`sinks`/`sanitizers` 字段，按 `checkerIds` 去重合并并生成 `RuleManifest(rule_files, rule_bundle_hash)`；`_append_unique()` 当前按遇序追加而非规范排序；`run_scan()` 每次重新从 `rule_paths` 加载规则并写入独立临时 `work_dir/merged_rules.json` 传给 `yasa --ruleConfigFile`。
- **实测规则短板（本机已观察）**：`artifacts/rules/python_mvp_cwe.json` 含 `httpx2.AsyncClient.get` 等项，但缺少真实使用的 `httpx.AsyncClient.get`；项目实测基线显示在 `crawl4ai/deploy/docker/` 上基础规则包漏报 `mcp_bridge.py:75` 的 `httpx.AsyncClient.get`，而原生 YASA 规则能检出该点。
- **白名单与访问隔离（`src/yasasa/runner/staging.py`、`src/yasasa/tools/sandbox.py`）**：`model_accessible_files` 当前仅收录受控语言源码（Python 仅 `.py`，JS/TS 仅 `.js/.ts/.jsx/.tsx/.mjs/.cjs`），不含 `pyproject.toml`/`package.json`/`go.mod` 等项目清单；`ACCESS_POLICY_VERSION = "model_access_v2"` 与 `TOOL_IMPL_VERSION = "tools_v3"` 参与 Critic 缓存键哈希。
- **报告发布与隔离（`src/yasasa/report/__init__.py`、`tests/test_report_imports.py`）**：`write_reports()` 执行 `run_dir.mkdir(exist_ok=False)` 并最后原子发布顶层 `audit_report.json`；6 份冻结 Schema（`audit_report_v1.0/1.1/1.2`、`eval_report_v1.0/1.1`、`evolution_report_v1.0`）字节 SHA-256 锁定；纯报告读取路径严禁导入执行层模块。
- **配置与混合 YAML 校验（`src/yasasa/config.py`、`src/yasasa/eval/config.py`）**：`doctor --config` 委托 `load_experiment_config()` 按 `_INT_SETTINGS_KEYS`/`_BOOL_SETTINGS_KEYS` 精确拆分校验，保持 `extra="forbid"`。

### 架构分层：不可变核心 vs 可变/运行期产物

| 层次 | 目录/文件 | Change 9 职责与约束 |
| --- | --- | --- |
| **Immutable Core（零运行时自修改）** | `src/yasasa/agent/`、`src/yasasa/tools/`、`src/yasasa/pipeline/`、`src/yasasa/runner/`、`src/yasasa/gateway/`、`src/yasasa/recon/`（新增） | 提供确定性状态机、Stage 0 侦察循环、锚点验真、规范合并、预算/脱敏/信任域锁；不写回仓库资产。 |
| **Versioned Mutable Artifacts（版本化静态资产）** | `artifacts/rules/*.json`、`artifacts/playbooks/critic_v1.md`、`artifacts/playbooks/prefilter_v1.md`、`artifacts/playbooks/recon_v1.md`（新增） | 基础规则包本变更字节零改动；新增 `recon_v1.md` 纳入 `DEFAULT_PLAYBOOK_RELATIVE_PATHS` 之外的可选加载映射（避免破坏既有报告的 `playbook_hashes` 预期）。 |
| **Ephemeral Run-Scoped Artifacts（运行期临时产物）** | 临时 `yasa_overlay_*/rule_overlay.json`；发布时 `<output_dir>/<run_id>/rule_overlay.json` | 仅本次运行有效，经 `rule_overlay_v1` 严格校验与源码锚点验真后合并至 `work_dir/merged_rules.json` 传给 `yasa`。 |
| **Frozen Report Contracts（字节锁定）** | `artifacts/schemas/*.schema.json` | 6 份历史 Schema SHA-256 字节零改动。 |

## Goals / Non-Goals

**Goals:**
- 通过可选、有界、默认关闭的 Stage 0（`RECON`）动态发现目标仓框架入口、自定义包装 Sink、Source 与净化函数，减少对人工补录静态 Sink 列表的依赖。
- 复用现有 `BoundedAgentLoop`（`loop_v3`）、`BudgetTracker`、`StagingFileSandbox`、`redaction_v3` 与信任域锁定，保持零新增第三方依赖和可独立复现的确定性设计。
- 对 `rule_overlay.json` 实施强类型 Schema 校验、硬数量/字节上限与源码锚点防幻觉验真，并确保缓存键隔离与优雅回退。
- 保持 `rule_overlay_v1` schema 对 Python、JS/TS 及未来 Go/Java/PHP 适配器的前向兼容。

**Non-Goals:**
- 不改变 `rule_overlay_mode="off"`（默认）或 `--offline` 模式下的既有行为、LLM 调用数、基础规则哈希与缓存键。
- 不将 Stage 0 发现的规则自动写回 `artifacts/rules/` 或发起任何 Git 修改（受控跨样本进化仍归属 `controlled-artifact-evolution`）。
- 不修改 `model_accessible_files`、`ACCESS_POLICY_VERSION`、`TOOL_IMPL_VERSION`、`AGENT_LOOP_VERSION`、`VERIFIER_VERSION` 或 6 份冻结报告 Schema。

## Decisions

### Decision 1: 新增 `src/yasasa/recon/` 独立包并保持 `BoundedAgentLoop` 与 `tools_v3` 零改动

**选择**：新建 `src/yasasa/recon/`（参考 `src/yasasa/tools/fast_locator.py` 的复用模式）：
- `schemas.py`（叶模块，仅依赖标准库、`pydantic`、`yasasa.security`）：定义 `RULE_OVERLAY_SCHEMA_VERSION = "rule_overlay_v1"`、`RuleOverlay`、`OverlaySinkRule`、`OverlaySourceRule`、`OverlaySanitizerRule`、`OverlayEntrypointRule`、`RuleOverlaySummary`、`serialize_rule_overlay()` 及安全校验。供 `report/` 与 `recon/` 共用而不违反 `test_report_imports.py` 隔离。
- `manifest.py`：Stage 0 专用的受限项目清单只读白名单读取器（`read_project_manifest` + `list_project_manifests`）。
- `verifier.py`：`RuleOverlayVerifier`（复用 `safe_read_file_bytes` 对每条规则的 `anchor_file:anchor_line` 与 `anchor_symbol_or_quote` 进行确定性防幻觉校验）。
- `merge.py`：`merge_rule_overlay(base_bundle, overlay) -> RuleBundle`（规范排序、去重、计算 `effective_rule_bundle_hash` 与 `overlay_hash`）。
- `agent.py`：`BoundedRepoReconAgent`，配置 `BoundedAgentLoop[RuleOverlaySubmissionIngest]`，挂载既有 5 项只读工具 + Stage 0 私有 `read_project_manifest` + 终止工具 `submit_rule_overlay`。

**备选方案与取舍**：
- 方案 B：把 `read_project_manifest` 加进 `src/yasasa/tools/code_tools.py` 并把 `pyproject.toml`/`package.json` 塞进 `model_accessible_files`。放弃原因：会改变 `ACCESS_POLICY_VERSION` 和 `TOOL_IMPL_VERSION`，触发全部 Critic 历史缓存失效并扩大 Critic/Verifier 的非源码访问面。
- 方案 C：新建独立 LLM 循环。放弃原因：重复实现协议校验、重复调用抑制、尾步收敛、预算原子控制与 `RedactionError` 透传，违背复用 `BoundedAgentLoop` 的约束。

### Decision 2: `read_project_manifest` 严格白名单与防泄漏边界

Stage 0 允许读取以下**确定性文件名白名单**（大小写敏感匹配 basename，且拒绝任何隐藏目录分量、符号链接源 `via_symlink`、敏感文件名与 `> 65_536` 字节文件）：
- Python：`pyproject.toml`、`requirements.txt`、`requirements-*.txt`、`setup.py`、`setup.cfg`、`Pipfile`、`poetry.lock`（仅前 64 KiB 截断提示，不鼓励全量读取）
- JS/TS：`package.json`、`tsconfig.json`、`jsconfig.json`
- 未来多语言预留：`go.mod`、`pom.xml`、`build.gradle`、`build.gradle.kts`、`composer.json`、`Cargo.toml`

实现约束：
- 由 `StagingView` 创建后针对 `staging_dir` 额外执行轻量 `discover_manifest_files()`（沿用 `dir_fd + O_NOFOLLOW + fstat`、`skip` 任何 `skipped_symlinks` 或 `via_symlink` 祖先），不改动 `StagingView.model_accessible_files`。
- 输出经 `Redactor`（`redaction_v3`）脱敏并受单次 `4_000` 字符、单文件 `64 KiB`、Stage 0 清单总扫描 `256 KiB` 限制；`RedactionError` 立即穿透中止。
- **不将** `.env`、`*.yaml`、`settings.json`、`config.json` 等可能含凭据的配置纳入清单白名单。

### Decision 3: `rule_overlay_v1` 数据契约、硬上限与 YASA CLI 映射

以下结构直接对应本机已验证的 YASA `--ruleConfigFile` JSON 格式（`artifacts/rules/python_mvp_cwe.json` 与 `js_ts_mvp_cwe.json`）：

```json
{
  "schema_version": "rule_overlay_v1",
  "language": "python",
  "checker_ids": ["taint_flow_python_input"],
  "repo_fingerprint": "<64-hex>",
  "base_rule_bundle_hash": "<64-hex>",
  "model_used": "strong-model-id",
  "sources": [
    {
      "yasa_kind": "TaintSource",
      "path": "request.headers",
      "scope_file": "",
      "scope_func": "",
      "cwe_tag": null,
      "rationale": "Custom request header helper feeds user-controlled strings",
      "anchor_file": "app/api.py",
      "anchor_line": 18,
      "anchor_symbol_or_quote": "request.headers"
    }
  ],
  "sinks": [
    {
      "yasa_kind": "FuncCallTaintSink",
      "fsig": "httpx.AsyncClient.get",
      "args": [0],
      "cwe_tag": "CWE-918:SSRF",
      "rationale": "Async HTTP client fetches caller-supplied URL in MCP bridge",
      "anchor_file": "deploy/docker/mcp_bridge.py",
      "anchor_line": 75,
      "anchor_symbol_or_quote": "client.get"
    }
  ],
  "sanitizers": [
    {
      "yasa_kind": "TaintSanitizer",
      "fsig": "validate_allowed_host",
      "cwe_tag": null,
      "rationale": "Strict host allowlist validator returns normalized URL or raises",
      "anchor_file": "deploy/docker/security.py",
      "anchor_line": 42,
      "anchor_symbol_or_quote": "def validate_allowed_host"
    }
  ],
  "entrypoints": [
    {
      "kind": "HTTP",
      "file_path": "deploy/docker/server.py",
      "func_name": "handle_fetch",
      "rationale": "Custom FastAPI wrapper registers HTTP route handler",
      "anchor_file": "deploy/docker/server.py",
      "anchor_line": 29,
      "anchor_symbol_or_quote": "def handle_fetch"
    }
  ]
}
```

**字段与硬上限约定（项目约定，均通过 Pydantic `extra="forbid"` + `strict=True` 校验）**：
- `sources` 最多 `20` 项；`sinks` 最多 `30` 项；`sanitizers` 最多 `20` 项；`entrypoints` 最多 `20` 项；四类合计最多 `60` 项；序列化后 `rule_overlay.json` UTF-8 不超过 `65_536` 字节（`64 KiB`）。
- `sinks[].fsig` 必须匹配受控签名正则 `^[A-Za-z_$][A-Za-z0-9_.$]{0,127}$`（禁止通配符/控制字符/空格）。
- `sinks[].args` 仅允许非空整数参数下标（`0 <= i <= 15`）或 `["*"]`。
- `sinks[].cwe_tag` 必填且匹配 `^CWE-[1-9][0-9]{0,4}(:[A-Za-z][A-Za-z0-9_]{0,47})?$`（如 `CWE-918:SSRF`、`CWE-78:CommandInjection`）。
- `sources[].path` 必须非空且长度 `<= 128`（不含 `\x00`/换行）；`scope_file` / `scope_func` 允许空串 `""`；`sanitizers[].fsig` 同样校验受控签名正则。
- `entrypoints[]`：`file_path` 必须位于 `model_accessible_files`；`func_name` 匹配 `^[A-Za-z_$][A-Za-z0-9_.$]{0,127}$`。注：YASA 不同版本对自定义 `entrypoints` 条目 schema 的接受度列为 **待复验观察**（见 Open Questions / 风险）；合并器提供清晰映射函数，并在未验证的字段上宁可跳过也不破坏 `yasa` 启动。
- 每条记录均必填 `rationale`（非占位文本，4~300 字符）与 `anchor_file` / `anchor_line`（`>= 1`）/ `anchor_symbol_or_quote`（非空，<= 200 字符）。
- **锚点验真（`RuleOverlayVerifier`）**：逐条通过 `safe_read_file_bytes`（`dir_fd + O_NOFOLLOW + 262_144`）校验 `anchor_file` 在 `model_accessible_files` 中、`anchor_line` 未越界、且 `anchor_symbol_or_quote` 出现在 `anchor_line ± 2` 行窗口内。任一校验失败触发 `BoundedAgentLoop` 内最多 1 次修复重审；重审仍失败则整个 Stage 0 优雅回退至基础规则包（宁可回退也不把未经锚点验证的半成品规则喂给 YASA）。
- **多语言前向兼容**：`language` 使用扩展友好的受控字面量（当前执行层启用 `"python"` 与 `"javascript"`，契约校验保留 `"go" | "java" | "php"` 扩展枚举注释/映射注册表）；`yasa_kind` 对应 YASA 原生规则分组名（`FuncCallTaintSink`、`TaintSource`、`TaintSanitizer`）。未来接入 Go/Java/PHP 时只需在 `languages.py` 增加 `LanguageProfile` 并在 `manifest.py` 启用对应清单文件，无需修改 `RuleOverlay` 顶层结构或 `AuditPipeline`。

### Decision 4: 运行期临时存储 + `write_reports()` 发布顺序（避免 `FileExistsError`）

**关键发现**：`src/yasasa/report/__init__.py` 中 `write_reports()` 会执行 `run_dir.mkdir(exist_ok=False)`。如果 `AuditPipeline` 提前向 `<output_dir>/<run_id>/` 写入 `rule_overlay.json`，会导致报告写出直接以退出码 5 失败。

**设计**：
1. 在 `AuditPipeline.run()` 内，Stage 0 通过验真后仅在独立临时目录 `tempfile.mkdtemp(prefix="yasa_overlay_")` 写入 ephemeral `rule_overlay.json`（严格位于目标仓外，且在 `finally` 中清理）。
2. 同时通过内存中的 `RuleBundle`（`merge_rule_overlay`）将合并后规则传给 `YasaPythonRunner.run_scan(..., rule_bundle_override=effective_bundle)` 与 `run_sharded_scan(...)`；`executor.py` 照常将其写入 `work_dir/merged_rules.json` 传给 `yasa --ruleConfigFile`，且 `rule_manifest.rule_files` 仅记录逻辑名（例如 `[*base_rule_files, "rule_overlay.json"]`），**绝不泄露宿主 `/tmp/yasa_overlay_...` 路径**。
3. `AuditPipeline.run()` 返回结果时，通过可选 `overlay_artifact` 回调/返回值（不改动 `AuditReport 1.2` 冻结模型字段！）向 `cli.py:execute_audit()` 交付序列化后的 `rule_overlay.json` 文本与 `RuleOverlaySummary`。
4. `write_reports()` 新增可选 `overlay_builder: Callable[[], str] | None = None`（与既有 `diagnostics_builder` 同构！）：在 `run_dir.mkdir(exist_ok=False)` 及 Markdown/HTML 写出**之后**、顶层 `audit_report.json` 原子发布**之前**，通过 `_stage_and_replace()` 原子写入 `<output_dir>/<run_id>/rule_overlay.json`（沿用符号链接校验、`redaction_v3` 与 `contains_unredacted_credential()` 复检）。
5. 如此既保持 `audit_report.json` 最后发布，又保持 `test_report_imports.py` 隔离（`report/` 仅接收回调函数），且 6 份冻结 Schema 字节零改动。

### Decision 5: 确定性规范合并与 SQLite 缓存键完整性

- **规范合并（`merge_rule_overlay`）**：
  - 仅在有有效 overlay 时启用规范排序去重：对每个 `checkerIds` 桶的 `entrypoints` 与 `sources[k]`/`sinks[k]`/`sanitizers[k]` 按 `(canonical_json_bytes_or_sha256)` 去重后**按规范键升序排序**，确保两次相同内容但生成顺序不同的 overlay 产出完全一致的 `merged_rules.json` 与 `effective_rule_bundle_hash = json_sha256(effective_merged_rules)`。
  - `rule_overlay_hash = json_sha256(canonical_overlay_dict)`（排除非语义性的 `model_used` 字段，或仅包含规则本体 + `language` + `checker_ids` + `base_rule_bundle_hash`？建议包含完整校验后规则集合、语言、`checker_ids`、`base_rule_bundle_hash`，使不同模型的等价规则可共享有效哈希，同时确保任何规则增删改都立即改变 `rule_overlay_hash`）。
- **防止 `compute_finding_rule_hash` 绕过 overlay 变更**：
  - 既往 `state_machine.py` 调用 `compute_finding_rule_hash(finding, rule_bundle.merged_rules, bundle_hash)`。若仅替换 `bundle_hash`，则未受影响的基础 Sink（如 `os.system`）会命中旧的单规则哈希，即便 overlay 新增了 `sanitizer` 或 `source`！
  - **修复**：当 `overlay_active=True` 时，向 `compute_finding_rule_hash()` 传入 `effective_rule_bundle.merged_rules` 与 `effective_bundle_hash`，**并**在 `extra_cache_parts` 中注入 `"rule_overlay_hash": overlay_hash`；当 `rule_overlay == "off"` 或 Stage 0 回退至 base 时，**不**注入 `"rule_overlay_hash"`，保证既有 `off` 模式的缓存键逐字节兼容！
- **Stage 0 自身缓存（可选复用 `GatewayCache`）**：
  - 使用 `CacheContext(repo_fingerprint=staging.repo_fingerprint, rule_bundle_hash=base_rule_bundle_hash, finding_id="rule_overlay_v1", stage="RULE_RECON", playbook_hash=recon_playbook_hash, schema_version="rule_overlay_v1")`，`prompt_params_hash` 纳入 `AGENT_LOOP_VERSION`、`TOOL_IMPL_VERSION`、`ACCESS_POLICY_VERSION`、`REDACTION_POLICY_VERSION`、`manifest_files_digest`、`recon_max_steps`、`max_readonly_calls_per_turn`、`effective_max_output_tokens`。
  - 仅在 `RuleOverlayVerifier` 全部通过、无 Fallback、无混合模型且无 `RedactionError` 时写入缓存；读取命中后**必须重新执行** `RuleOverlayVerifier` 对当前快照的源码锚点复验，复验失败则视为无效并回退 base 或重跑。
  - 注：在 `runtime_diagnostics.json` `1.0` 中，`stage="RULE_RECON"` 会沿用既有 `cache_events` 映射逻辑记入 `"OTHER"`（无需改动冻结 1.0 附件契约）。

### Decision 6: 状态机插入点、模型档位与优雅降级

- 状态序列：`INIT -> [RECON] -> SCAN -> SLICE -> PRE_FILTER -> CRITIC -> VERIFY_EVIDENCE -> REPORT`。
- 触发条件：仅当 `settings.rule_overlay_mode == "auto"` **且** `not offline` **且** 存在允许的 `strong`（优先）或 `fast`（仅在未配置 `strong` 时不可选——默认使用 `strong` 与 Critic 一致，或在 `BudgetTracker` 限额下受控调用）端点。
  - 更清晰简单：**Stage 0 使用 `strong` 档位**（或复用 `settings.strong`；若 `settings.strong` 为空则跳过并优雅回退 `FALLBACK_BASE` + `reason="NO_STRONG_ENDPOINT"`），单次上限 `recon_max_steps`（默认 `6`，`1..12`），共享同一 `BudgetTracker`（不单独绕过 `max_llm_calls`/`max_total_tokens`！）。
  - 注意：`BudgetTracker` 共享意味着若 `RECON` 触发 `budget_tripped=True`，`RECON` 会回退 base 继续 `SCAN`（因为 `SCAN` 是 0-Token 本地确定性引擎！），后续 LLM 阶段（`PRE_FILTER`/`CRITIC`）则按既有规则记 `BUDGET_SKIPPED` 并将报告状态标为 `PARTIAL`；若 `RECON` 仅自身超步/验真失败/超时/协议错误/网关错误且未触发全局 `budget_tripped`，则记录 `FALLBACK_BASE` 警示并正常用 base 规则跑完 `SCAN -> CRITIC`，不因可选侦察失败而毁掉整次审计。
  - **`RedactionError` 例外**：与全链路一致，立即穿透中止，零新增请求、零缓存写入、零报告发布。
- **互斥计时**：`stage_timings_ms["RECON"]` 仅在执行 `RECON` 时记录（含网关、只读工具、清单读取与 `RuleOverlayVerifier` 耗时），与 `INIT`、`SCAN` 严格互斥（符合既有单调时钟核算契约）。
- **默认 `config_fingerprint()` 影响**：`Settings` 新增 `rule_overlay_mode: Literal["off", "auto"] = "off"` 和 `recon_max_steps: Annotated[int, Field(ge=1, le=12), Strict()] = 6`。因为 `config_fingerprint()` 对 `Settings.redacted_dict()` 取哈希，该哈希会随新增字段自然更新，但在 `rule_overlay_mode="off"` 时 `GatewayCache` 的 `prompt_params_hash` 与 8 项规范缓存键**不**包含这两个字段，从而零缓存失效。

## Risks / Trade-offs

- **[Risk] Stage 0 浪费预算导致高危告警没有预算进入 `CRITIC`** → 限制 `recon_max_steps` 默认 `6`、硬上限 `12`，在 `prompt` 中引导优先读取清单与 `search_code` 快速定位包装函数；`RECON` 共享 `BudgetTracker` 并仅在 `--rule-overlay auto` 显式开启时运行。
- **[Risk] 幻觉 Sink/Sanitizer 污染 YASA 污点分析（例如把危险函数误标为 Sanitizer 导致漏报！）** → 强制每条规则通过 `anchor_file:anchor_line` + `anchor_symbol_or_quote` 确定性锚点校验；`recon_v1.md` 明示“除非源码明确展示严格白名单/转义/类型强转阻断，否则宁可不加 Sanitizer”；同时在 `rule_overlay.json` 与终端/Markdown 摘要显式披露新增 `sanitizers` 数量以供人工复核。
- **[Risk] YASA 版本对自定义 `entrypoints` 条目 JSON 字段差异（待复验观察）** → 在 `merge.py` 中对 `entrypoints` 做独立验证，并在 Task 6.2 的 `crawl4ai/deploy/docker/` 实测中验证 YASA 原生二进制对合并后 `merged_rules.json` 的接受度；如某版本忽略或拒绝非标准 `entrypoints` 格式，默认仅合并经本机验证的 `sources`/`sinks`/`sanitizers` 并在日志中记录跳过的 `entrypoints` 项。
- **[Risk] 清单文件含意外凭据** → `manifest.py` 采用严格 basename 白名单 + 敏感模式排除 + `dir_fd + O_NOFOLLOW` + `64 KiB` 上限 + `redaction_v3`（失败即 `RedactionError` 穿透中止）。
- **[Risk] `write_reports()` 隔离测试回归** → `schemas.py` 保持纯叶模块（仅标准库、`pydantic`、`yasasa.security`），`report/__init__.py` 仅接受可选回调 `overlay_builder` 与 `overlay_summary`，绝不导入 `recon.agent`、`gateway` 或 `pipeline`。
- **[Risk] 资源边界区分声明**：本设计中的 `60` 条上限、`64 KiB` 单清单/`256 KiB` 总清单、`recon_max_steps=6` 均属于**项目约定**的防御性护栏；`dir_fd + O_NOFOLLOW + 262_144`、`loop_v3` 的 16,000 字符轮次封套与 4,000 字符单观察封套继承自已实测验证的既有内核；`httpx.AsyncClient.get` 在 `crawl4ai/deploy/docker/mcp_bridge.py:75` 的漏报为**本机已观察基线**；YASA 对自定义 `entrypoints` 字段的精确行为及 Stage 0 实跑 Token/耗时收益为**待复验观察**（须由 Tasks 第 6 组 A/B 实验实测确认）。

## Migration Plan

1. **零破坏灰度引入**：`rule_overlay_mode` 默认 `"off"`，合并代码后所有现有 CLI 命令、离线回归、报告 Schema 与 Critic 缓存键保持兼容。
2. **受控实验验证**：在独立输出目录跑通 `crawl4ai/deploy/docker/` 的离线确定性测试与在线 A/B（`--rule-overlay off` vs `--rule-overlay auto`），核对 `mcp_bridge.py:75`（`httpx.AsyncClient.get`）召回率、误报率、Token 增量与耗时。
3. **回滚策略**：若在线实验效果不佳或出现回归，只需保持默认 `--rule-overlay off` 或回退相关新增模块即可，不涉及任何持久化 Schema 迁移或基础规则修改。

## Open Questions

- YASA 当前本机二进制版本对合并后 `entrypoints` 自定义项的精确匹配语义需在 A/B 实测时核实（若仅 `sources`/`sinks`/`sanitizers` 被稳定消费，可在 `merge.py` 中对未支持形态给出显式跳过计数）。
- 实测 `crawl4ai/deploy/docker/` 后，需根据召回提升与 Token 成本决定后续变更是否将 `rule_overlay_mode` 默认值保持 `off` 还是提升为 `auto`。
