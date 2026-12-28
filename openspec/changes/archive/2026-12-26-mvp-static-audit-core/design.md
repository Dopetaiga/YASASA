# Design

## Context

[提案](./proposal.md) 描述 Phase 0 背景。基线为 Linux/WSL2（Ubuntu 24.04），本机记录的引擎版本为 `yasa 0.2.30-inner-dev (build 20260717, commit 68ee3cea)`。以下是已有记录，本轮规划不执行引擎。

### YASA 契约证据状态表

| 证据状态 | 观察或约定 | 使用边界 |
| --- | --- | --- |
| 本机实测确认 | `~/.yasa-agent/tools/linux-x86-64/yasa/` 下的 `yasa` 与 `deps/uast4py` 可执行。即使 `yasa --help` 也会在 `cwd` 创建 `logs/`，只读目录下会崩溃 | 每次探测与扫描均须隔离工作目录。运行时记录实际版本 |
| Phase 0 观察，待任务 2.2 真跑复验 | `YASA_EP_MEM_LIMIT_DELTA_MB` 的行为、`--uastSDKPath`、`--dumpEntrypoint`、解析失败日志格式、`report.sarif` 与 `scan_summary.json` 的字段和空结果表示 | 用脱敏样例记录各版本实际产物，未知计数不可推断为零 |
| 项目自行约定 | 物理副本、默认内存参数 512 MB、默认超时 120 秒、报告版本、状态与退出码 | 属于适配层策略，不能据此声称存在 OS 级内存上限或完整沙箱 |

模型接口采用标准 OpenAI-Compatible HTTP 子集，本地 Magpie 为可选实例。

## Goals / Non-Goals

**Goals:**
- 建立清晰的 **Immutable Core（不可变编排与确定性工具内核）** 与 **Mutable Artifacts（版本化规则与研判模板资产层）** 物理边界，使 Change 2（`controlled-rsi-eval-loop`）可以直接对资产层做补丁、回归与回滚，而无需重构核心代码。
- 用极简、透明、100% 可独立讲解和重写的 Python 3.12 + Pydantic v2 代码实现状态机、AST 切片、多级路由缓存网关和确定性证据验真器。
- 在低预算条件下稳定完成真实开源 Python 仓库的单仓静态安全审计，如实披露覆盖缺口与不确定性，提供 2 分钟人工核对清单。

**Non-Goals:**
- 本设计不包含离线 CVE 基准测试执行器、失败归因（Failure Attribution）与规则自动打补丁/回滚门禁（将在 Change 2 中设计并挂载到本设计预留的资产层与 JSON 契约之上）。
- 不引入 LangGraph / CrewAI / AutoGen 等重型黑盒编排框架。
- 不实现 ACP 订阅代理底座（仅在 `ModelGateway` 保留抽象接口，MVP 只落地标准 OpenAI-Compatible HTTP 实现）。

## Decisions

### 1. 目录分层：Immutable Core vs Mutable Artifacts

```text
YASA-Agent/
├── pyproject.toml                  # uv + Python 3.12 + pytest + ruff
├── src/yasa_agent/                 # [Immutable Core] 不可变内核（人工掌控，禁止自修改）
│   ├── cli.py                      # typer/click CLI: doctor, audit
│   ├── config.py                   # Pydantic Settings (env + yaml)
│   ├── models/                     # 强类型数据契约 (Finding, Slice, Verdict, Telemetry)
│   ├── runner/                     # yasa-python-runner: 范围裁剪、子进程护栏、SARIF归一化去重
│   ├── slicer/                     # ast-context-slicer: Python AST 最小上下文切片与预算控制
│   ├── gateway/                    # tiered-model-gateway: OpenAI兼容路由、降级、磁盘缓存、熔断
│   ├── pipeline/                   # falsification-audit-pipeline: 状态机、Critic、证据验真器
│   └── report/                     # audit-cli-reporting: JSON / Markdown / 静态 HTML 渲染
├── artifacts/                      # [Mutable Artifacts] 版本化可进化资产（Change 2 进化目标）
│   ├── rules/
│   │   └── python_mvp_cwe.json     # CWE-78 / CWE-22 / CWE-918 初始 YASA 规则包
│   └── playbooks/
│       ├── prefilter_v1.md         # fast 层级轻量初筛模板
│       └── critic_v1.md            # strong 层级先证伪反证模板
└── tests/                          # 单元测试 + WSL2 真实 YASA 端到端集成测试
```

- **理由**：将规则 JSON 与研判 Prompt 模板抽离到 `artifacts/` 并强制计算内容哈希（`rule_bundle_hash`、`playbook_hash`），既能驱动磁盘缓存失效，又能让 Change 2 的 RSI 引擎以 Git Diff 形式精准演化资产层。
- **备选方案**：把规则和 Prompt 写死在 Python 源码里 → 被否决，因为会破坏不可变内核边界，且难以做版本化评测对比。

### 2. 文件隔离与进程生命周期

- 目标目录只读。仅在目标外创建过滤后的**物理隔离临时副本**（staging），不保留符号链接或硬链接。默认排除 `tests/`、`test/`、`docs/`、`.venv/`、`__pycache__/`。显式调整范围仍须排除 `.git/`、`.yasa-cache/` 与报告输出。缓存和输出写入目标外，拒绝指向目标内的写入配置。
- 复制、路径回映、片段与引用读取均按解析后的路径组件校验根目录边界和排除规则。跳过越界、断裂或循环链接，把链接相对路径及原因记入 `skipped_symlinks`。仓内链接仅可物化为符合范围的独立副本。引擎路径只能映射到 staging 清单内的相对路径，禁止回读原仓或任意绝对路径。
- 所有 `yasa` 调用（含 `doctor`、`--help` 和 `audit`）各自指定独立可写临时 `cwd`，与 staging、目标及调用者当前目录分开。临时日志与引擎输出留在该目录，读取所需诊断后清理。这样可隔离正常写入副作用，不能限制进程的所有文件系统访问。
- 启动前检查工具及规则，配置或依赖失败为 `CONFIG_ERROR`。注入 `YASA_EP_MEM_LIMIT_DELTA_MB` 并记录 `mem_limit_env_mb`，该值只配置引擎内部行为。使用 `start_new_session=True`，持续排空 stdout/stderr，流式提取诊断，仅保留脱敏有界日志摘要。
- 超时记 `TIMED_OUT`，其他引擎异常或非零退出记 `ENGINE_ERROR`。向进程组发 `SIGTERM`，有限宽限期后对存活成员发 `SIGKILL`，以 `waitpid` 或等价等待回收直接子进程。清理失败写入 `warnings` 并保留原错误，不能承诺回收脱离进程组的后代。

### 3. Pydantic v2 数据契约

下表是字段类型约定。除显式默认值外字段必填，`T | None` 允许报告未知值。列表无条目时输出空数组。位置使用副本清单中的相对路径与从 1 起算的闭区间行号。

- `RunStatus = Literal["COMPLETED", "PARTIAL", "TIMED_OUT", "ENGINE_ERROR", "INVALID_OUTPUT", "CONFIG_ERROR"]` 用于运行及扫描阶段，阶段只记录自身结果。
- `VerdictStatus = Literal["HIGH_CONFIDENCE", "FALSE_POSITIVE", "NEEDS_REVIEW_UNVERIFIED", "BUDGET_SKIPPED", "LLM_ERROR"]` 仅用于告警条目。

| 模型 | 字段与类型 |
| --- | --- |
| `RuleManifest` | `rule_files: list[str]`、`rule_bundle_hash: str`（规范化合并规则的 SHA-256） |
| `TraceHop` | `file_path: str`、`start_line: int`、`end_line: int`、`snippet: str`、`role: str` |
| `NormalizedFinding` | `finding_id: str`、`checker_id: str`、`rule_name: str`、`cwe_tag: str`、`entrypoint_file: str`、`entrypoint_func: str`、`entrypoint_attr: str`、`sink_file: str`、`sink_line: int`、`duplicate_count: int = 1`、`hops: list[TraceHop]` |
| `SliceSummary` | `finding_id: str`、`files_included: list[str]`、`char_count: int`、`estimated_tokens: int`、`truncated: bool`、`compression_ratio: float`、`fallback_mode: Literal["ast", "line_window"]`、`notes: list[str]` |
| `ContextSlice` | 继承 `SliceSummary` 全部字段，另含带原始行号的 `snippet_blocks: list[str]`。报告只导出摘要 |
| `EvidenceCitation` | `file_path: str`、`start_line: int`、`end_line: int`、`symbol_or_quote: str`、`reason: str`、`verified: bool = False` |
| `ChecklistItem` | `question: str`、`file_path: str`、`line: int`、`expected_if_vulnerable: Literal["YES", "NO"]` |
| `AuditVerdict` | `finding_id: str`、`status: VerdictStatus`、`confidence: float \| None = None`、`falsification_summary: str \| None = None`、`remediation_suggestion: str \| None = None`、`model_used: str \| None = None`、`error_reason: str \| None = None`、`evidence: list[EvidenceCitation]`、`checklist: list[ChecklistItem]`、`verification_status: Literal["PASSED", "FAILED", "NOT_APPLICABLE"]`、`hallucination_rejected: bool = False`、`cache_hit: bool = False` |
| `ScanDiagnostics` | `run_status: RunStatus`、`yasa_exit_code: int \| None`、`yasa_version: str \| None`、`excluded_dirs: list[str]`、`skipped_symlinks: dict[str, str]`、`parse_failures: dict[str, str]`、`files_scanned: int \| None`、`entrypoints_count: int \| None`、`sources_count: int \| None`、`sinks_count: int \| None`、`mem_limit_env_mb: int`、`timeout_seconds: int`、`timed_out: bool`、`log_excerpt: str`、`warnings: list[str]` |
| `RunTelemetry` | `stage_timings_ms: dict[str, int]`、`llm_calls_used: int`、`llm_calls_limit: int`、`tokens_by_tier: dict[str, int]`、`usage_status: Literal["actual", "mixed", "estimated", "none"]`、`cache_hits: int`、`cache_misses: int`、`hallucination_rejected_count: int`、`budget_tripped: bool` |

`NormalizedFinding.finding_id = sha256(entrypoint_file, entrypoint_func, sink_file, sink_line, rule_name)[:16]`，与去重五元组同序，取十六进制摘要前 16 位。组合哈希统一按有序数组编码为紧凑 UTF-8 JSON，对象键排序，避免拼接歧义。条目、切片摘要与结论按 `finding_id` 关联。切片含行号和省略标注合计最多 12,000 字符，`compression_ratio` 为输出字符数除以裁剪前字符数，空输入记 0。片段供阅读，无独立解析保证。

#### 唯一对外版本化根对象 AuditReport

| 分组 | 字段与类型 |
| --- | --- |
| 版本与标识 | `schema_version: Literal["1.0-draft", "1.0"] = "1.0-draft"`、`run_id: str`、`created_at: datetime`（UTC）、`app_version: str`、`yasa_version: str \| None`（与诊断一致） |
| 输入溯源 | `target_repo_name: str`、`repo_fingerprint: str \| None`、`config_fingerprint: str`（剔除凭据、认证头与敏感参数后计算）、`rule_manifest: RuleManifest \| None`、`playbook_hashes: dict[str, str]` |
| 执行结果 | `run_status: RunStatus`、`scan_diagnostics: ScanDiagnostics`、`findings: list[NormalizedFinding]`、`slices_summary: list[SliceSummary]`、`verdicts: list[AuditVerdict]`、`telemetry: RunTelemetry` |

启动失败时无法获取的工具版本、仓库指纹或规则清单可为 `null`，诊断须说明原因。开发期输出 `1.0-draft`。Change 1 两项必过门禁通过后、归档前将默认输出冻结为 `1.0`，同步 JSON Schema、样例与往返测试。子模型不单独版本化。

### 4. 状态机与异常报告

保留 `INIT -> SCAN -> SLICE -> PRE_FILTER -> CRITIC -> VERIFY_EVIDENCE -> REPORT`，按以下条件处理例外。

1. 优先处理配置错误、超时与引擎异常，直接进入诊断报告。仅当引擎退出码为 0，且有效 `report.sarif` 明示空结果或有效 `scan_summary.json` 明示零条时，才可确认零告警。两者都缺失、已生成的产物损坏、相互矛盾或无法确认结果均为 `INVALID_OUTPUT`。非空结果需要有效 SARIF 明细。错误报告顶部显著告警，禁止将空数组解释为成功。
2. 仅在 `scan_diagnostics.run_status == "COMPLETED"` 且确认有效空结果时正常短路，直接进入 `REPORT`，零模型调用。解析失败文件始终披露，存在覆盖缺口则扫描与整次运行记 `PARTIAL`，空列表只出诊断报告。扫描成功后模型阶段出错只改变根状态。
3. `ModelGatewayError` / `SCHEMA_VALIDATION_FAILED` 仅将相应条目标为 `LLM_ERROR`，其他条目可继续。预算拒绝的未完成条目标为 `BUDGET_SKIPPED`。两者须填脱敏 `error_reason`，缺失的置信度、反证摘要、修复建议和实际模型名均为 `null`，不伪造 `0.0` 或模型名。任一条目未完成或发生熔断时根状态为 `PARTIAL`。
4. `verified` 只表明引用可定位。文件和声明行区间须有效，仅符号或片段匹配允许在区间前后 ±2 行内核对，窗口限制在文件内。条目按最终验真结果记 `PASSED`、`FAILED` 或未验真的 `NOT_APPLICABLE`。曾拒绝引用则条目保留 `hallucination_rejected=true`，即使重审修正也按告警计一次，合计为 `telemetry.hallucination_rejected_count`。最终无法验真的结论标为 `NEEDS_REVIEW_UNVERIFIED`。引用真实不保证推理正确，须按 2 分钟清单人工复核。

### 5. 缓存身份与预算结算

- SQLite 缓存位于目标外的 `.yasa-cache/gateway_cache.db`。唯一键为 `sha256(repo_fingerprint | rule_bundle_hash | finding_id | stage | playbook_hash | resolved_model_id | prompt_params_hash | schema_version)`。竖线表示按序编码的字段边界。只缓存通过 Schema 校验并脱敏的成功结果及用量。
- `repo_fingerprint` 为过滤后 staging 内按相对路径排序的 `(relative_path, sha256(file_bytes))` 清单的 SHA-256，不依赖 Git。未提交内容及非 Git 目录均按实际字节计，排除目录、`.git/`、`.yasa-cache/` 和报告输出不参与。
- `rule_bundle_hash` 取自 `rule_manifest`，`playbook_hash` 来自当前阶段的 `playbook_hashes`。每次选定端点后按实际模型标识 `resolved_model_id` 查缓存，层级名不能替代模型。切换底层模型须更换标识。`prompt_params_hash` 覆盖脱敏后的实际提示输入、修复反馈和生成参数。命中不新增调用或 Token。
- 每次真实 HTTP 请求（含传输重试、Fallback、Schema 修复与重审）发出前原子检查 `llm_calls_used < max_llm_calls` 且已结算量 + 在途预留量 + `estimated_prompt_tokens + max_output_tokens` 不超过 `max_total_tokens`。获准后预留本次额度，发出即计一次，失败不退调用次数。拒绝时不发送，置 `budget_tripped=true`。
- 完成后释放该笔预留并按真实 `usage` 结算，缺失或无响应按非零估算记账，单笔标为 `estimated`。运行级 `usage_status` 分别为全实报 `actual`、全估算 `estimated`、两者并存 `mixed`、无请求 `none`。实报超过预算仍按实记账并熔断，预估不能保证供应商最终扣费上限。

### 6. CLI 与报告安全

配置逐项按 `CLI > 环境变量 > YAML > 默认值` 合并。`doctor` 默认离线检查本地工具、权限、规则与配置结构，仅 `--check-api` 发起真实连通探测。`--offline` 禁止联网，与 `--check-api` 同用为配置错误。离线及免鉴权本地端点无需云端 Key。

| 退出码 | 含义 |
| --- | --- |
| 0 | 自检通过或完整成功，告警数量不决定退出码 |
| 1 | 未归类内部错误 |
| 2 | 配置、依赖或自检失败 |
| 3 | `ENGINE_ERROR`、`TIMED_OUT`、`INVALID_OUTPUT` |
| 4 | `PARTIAL`，包括预算熔断 |
| 5 | 报告写入失败，优先于原运行退出码，终端保留原始状态 |

HTML 模板使用 Jinja2 `autoescape=True`，不把不可信内容标记为安全 HTML。Markdown 对原始 HTML 转义，代码围栏长于内容中最长的同类连续定界符。所有格式、终端、缓存与日志在写出前脱敏，禁止 API Key 或认证头落盘，错误摘要和模型回显同样处理。

## Risks / Trade-offs

- 物理副本增加临时磁盘占用。空间不足或清理失败须披露，禁止回退到原目录执行。
- 内存参数效果待复验。进程组超时只能限制等待时间，不能承诺 OS 级内存隔离。
- 解析失败、切片截断与估算用量各自显式标注，避免把不完整的数据当作确定结论。

## Migration Plan

1. 使用当前 Linux/WSL2 原生文件系统 Git 工作树根目录（例如 `<REPO_ROOT>`），兼容独立 worktree。工具路径可配置。
2. 迁移后先做离线自检，分别验证离线回归与本地 WSL2 集成。真实 OpenAI-Compatible API / Magpie 联调为可选实验，不阻塞验收与版本冻结。
