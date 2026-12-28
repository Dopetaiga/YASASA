# Design: Bounded Audit Agent & Permission Isolation (`bounded-audit-agent`)

## Context

参见 [proposal.md](./proposal.md) 的背景与动机，以及 [docs/architecture-and-flows.md](../../../docs/architecture-and-flows.md) 记录的 Change 1 + Change 2 当前流程。  
本设计在坚持**不可变内核 (`src/yasa_agent/`) + 可变资产 (`artifacts/`)** 与纯防御性静态分析红线的基础上，将**文件访问权限、子进程环境权限、模型出站权限与报告持久化权限**彻底分离，并将审计侧 `CRITIC` 升级为基于标准 OpenAI `tools` 协议的有界只读取证 Agent。

## Goals / Non-Goals

**Goals:**
1. **权限隔离四道防线**：
   - 扫描清单 (`file_manifest`) 与模型可访问白名单 (`model_accessible_files`) 彻底分离（默认仅受控 `.py`、排除隐藏/敏感文件、任何文件或目录符号链接来源子树及超 `262_144` 字节文件；同步遮罩 `finding.hops[].snippet`；切片、工具与验真统一共用 `dir_fd` + `O_NOFOLLOW` + `fstat` 有界读）；
   - `yasa` 子进程（`probe_version` 与 `run_scan` 两处）仅传入最小环境变量白名单，隔离模型凭据；
   - 统一出站与持久化脱敏器（覆盖网关、审计报告、评测/进化报告、`candidate.diff` 与草稿，Fail-Closed）、传输层 `offline` 零出站硬锁（覆盖审计、评测四基线与进化闭环）、`Settings.allow_external_source_transfer` 非环回端点逐次校验、多轮会话禁止跨信任域 Fallback；
   - 任何报告（含诊断报告）写出前拒绝非法输出根目录；可选社区草稿经严格安全文件名与固定 `dir_fd` 原子写出。
2. **标准 OpenAI `tools` 有界取证闭环**：新增 `src/yasa_agent/tools/`（4 项纯 Python 只读工具 + `submit_verdict`）与 `BoundedCriticAgent`，所有决策轮共享 `critic_max_steps`（默认 5），`investigation_trace` 仅存结构化元数据，不截存源码正文、不回显被拒越界路径。
3. **增量缓存与统一预算裁决**：`BudgetTracker` 唯一原子裁决预算（单次实报超预留足额记账+warning，仅累计严格超限 `settled_tokens > max_total_tokens` 时熔断，恰好用尽预算无后续请求不误标 `PARTIAL`）；`NormalizedFinding` 保留 `sink_rule` 支撑精准单规则指纹；Agent 会话缓存保留结论、轨迹与历史幻觉标记并命中复验真。
4. **版本分离与社区披露草稿**：分离历史 `1.0` 读取与 `1.1-draft` -> `1.1` 写出契约；默认关闭 `--emit-advisories`，严格筛选无历史幻觉拒绝且非 `single_pass_llm` 的高置信已验真条目。

**Non-Goals:**
- 不做脱离 YASA 锚点的全仓盲搜自由 ReAct，不赋予写文件/执行命令/联网/动态导入工具。
- 不在本变更改造 RSI 补丁提议器（留待 Change 5），不改动 `benchmarks/offline_mvp_pairs/` 与 `audit_report_v1.0.schema.json`。
- 不实现自动向 GitHub/上游社区发包提交功能。

## Decisions

### 1. 模块布局（不可变内核 vs 可变资产）

```text
src/yasa_agent/
├── config.py                  # Endpoint 仅增 reasoning_effort 标量白名单（None 时序列化省略以兼容旧指纹）；Settings 增 audit_mode / critic_max_steps / allow_external_source_transfer；doctor 精确 4 字段拆分辅助
├── models/contracts.py        # 严格元数据-only ToolTraceStep；NormalizedFinding 增可选 sink_rule；分离历史 AuditReportV1 读取兼容与新版 AuditReport (1.1-draft -> 1.1)
├── runner/
│   ├── staging.py             # StagingView 保留 file_manifest 并新增 model_accessible_files + via_symlink 递归透传与拦截原因
│   ├── normalizer.py          # 从 sinkInfo.sinkRule 提取 NormalizedFinding.sink_rule
│   └── executor.py            # probe_version() 与 run_scan() 共用最小环境变量白名单构造器
├── slicer/ast_slicer.py       # 复用安全读并严格受控于 model_accessible_files 白名单
├── tools/                     # 【新增不可变只读工具沙箱】
│   ├── __init__.py
│   ├── sandbox.py             # StagingFileSandbox: 固定 dir_fd + 逐组件 O_NOFOLLOW + fstat + 262_144B/2MiB/500文件/协作式 2.0s 资源上限
│   └── code_tools.py          # read_file_lines / read_symbol_definition（迭代 AST 栈）/ find_references / list_repo_files + submit_verdict Schema + ToolDispatcher
├── gateway/
│   ├── redaction.py           # 全链路唯一权威脱敏器（端点凭据 + PEM 私钥块/Bearer/sk-/口令字面量，Fail-Closed）
│   ├── budget.py              # BudgetTracker 唯一原子裁决 + 超预留 warning 事件（移除 RunBudgetLedger 动态 monkey-patch）
│   ├── client.py              # 传输层 offline 硬锁 + _send(contains_source=True) 逐端点环回授权校验 + call_with_tools() + 多轮禁止跨信任域 Fallback + 完整消息/工具 Token 估算
│   └── cache.py               # 规范缓存键含 endpoint_model_identity + finding_rule_hash + 策略版本；Agent 会话缓存保留 critic_response + investigation_trace + had_hallucination_rejection
├── pipeline/
│   ├── state_machine.py       # 接入 model_accessible_files、hop.snippet 白名单遮罩、finding_rule_hash、audit_mode="agent"|"single_shot"、缓存命中复验真
│   ├── agent_critic.py        # 【新增】BoundedCriticAgent（共享 critic_max_steps、单轮<=3调用校验、重复抑制、尾步收敛、纯 JSON 收敛兼容、元数据-only 轨迹）
│   └── verifier.py            # EvidenceVerifier 复用安全读并在 model_accessible_files 白名单内校验
├── report/
│   ├── _sanitize.py           # 复用 gateway/redaction.py 统一脱敏器，覆盖 AuditReport 1.1、ToolTraceStep 与草稿
│   ├── _advisory.py           # 【新增】严格条件社区防御性披露草稿生成器（严格 16 位十六进制安全文件名 + 固定 dir_fd + O_NOFOLLOW 原子写）
│   └── __init__.py            # 写入前前置拒绝非法 output_dir（保留 OS 标准祖先软链、拒绝 output_dir 自身软链与目标仓内路径）
├── eval/
│   ├── scorer.py              # 接受冻结版本 {"1.0", "1.1"}，继续拒绝 *-draft / 缺版本
│   ├── reporting.py           # 切换复用唯一权威脱敏器（覆盖 eval/evolution 报告、yasa_engine_leads.md、candidate.diff）
│   └── baselines.py           # single_pass_llm 显式接收 offline 短路 BUDGET_SKIPPED 并接入本地确定性 EvidenceVerifier；RunBudgetLedger 改为纯只读观测器；开发期使用冻结 1.0 兼容投影
├── rsi/engine.py              # 构造 TieredModelGateway 时透传 offline=offline
└── cli.py                     # audit 增 --audit-mode / --critic-max-steps / --emit-advisories + 前置拒绝非法 output_dir；doctor 混合 YAML 4 字段拆分、本地失败阻断探测、CLI 端点覆盖参数

artifacts/
├── playbooks/critic_v1.md     # 更新实际加载模板：新增只读工具取证与不可信源码防注入指引
└── schemas/
    ├── audit_report_v1.0.schema.json   # 保持冻结不变
    └── audit_report_v1.1.schema.json   # 任务 6.4 冻结后导出
```

### 2. 权限隔离四道硬边界（回应全部一审与二审 P0）

1. **扫描清单 vs 模型访问白名单 + `hop.snippet` 遮罩**：
   - `StagingView` 保留既有 `file_manifest: dict[str, str]`（供 YASA 引擎与仓库指纹计算）；`_walk_dir(..., via_symlink: bool = False)` 在遇到仓内文件或目录符号链接时向下透传 `via_symlink=True`，整棵子树均不进入 `model_accessible_files`。
   - `model_accessible_files: frozenset[str]` 仅包含：后缀为 `.py`、无任何以 `.` 开头的隐藏路径分量、未命中敏感文件名模式（`.env*`、`*.pem`、`*.key`、`*secret*`、`*credential*`、`*token*`、`id_rsa*`）、字节数 `<= 262_144`（256 KiB）且 `via_symlink=False` 的普通文件。
   - **堵死 `hop.snippet` 旁路**：任何 `hop.file_path not in staging.model_accessible_files` 的跳点，在构造 LLM Prompt（`PRE_FILTER`、`CRITIC`、`BoundedCriticAgent`）以及生成报告与社区草稿前，强制将 `hop.snippet` 替换为 `"[EXCLUDED_BY_MODEL_ACCESS_POLICY]"`。
   - `StagingFileSandbox`、`AstContextSlicer` 与 `EvidenceVerifier` 共用同一安全读实现：固定 staging 根目录 `dir_fd = os.open(staging_dir, O_RDONLY | O_DIRECTORY)`，逐段 `os.open(part, O_RDONLY | O_NOFOLLOW, dir_fd=parent_fd)`，`fstat` 核验 `S_ISREG` 与 `st_size <= 262_144`，有界读取后立刻关闭所有描述符，彻底消除 TOCTOU。
2. **统一出站与持久化脱敏 + 子进程环境白名单 + 非环回授权**：
   - `gateway/redaction.py` 作为全仓唯一权威脱敏器，由网关、`report/_sanitize.py` 与 `eval/reporting.py` 共同调用；除配置凭据外，覆盖 PEM 私钥块（`-----BEGIN ... PRIVATE KEY-----`）、Bearer/sk-/ghp_/AIza 等高危令牌及 `password/secret/api_key/token` 字面量赋值。任何脱敏异常均 Fail-Closed 中止请求或落盘。
   - `runner/executor.py` 的 `probe_version()` 与 `run_scan()` 共用同一最小环境变量白名单构造器（`PATH`、`HOME`、`USER`、`LANG`、`LC_ALL`、`TMPDIR`、`TZ` 及 `YASA_EP_MEM_LIMIT_DELTA_MB`），彻底隔离 `YASA_AGENT_*` / `OPENAI_*` 等宿主凭据。
   - `Settings.allow_external_source_transfer: bool = False`（统一归属 `Settings`）：`TieredModelGateway._send(..., contains_source: bool = True)` 对每次实际发送的目标端点（含单轮 Fallback 目标）校验 `scheme.lower() in {"http", "https"}` 且 `urlsplit(str(base_url)).hostname.lower() in {"127.0.0.1", "localhost", "::1"}`；未获显式授权的非环回端点立刻阻断。仅 `check_connectivity`（只发 `"Reply OK"`，无源码）传 `contains_source=False`。
3. **强类型生成参数白名单**：
   - `Endpoint` 不设任意 `extra_body` 字典，仅增加 `reasoning_effort: Literal["minimal", "low", "medium", "high"] | None = None`。序列化为 `redacted_dict()` 时若为 `None` 则省略该键（保持既有配置指纹兼容），`ConfigDict(extra="forbid", hide_input_in_errors=True)` 保持不变。
4. **传输层离线硬锁与合法输出根前置拦截**：
   - `TieredModelGateway(..., offline: bool = False)` 在 `_send()` 入口强制阻断一切 HTTP 请求；`eval/baselines.py` 与 `rsi/engine.py` 同步透传 `offline=offline`，且 `_run_single_pass_llm_phase` 显式接收 `offline` 短路为 `BUDGET_SKIPPED`（避免被捕获误标 `LLM_ERROR`）。
   - `validate_output_dir(output_dir, target_path=...)` 在 `execute_audit` 任何写操作前执行（包括 `CONFIG_ERROR` 路径）：允许操作系统标准祖先软链（如 `/var -> /private/var`），拒绝 `output_dir` 自身为符号链接或解析后落入目标仓内，违规直接退出 2 且零落盘。

### 3. 只读工具资源上限与标准 OpenAI `tools` 协议闭环

- **资源上限与安全实现**：
  - 单文件上限 `262_144` 字节（256 KiB）；单次调用累计扫描上限 `2 MiB`、最多遍历 `500` 文件；协作式单次超时 `2.0s`（每步/每文件检查 `time.monotonic() > deadline`，严禁使用 `SIGALRM`）；
  - `read_file_lines` 最多 120 行；`find_references` 最多 20 命中；`list_repo_files` 最多 50 路径；单次工具 JSON 输出 `<= 4,000` 字符（附 `truncated: bool`）；
  - `symbol` 参数强制校验 `^[A-Za-z_][A-Za-z0-9_.]*$` 且长度 `<= 128`，引用扫描使用 `re.escape(symbol)` 词边界匹配；AST 解析使用**显式栈迭代遍历**（限制深度 `<= 64`、节点数 `<= 10_000`，捕获 `SyntaxError`/`RecursionError`/`ValueError`），绝不执行 `importlib` / `eval` / 任意用户正则。
- **单轮协议、步数与信任域闭环**：
  - `call_with_tools(...)` 发送标准 OpenAI Chat Completions JSON（含 `tools` / `tool_choice` / `reasoning_effort`），估算 Token 时序列化完整 `messages`（正确处理 `content: None`、`tool_calls`、`role: "tool"`）与 `tools` 定义。
  - 单轮最多接受 3 个只读工具调用；若单轮超过 3 个、出现重复 `tool_call_id`、参数非合法 JSON 对象或混杂 `submit_verdict` 与只读工具，整轮拒绝（协议错误），严禁遗留悬空 `tool_call_id`。每个已接受 `tool_call_id` 必须生成且仅生成 1 条 `role="tool"` 观察消息。
  - 若模型未调工具但直接输出合法 `CriticResponse` JSON 文本，允许收敛并交由 `EvidenceVerifier` 硬验真（既提升网关容错，又平滑兼容纯 JSON 响应）。
  - 单条告警所有模型决策轮（含工具探索、Schema 修复、验真重审）共享 `critic_max_steps`（默认 5）；传输重试另受全局 `BudgetTracker` 约束。步数耗尽未收敛记 `NEEDS_REVIEW_UNVERIFIED`；预算拒绝记 `BUDGET_SKIPPED`；协议/网络错误记 `LLM_ERROR`。
  - 多轮会话信任域定义为规范化 `(scheme.lower(), hostname.lower(), port or default_port)`，默认禁止跨信任域 Fallback；混合模型会话不写入缓存。

### 4. 数据契约、元数据-only Trace 与版本冻结策略

```python
class ToolTraceStep(BaseModel):
    model_config = ConfigDict(extra="forbid", allow_inf_nan=False, hide_input_in_errors=True)

    step_index: PositiveInt
    tool_name: Literal[
        "read_file_lines",
        "read_symbol_definition",
        "find_references",
        "list_repo_files",
        "submit_verdict",
    ]
    target_path: str | None = None          # 仅已授权相对路径（DENIED_POLICY 时置 None 或 "[REDACTED_PATH]"），绝不含源码正文
    line_range: tuple[int, int] | None = None
    symbol: str | None = None               # 截断<=128并脱敏
    ok: bool
    status_code: str                        # "OK" / "NOT_FOUND" / "DENIED_POLICY" / "DUPLICATE_SUPPRESSED" / "TRUNCATED" / "TIMEOUT"
    item_count: NonNegativeInt = 0
    truncated: bool = False
    duplicate_suppressed: bool = False
    elapsed_ms: NonNegativeInt
```

- **版本分离与 `sink_rule`**：
  - `NormalizedFinding` 新增可选 `sink_rule: str | None = None`（由 `normalizer.py` 从 SARIF `sinkInfo.sinkRule` 提取，历史 `1.0` 读取默认 `None`）；
  - 提供统一读取入口 `parse_audit_report_json(...)`：`"1.0"` 保持原有 16 根字段、`audit_mode` 不误标为 `"agent"`；新版 `AuditReport`（`"1.1-draft"` -> 任务 6.4 冻结为 `"1.1"`）显式包含 `audit_mode: Literal["single_shot", "agent"]` 与 `AuditVerdict.investigation_trace`；
  - 开发期（6.4 冻结前）`eval/baselines.py` 通过严格冻结 `"1.0"` 兼容投影对接 `eval/scorer.py`（绝不放宽 `scorer.py` 接受 `*-draft`）；任务 6.4 冻结 `"1.1"` 并导出 `artifacts/schemas/audit_report_v1.1.schema.json` 后移除兼容投影并复跑完整回归。

### 5. 统一预算裁决与策略感知增量缓存

- **统一 `BudgetTracker`**：
  - `BudgetTracker.settle()` 在 `usage.total_tokens > reserved` 时记录 `overrun_warning_count += 1` 与脱敏警示；仅当累计严格超限 `self.settled_tokens > self.max_total_tokens` 时置 `self.budget_tripped = True`（当恰好用尽 `==` 且无后续请求时保持 `COMPLETED`；任何后续新请求在 `reserve()` 中会因 `settled + amount > max_total_tokens` 立即阻断并熔断）；
  - `RunBudgetLedger` 改为通过 `BudgetTracker` 显式事件钩子订阅的纯只读观测器（彻底移除 monkey-patch）。
- **单规则指纹与 Agent 会话缓存载荷**：
  - `compute_finding_rule_hash(finding, rule_bundle)`：当 `finding.sink_rule` 非空时，按 `(finding.checker_id, sink_rule == entry["fsig"])` 在 `rule_bundle.merged_rules` 中查找；仅当**恰好唯一匹配** 1 条规则项时返回该项规范 SHA-256，否则安全回退 `rule_bundle.manifest.rule_bundle_hash`；
  - 缓存键纳入 `endpoint_model_identity = f"{redacted_base_url}|{resolved_model_id}"` 以及 `policy_version_hash = combined_sha256(TOOL_IMPL_VERSION, ACCESS_POLICY_VERSION, REDACTION_POLICY_VERSION, VERIFIER_VERSION)`；
  - Agent 会话缓存对象保存 `CachedAgentSession(critic_response, investigation_trace, had_hallucination_rejection)`；命中后由 `AuditPipeline` 重新执行 `model_accessible_files` 授权核查、统一脱敏与 `EvidenceVerifier` 验真，并保留 `had_hallucination_rejection`。

### 6. 社区防御性披露草稿与 `doctor` CLI

- **社区草稿放行 6 条件（`--emit-advisories` 默认关闭）**：
  1. CLI 显式开启 `--emit-advisories`；
  2. `verdict.status == "HIGH_CONFIDENCE"`；
  3. `verdict.verification_status == "PASSED"`；
  4. `verdict.hallucination_rejected is False`；
  5. 至少 1 条 `EvidenceCitation.verified is True`；
  6. 存在对应 `NormalizedFinding` 且 `checker_id != "single_pass_llm"` 与 `entrypoint_attr != "single_pass_llm"`。
- **写安全**：`finding_id` 必须匹配 `^[a-f0-9]{16}$` 且单次报告内无重复；以固定 `dir_fd`（`O_NOFOLLOW`）拒绝符号链接 `advisories/` 目录并通过临时文件 + `os.replace` 原子写入；写前统一脱敏并动态转义围栏，不含非白名单文件源码。
- **`doctor` CLI 端点覆盖**：支持 `--fast-base-url`、`--fast-model`、`--strong-base-url`、`--strong-model`；复用精确 4 项实验预算字段拆分；本地检查任一项失败即阻断 `--check-api` 网络探测。

## Risks / Trade-offs

- **[Risk] 既有 3 套网关单测使用 `https://example.org/v1` + `MockTransport`，开启默认非环回阻断会失败** → **Mitigation**：在任务 3.1 同步更新既有测试（改为环回地址或显式传 `allow_external_source_transfer=True`）并新增专门的非环回拦截单测。
- **[Risk] 既有 7 套流水线/集成单测默认 `Settings` 且 mock 返回纯 JSON（无 `tool_calls`）** → **Mitigation**：`BoundedCriticAgent` 容错收敛合法纯 JSON，同时在任务 4.2 显式审计既有单测，确保 `single_shot` 与 `agent` 覆盖清晰、无隐性退化。
- **[Risk] 最小子进程环境变量白名单在部分 Linux 环境可能影响原生 `yasa`/`uast4py` 启动** → **Mitigation**：在任务 1.2 完成后尽早在 WSL2 真机上实测 `probe_version()` 与 `run_scan()`，必要时仅补充经确认的非敏感基础变量。

## 资源限制与安全边界说明

- **本机已实测事实**：WSL2 Ubuntu 24.04 下 `yasa 0.2.30-inner-dev` + Magpie (`127.0.0.1:3425`) 实测 `gpt-6-luna`/`gpt-6.2-sol` 单次调用 4,700~8,000 tokens（含隐式 thinking tokens），默认 2,048 预留触发误熔断；无工具单次切片导致跨文件 `shell_exec_tool` 被误判 `FALSE_POSITIVE`。
- **安全边界如实声明**：只读工具沙箱与 `dir_fd`/`O_NOFOLLOW` 提供进程级文件访问与防竞态隔离，不宣称替代 OS/容器级强制访问控制；统一脱敏器结合已知凭据与常见正则模式降低泄漏风险，但不能数学证明识别任意未知格式秘密，因此叠加“非环回外部端点须显式授权 + 仅放行受控 `.py` + `hop.snippet` 遮罩”作为纵深防御；预算护栏阻断新请求，不保证已发出请求的供应商最终计费上限。
- **待复验项**：Magpie 转发标准 OpenAI `tools`/`tool_calls` 与 `reasoning_effort` 的实际兼容性，将在任务 6.3 本机真机实测中复验。
