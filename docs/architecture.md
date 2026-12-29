# yasasa 系统架构与安全边界规范（V3.0）

> **版本范围说明**：本文档反映截至 **Change 9（`repo-aware-rule-overlay`）** 的现行系统架构与安全边界。现行日常 CLI 用法、分运行输出目录、本地反馈/汇总与离线测试入口请同时参阅根 [README.md](../README.md)。

---

## 1. 设计哲学与系统红线

`YASA-Agent` 是一个面向授权开源 **Python / JS / TS** 仓库的**防御性静态代码安全审计与受控规则进化系统**。所有模块遵循三条不可妥协的工程原则：

1. **不可变内核 + 版本化可变资产（Immutable Core + Mutable Artifacts）**
   - `src/yasasa/` 属于**不可变内核**，负责隔离执行、沙箱裁决、硬验真、预算熔断与门禁决策；任何运行时策略或离线 RSI 循环**绝不自修改**内核源码（严禁 Level 3 自修改）。
   - `artifacts/rules/`（YASA 规则 JSON）与 `artifacts/playbooks/`（审校/反证模板 Markdown）是**唯一允许受控进化**的可变资产层，由 Git 与 SHA-256 哈希链全程追踪。
2. **手写确定性状态机 + 标准 HTTP 协议（零黑盒重框架）**
   - 编排与 Agent 循环完全手写为可追踪、可单测的 Python 状态机 + Pydantic v2 强类型契约，确保作者可**脱离 AI 独立讲解、调试和重新实现**。
   - 模型层只说**标准 OpenAI-Compatible HTTP API**（含标准 `tools` / `tool_calls`），不绑定任何私有网关或网页订阅反代，支持本机兼容网关（如 Magpie）与云端 API 无缝切换。
3. **严格防御性边界与反证优先（Falsification-First）**
   - 仅输出源码行号锚定的污点证据链、2 分钟普通开发者可核对的是非清单与最小防御性修复建议；**不做**利用载荷生成（Exploit/Payload）、**不做**动态攻击、**不做**第三方仓库单元测试生成。
   - 默认“告警为误报”，模型必须经受逆向反证并过 **0-Token 源码硬验真（`EvidenceVerifier`）**，任何行号或源码引文幻觉一律打回或降级为 `NEEDS_REVIEW_UNVERIFIED`。

---

## 2. 五层分层架构与模块依赖法则

### 2.1 当前真实架构图（截至 Change 9）

```mermaid
flowchart TB
    subgraph CORE["Immutable Core (src/yasasa/) — 零运行时自修改"]
        direction TB
        INIT["INIT<br/>language profile + StagingView"]
        RECON["RECON [opt-in: --rule-overlay auto]<br/>BoundedRepoReconAgent (Stage 0)<br/>allowlisted manifests + RuleOverlayVerifier"]
        SCAN["SCAN (0 Token)<br/>Ch A: YASA v0.3.3 (+ sharding)<br/>Ch B: deterministic_sink_fallback"]
        SLICE["SLICE (0 Token)<br/>ast_slicer.py / jsts_lexer.py<br/>max 12k chars / 120 lines"]
        PF["PRE_FILTER (fast tier LLM)<br/>opt-out via --skip-prefilter"]
        CRITIC["CRITIC (strong tier LLM)<br/>BoundedAgentLoop (loop_v3)<br/>5 readonly tools + opt-in FastCodeLocator"]
        VERIFY["VERIFY_EVIDENCE (0 Token)<br/>EvidenceVerifier (verifier_v2)"]
        REPORT["REPORT<br/>audit_report.{json,md,html}<br/>+ opt-in runtime_diagnostics.json<br/>+ opt-in rule_overlay.json"]

        INIT -->|"--rule-overlay auto (non-offline)"| RECON
        INIT -->|"default off / --offline"| SCAN
        RECON -->|"merged RuleBundle / FALLBACK_BASE"| SCAN
        SCAN --> SLICE --> PF --> CRITIC --> VERIFY --> REPORT
    end

    subgraph GUARDS["Shared Immutable Guardrails"]
        direction LR
        SANDBOX["StagingFileSandbox<br/>dir_fd + O_NOFOLLOW + fstat<br/>model_access_v2 / tools_v3"]
        BUDGET["BudgetTracker<br/>atomic reserve/settle"]
        REDACT["redaction_v3<br/>Fail-Closed Redactor"]
        CACHE["SQLite GatewayCache<br/>rule_overlay_hash + strict<br/>line_range round-trip"]
    end

    subgraph ARTIFACTS["Artifacts Layer"]
        direction LR
        SCHEMAS["artifacts/schemas/<br/>6 Frozen Schemas (SHA-256 locked)"]
        BASE_RULES["artifacts/rules/<br/>Immutable Base Rules<br/>python_mvp_cwe.json / js_ts_mvp_cwe.json"]
        PLAYBOOKS["artifacts/playbooks/<br/>prefilter_v1 / critic_v1 / recon_v1"]
        EPHEMERAL["Ephemeral Run-Scoped<br/>rule_overlay.json (rule_overlay_v1)<br/>runtime_diagnostics.json (1.0)"]
    end

    RECON -.-> SANDBOX
    RECON -.-> BUDGET
    RECON -.-> REDACT
    RECON -.-> CACHE
    RECON -.->|"validated delta"| EPHEMERAL
    CRITIC -.-> SANDBOX
    CRITIC -.-> BUDGET
    CRITIC -.-> REDACT
    CRITIC -.-> CACHE
    PF -.-> BUDGET
    PF -.-> CACHE
    VERIFY -.-> SANDBOX
    SCAN -.->|"read-only"| BASE_RULES
    RECON -.->|"read-only"| PLAYBOOKS
    REPORT -.->|"atomic publish before audit_report.json"| EPHEMERAL
    REPORT -.->|"conform"| SCHEMAS
```

```text
+======================================================================================+
| Layer 5: CLI 与自包含交付层                                                           |
|   cli.py (doctor / audit / eval / evolve / feedback / stats / package-disclosure)    |
|   report/{__init__,_view,_markdown,_sanitize,_advisory,_disclosure,report.html}      |
|   runtime_diagnostics.py (opt-in 1.0) | eval/{reporting,svg_charts,templates/*.html} |
+======================================================================================+
                                         |
                                         v
+======================================================================================+
| Layer 4: 编排内核 (Immutable Core)                                                    |
|   [Stage 0 侦察] recon/{schemas,manifest,verifier,merge,agent}.py (opt-in)           |
|   [在线审计流]   pipeline/{state_machine,agent_critic,verifier,schemas}.py            |
|   [通用循环]     agent/{loop,types}.py (BoundedAgentLoop loop_v3)                    |
|   [离线评测流]   eval/{config,models,dataset,baselines,scorer}.py                     |
|   [受控进化流]   rsi/{engine,attribution,patcher,agent_patcher,gatekeeper}.py         |
+======================================================================================+
                                         |
                                         v
+======================================================================================+
| Layer 3: 确定性源码分析与只读沙箱层 (0 Token)                                         |
|   languages.py (Python / JS&TS Profile + 确定性语言自动检测)                           |
|   runner/{staging,executor,sharding,sink_fallback,normalizer}.py                     |
|     - 物理隔离临时副本 + model_access_v2 白名单 + Ch B deterministic_sink_fallback     |
|     - Linux PR_SET_PDEATHSIG(SIGKILL) 防孤儿 + 最小 env 白名单 + 子目录分片           |
|   slicer/ast_slicer.py + jsts_lexer.py (Python AST / 纯 Python JS&TS 词法大括号切片)  |
|   tools/{sandbox,code_tools,fast_locator,runtime_memory}.py                          |
|     - 固定 dir_fd + O_NOFOLLOW + 5 只读取证工具 tools_v3 + opt-in FastCodeLocator     |
+======================================================================================+
                                         |
                                         v
+======================================================================================+
| Layer 2: 分层模型网关、预算与防泄漏层                                                 |
|   gateway/{client,budget,cache,redaction,errors}.py + security/redaction.py          |
|     - fast/strong 分层路由 + 退避降级 + 非环回外发显式授权 + 离线传输层硬禁网          |
|     - BudgetTracker 原子预留结算 + SQLite GatewayCache (rule_overlay_hash &          |
|       strict line_range round-trip) + Fail-Closed 统一脱敏 redaction_v3              |
+======================================================================================+
                                         |
                                         v
+======================================================================================+
| Layer 1: 基础契约与版本化/运行期资产层                                                |
|   config.py + artifacts.py + models/{contracts,hashing}.py + recon/schemas.py (leaf) |
|   artifacts/rules/{python_mvp_cwe.json, js_ts_mvp_cwe.json} (immutable base)         |
|   artifacts/playbooks/{prefilter_v1.md, critic_v1.md, recon_v1.md}                   |
|   artifacts/schemas/ (6 Frozen Schemas: audit 1.0/1.1/1.2, eval 1.0/1.1, evo 1.0)    |
|   Ephemeral: <output>/<run_id>/{rule_overlay.json, runtime_diagnostics.json}         |
+======================================================================================+
```

### 2.2 模块单向依赖约束（Architecture Guardrails）

后续演进必须遵守以下依赖方向，避免循环依赖与权限边界穿透：

- **只允许自上而下依赖**：`Layer 5 → Layer 4 → Layer 3 / Layer 2 → Layer 1`。
- **禁止跨层反向依赖**：
  - `models/`、`languages.py`、`jsts_lexer.py`、`config.py` **禁止**导入 `pipeline/`、`runner/`、`tools/`、`gateway/`、`eval/`、`rsi/`。
  - `recon/schemas.py` 保持纯叶模块（仅依赖标准库、`pydantic`、`yasasa.security`），确保报告读取路径不牵入执行层依赖。
  - `tools/sandbox.py` 只依赖标准库与 `runner/staging.py` 的清单约定，**禁止**导入 `pipeline/` 或 `gateway/`。
  - `runner/` **禁止**导入 `gateway/`、`pipeline/`、`eval/`、`rsi/`（确保 0-Token 确定性引擎可完全脱离 LLM 独立测试）。
  - `rsi/attribution.py` 与 `rsi/patcher.py` / `rsi/agent_patcher.py` **物理禁止**接收 Holdout 样本对象（通过 `assert_train_cases_only()` 整批强校验，违规即抛 `HoldoutLeakageError`）。

---

## 3. 威胁模型与四层权限隔离边界（Threat Model & Trust Boundaries）

在静态审计真实第三方开源仓库时，系统同时面对三类非信任输入：**被审计仓库源码（含潜在提示词注入、隐藏 `.env`/私钥、恶意符号链接）**、**外部模型响应（幻觉引用、越界工具参数、凭据回显）**、以及**长时外部引擎子进程（OOM、挂起、孤儿残留）**。

系统通过 **4 层纵深防御** 把“扫描权限”、“模型读取权限”、“网络出站权限”与“磁盘写入权限”彻底解耦：

| 防御层级 | 核心实现位置 | 硬性安全不变量 | 防御的威胁 |
| --- | --- | --- | --- |
| **L1：隔离副本与语言感知白名单** (`model_access_v2`) | [staging.py](../src/yasasa/runner/staging.py)、[languages.py](../src/yasasa/languages.py) | 目标原仓全程只读（前后目录指纹必须一致）。在系统 `/tmp` 构建物理拷贝，默认排除 `tests/`、`.git/`、`node_modules/`、`dist/` 等；独立计算 `model_accessible_files`，**仅允许当前语言受控源码后缀**（Python 仅 `.py`；JS/TS 仅 `.js/.ts/.jsx/.tsx/.mjs/.cjs`），显式拒绝隐藏文件/目录、敏感文件名（`.env`、`*secret*`、`*credential*`、`*key*`、`*.pem` 等）、软/硬链接来源与超过 `256 KiB` 的文件。切片器、只读工具、验真器统一受此清单裁决，非白名单 `hop.snippet` 自动遮罩。 | 提示词注入诱导模型读 `.env` / `secrets.ts` / 仓内软链；目标仓被污染 |
| **L2：文件描述符只读沙箱与资源上限** (`tools_v3`) | [sandbox.py](../src/yasasa/tools/sandbox.py)、[code_tools.py](../src/yasasa/tools/code_tools.py) | 固定 Staging 根目录 `dir_fd`，逐路径组件 `O_NOFOLLOW` 打开并 `fstat` 校验普通文件与字节上限（消除 TOCTOU 竞态）；限制单次读行 `<= 120`、累计扫描字节/文件数、AST 节点/深度、单轮只读工具调用 `<= 8`（默认 `8`，可配 `1..16`；单轮原始调用硬上限 `32`）、超时时间与输出长度；符号查询仅做静态语法/词法解析，**严禁** `importlib` / `eval` / 动态执行目标仓代码。 | 路径穿越、符号链接替换、恶意大文件 DoS、代码执行逃逸 |
| **L3：统一出站、传输与持久化脱敏** (`redaction_v3`) | [redaction.py](../src/yasasa/security/redaction.py)、[client.py](../src/yasasa/gateway/client.py)、[_sanitize.py](../src/yasasa/report/_sanitize.py)、[reporting.py](../src/yasasa/eval/reporting.py) | 脱敏逻辑已统一收敛至单一权威模块 `src/yasasa/security/redaction.py`（`redaction_v3`）。初始切片、工具参数、工具观察、历史消息、模型输出、SQLite 缓存、日志、终端摘要与所有报告/草稿/`rule_overlay.json`/`runtime_diagnostics.json` 均须先过 Fail-Closed `Redactor`（`RedactionError` 立即穿透中止，绝不吞并或落盘）；`--offline` 在共享网关传输层硬禁任何 HTTP 发送；非环回外部端点默认禁止发送源码（须显式 `allow_external_source_transfer: true`），本机 Magpie（`127.0.0.1`）默认受控放行；`Endpoint` 仅接受强类型 `reasoning_effort` 白名单，禁止任意 `extra_body`；Trace 默认只存脱敏元数据/行号/状态码，不保存未脱敏源码正文。 | 源码内硬编码密钥/私钥/Token 外泄、配置 API Key 泄漏、离线模式偷偷发包 |
| **L4：子进程与磁盘写入边界** | [executor.py](../src/yasasa/runner/executor.py)、[gatekeeper.py](../src/yasasa/rsi/gatekeeper.py)、[report/__init__.py](../src/yasasa/report/__init__.py)、[_advisory.py](../src/yasasa/report/_advisory.py) | `yasa` 子进程仅传最小环境变量白名单（绝不透传模型 API Key），运行于独立临时 `cwd`（防止 `logs/` 污染工作区），并挂独立进程组 + `YASA_EP_MEM_LIMIT_DELTA_MB` + Linux `PR_SET_PDEATHSIG(SIGKILL)`（父进程被硬杀时内核立刻回收子进程）；拒绝向目标仓内部写报告或缓存；草稿文件仅在 `--emit-advisories` 显式开启、验真通过且无历史幻觉拒绝时按严格校验的安全文件名写入；RSI 提交仅在 `/tmp` 副本通过门禁后以单写者快照复检 + 同目录暂存 `os.replace` + 读回 SHA-256 校验落盘，恢复失败直接进入中止状态。 | 孤儿进程耗尽内存、目标仓误写、并发脏写、未验证草稿误发社区 |

---

## 4. 核心执行流 A：在线多语言静态审计（`yasasa audit`）

入口：[state_machine.py](../src/yasasa/pipeline/state_machine.py)

```text
[Stage 1: INIT & STAGING]
  resolve_language_profile(--language auto|python|javascript|typescript)
    ├── Python     -> rules/python_mvp_cwe.json  | checker: taint_flow_python_input | 需要 uast4py
    └── JS / TS    -> rules/js_ts_mvp_cwe.json   | checker: taint_flow_js_input     | 零 uast4py 依赖
  创建物理隔离 StagingView + model_accessible_files (model_access_v2) + 校验 output_dir/cache_path 在目标仓外
       │
       ├── (--rule-overlay auto & non-offline) ──► [Stage 0: RECON (opt-in, max 6 steps)]
       │                                             BoundedRepoReconAgent (loop_v3) + read_project_manifest
       │                                             RuleOverlayVerifier (±2 行锚点验真) + RULE_RECON 缓存复验
       │                                             ├── APPLIED / CACHE_HIT -> 规范合并生成 effective RuleBundle
       │                                             │   (scopeFile='all'|'/rel/path', rule_overlay_hash 注入缓存键)
       │                                             └── FALLBACK_BASE / EMPTY -> 安全回退基础规则包
       │                                                 (RedactionError 始终 Fail-Closed 穿透中止)
       ▼
[Stage 2: DETERMINISTIC SCAN (0 Token)]
  ├── Channel A: YasaPythonRunner.run_scan() (YASA v0.3.3, 最小 env + 临时 cwd + 进程组超时 + PR_SET_PDEATHSIG)
  │              可选 --shard-by-subdir 按一级目录/子包隔离分片并合并去重
  └── Channel B: deterministic_sink_fallback (--sink-fallback timeout_only|auto|always|off)
  SARIF 归一化 (normalizer.py): 补齐 default_checker_id，提取 parse_failures 显式披露覆盖缺口
       │
       ▼
[Stage 3: MINIMAL CONTEXT SLICE (0 Token)]
  slicer/ast_slicer.py (硬上限: 12,000 字符 / 120 行，强制遵循 model_accessible_files)
    ├── .py             -> Python ast 提取污点 hops 所在函数/类、import 与 if/try 守卫
    └── .js/.ts/.jsx/.. -> jsts_lexer.py 纯 Python 词法大括号块切片（跳过引号/模板串/注释）
    └── 解析/不配平失败 -> 优雅降级为 line_window，绝不中断流水线
       │
       ▼
[Stage 4: FAST PRE-FILTER (fast 层 LLM, 可 --skip-prefilter)]
  SQLite GatewayCache 查重 (非空 overlay 纳入 rule_overlay_hash) -> 过滤铁证误报 -> 记 FALSE_POSITIVE
       │
       ▼
[Stage 5: BOUNDED CRITIC AGENT (strong 层 LLM, --audit-mode agent | single_shot)]
  BoundedAgentLoop (loop_v3, 默认 critic_max_steps=8, 受 BudgetTracker 原子约束):
    - 5 项只读工具 (tools_v3): read_file_lines / read_symbol_definition / find_references /
                               list_repo_files / search_code
    - 可选分层定位: FastCodeLocator (locate_code_context, depth=1, 同信任域 fast 端点)
    - SQLite GatewayCache 严格 line_range tuple 往返 + 命中后重新验真
    - 终止工具 submit_verdict(CriticResponse) -> 触发 Stage 6 硬验真，失败时至多 1 次结构化修复重审
       │
       ▼
[Stage 6: EVIDENCE VERIFIER (0 Token 硬验真, verifier_v2)]
  pipeline/verifier.py 通过同一 StagingFileSandbox (dir_fd + O_NOFOLLOW) 逐条核对源码锚点
  未通过 -> 强制降级 NEEDS_REVIEW_UNVERIFIED（绝不放行 HIGH_CONFIDENCE）
       │
       ▼
[Stage 7: REPORT & OPTIONAL ARTIFACTS]
  统一 redaction_v3 递归脱敏 -> 原子写出展示文件 (md / html)
    ├── 可选 --runtime-diagnostics -> 原子发布 runtime_diagnostics.json (1.0)
    ├── 可选非空 overlay 生效       -> 原子发布 rule_overlay.json (rule_overlay_v1)
    ├── 最后原子发布顶层 audit_report.json (1.2, 6 份冻结 Schema 零字节改动)
    └── 可选 --emit-advisories     -> 仅对验真通过且无历史幻觉拒绝的高置信条目导出 advisories/<id>.md
```

---

## 5. 核心执行流 B：离线受控 RSI 进化闭环（`yasasa eval` / `evolve`）

入口：[baselines.py](../src/yasasa/eval/baselines.py)、[engine.py](../src/yasasa/rsi/engine.py)

```text
历史 CVE 成对数据集 (manifest.yaml: 每条 = pre-patch + post-patch，严格锁定 Train / Holdout)
  │
  ├── [eval 多基线评测]
  │     pure_yasa_default | single_pass_llm | yasa_agent_round_0 | yasa_agent_round_n |
  │     yasa_single_shot | yasa_agent_locator
  │     共享同一 TieredModelGateway 与只读观察者 RunBudgetLedger
  │     产出 eval_runs/<run_id>/eval_report.{json,md,html} (含模板内联 SVG 分组柱状图)
  │
  └── [evolve 受控多轮进化]
        Round 0: 按目标语言 default_checker_id 筛选匹配规则文件 -> 跑初始 Train + Holdout 基线
        Round k = 1..N:
          1. Train-Only 失败归因 (rsi/attribution.py)
               assert_train_cases_only() 严防 Holdout 泄漏
               4 类互斥归因: YASA_ENGINE_GAP (沉淀 yasa_engine_leads.md)
                             MISSING_SOURCE_SINK | MISSING_SANITIZER | PLAYBOOK_MISJUDGMENT
          2. 候选补丁提议 (rsi/agent_patcher.py 默认 / rsi/patcher.py 确定性模板)
               默认通过统一 BoundedAgentLoop (loop_v3) 驱动的 Evolution Bounded Agent 提议补丁
          3. 隔离 /tmp 副本预检 + 双组回归 (rsi/gatekeeper.py)
               物理拷贝 rules/ & playbooks/ 到 /tmp 独立目录 -> 仅在副本打补丁、做格式与防御性预检 ->
               重跑 Train + Holdout (原 artifacts/ 在 --dry-run 或被拒轮次全程零写入，inode/mtime 不变)
          4. 零退化门禁 & 单写者提交
               必须同时满足: Train F1 严格提升 + Holdout F1 不降 + Holdout Post-Patch FP 不增 + 错误数不增
                 ├── 满足 & 非 dry_run -> 复检快照哈希 -> 同目录暂存 os.replace -> 读回 SHA-256 校验
                 │                       (写回异常直接进入 COMMIT_ABORTED，不误标 ROLLED_BACK)
                 └── 否则 -------------> ROLLED_BACK，丢弃临时副本，保留 round_<k>/round.json 与 candidate.diff
        产出 eval_runs/<run_id>/evolution_report.{json,md,html} (含内联 SVG 进化折线图) + yasa_engine_leads.md
```

---

## 6. 核心运行时与双通道机制（现行实现）

系统在保持不可变内核与全部安全红线的前提下，统一复用 **`BoundedAgentLoop`（`loop_v3`）**、**确定性双通道候选发现**与**单一权威脱敏模块 `redaction_v3`**：

### 6.1 统一不可变 `BoundedAgentLoop` 运行时（`loop_v3`）

`src/yasasa/agent/loop.py` 是**唯一、零特权的通用有界 Agent 内核**，被 Stage 0 `RECON`、审计 `CRITIC`、分层 `FastCodeLocator` 与进化 `Evolution Agent` 共同复用：

```text
           +-------------------------------------------------------------------+
           |  Immutable BoundedAgentLoop (src/yasasa/agent/loop.py, loop_v3)   |
           |  - 统一标准 OpenAI tools / tool_calls 循环 (1..max_steps)          |
           |  - 统一协议校验 (<=8 readonly calls/turn 默认, 可配 1..16,         |
           |    单轮原始调用硬上限 32, 唯一ID, 禁混用终止工具)                   |
           |  - 统一 BudgetTracker 原子预算 & Fail-Closed 出站脱敏 redaction_v3 |
           |  - 统一确定性 Verifier Hook (不通过至多 1 次结构化修复)             |
           |  - 统一脱敏 AgentTrace 账本输出                                    |
           +-------------------------------------------------------------------+
                    ▲                       ▲                        ▲
                    |                       |                        |
   +----------------+------+   +------------+----------+   +---------+---------------+
   | Persona 0: Recon      |   | Persona 1: Critic     |   | Persona 2: Evolution    |
   | (opt-in Stage 0)      |   | (+ FastCodeLocator)   |   | (rsi/agent_patcher.py)  |
   | - read_project_       |   | - StagingFileSandbox  |   | - Train-Only 源码/Diff  |
   |   manifest + 5 tools  |   |   (5 只读工具 tools_v3)|   |   + 当前 rules/playbooks|
   | - submit_rule_overlay |   | - submit_verdict      |   |   (物理无法访问 Holdout)|
   | - RuleOverlayVerifier |   | - EvidenceVerifier    |   | - submit_patch_proposal |
   +-----------------------+   |   (verifier_v2)       |   | - 路径白名单 + Schema    |
                               +-----------------------+   |   + 防御性边界预检       |
                                                           +-------------------------+
```

**工程价值**：侦察、审计与进化共享同一套经过严格验证的有界循环，避免多份协议代码漂移；所有 Agent 能力天然继承全部 4 层隔离、预算熔断与审计追踪。

### 6.2 双通道候选发现（Channel A 主引擎 + Channel B 0-Token Sink 兜底）

为覆盖纯工具库（如 `dulwich`）、自定义路由、嵌套装饰器入口及单分片超时带来的盲区，Stage 2 提供**确定性双通道发现**：

```text
受控 StagingView (model_access_v2)
  │
  ├── [Channel A: YASA-Engine 正向污点主通道]
  │     YASA v0.3.3 | Python (uast4py) / JS&TS (零 uast4py) / --shard-by-subdir
  │     优势: 跨函数符号执行，直接给出 Entrypoint -> Sink 正向污点链
  │
  └── [Channel B: 0-Token 确定性 Sink 兜底通道] (--sink-fallback timeout_only|auto|always|off)
        触发条件: 默认 timeout_only（仅超时分片/全量超时触发）；auto 同时覆盖健康 0 告警；always 始终启用
        实现: 基于 Python AST / jsts_lexer.py 的纯确定性高危 Sink 扫描器
              匹配规则包中声明的危险 Sink (如 exec/spawn/os.system/subprocess/
              open/fs.readFile/urllib3/aiohttp/fetch)，剔除纯字面量常量参数调用
        输出: 归一化为 NormalizedFinding (checker_id="deterministic_sink_fallback")
              并由同一 BoundedCriticAgent 反向追查调用者 (find_references / read_symbol_definition)
              判断外部输入是否可达、是否存在鉴权或净化守卫
```

- **可控成本约束**：Channel B 按“文件内去重 + 高危等级排序 + 硬上限 `max_fallback_candidates`”截断，防止大仓兜底候选爆炸耗尽 Token 预算。
- **零幻觉底线不变**：无论来自 Channel A（正向）还是 Channel B（反向），最终高置信告警必须全部通过 `EvidenceVerifier`（`verifier_v2`）源码硬验真。

### 6.3 有界进化 Agent（`src/yasasa/rsi/agent_patcher.py`）

- **输入严格隔离**：只读工具箱仅挂载 **Train Split** 中失败样本的 `pre-patch` / `post-patch` 源码与统一 Diff，以及当前 `artifacts/rules/*.json`、`artifacts/playbooks/*.md`；**Holdout 路径不进入工具沙箱**，从架构上保证零数据泄漏。
- **精准提议**：Evolution Agent 通过只读工具检查真实被调函数的参数签名、调用上下文与多语言规则结构，经由 `submit_patch_proposal` 产出多语言规则补丁与针对性 Playbook 补丁（`proposer_mode=deterministic` 保留 `rsi/patcher.py` 确定性回退）。
- **门禁完全不可变**：Evolution Agent 只有“提议权”，没有“写盘权”和“裁决权”；补丁必须继续过 `rsi/gatekeeper.py` 的 `/tmp` 副本预检 + Train/Holdout 零退化回归门禁 + 单写者原子提交。

### 6.4 统一安全脱敏（`src/yasasa/security/redaction.py`, `redaction_v3`）

脱敏模式、递归 JSON 清理、凭据检测（`contains_unredacted_credential`）与 Fail-Closed 异常（`RedactionError`）已统一收敛至单一权威模块 `src/yasasa/security/redaction.py`（`REDACTION_POLICY_VERSION = "redaction_v3"`），确保 HTTP 出站、SQLite 缓存、Agent Trace、终端输出、审计报告、实验报告、运行诊断附件、`rule_overlay.json` 与披露草稿使用**完全同一份脱敏策略与版本号**。

---

## 7. 版本化数据契约与缓存键设计

### 7.1 冻结 Schema 契约（6 份字节 SHA-256 锁定）

| 契约模型 | 冻结 Schema 文件 | 兼容策略 |
| --- | --- | --- |
| `AuditReportV1` (`1.0`) | [audit_report_v1.0.schema.json](../artifacts/schemas/audit_report_v1.0.schema.json) | 永久只读兼容，供历史报告反序列化 |
| `AuditReportV11` (`1.1`) | [audit_report_v1.1.schema.json](../artifacts/schemas/audit_report_v1.1.schema.json) | 永久只读兼容，含 `audit_mode`、`investigation_trace` 等 |
| `AuditReport` (`1.2`) | [audit_report_v1.2.schema.json](../artifacts/schemas/audit_report_v1.2.schema.json) | 现行默认审计报告契约 |
| `EvalReportV1` (`1.0`) | [eval_report_v1.0.schema.json](../artifacts/schemas/eval_report_v1.0.schema.json) | 永久只读兼容，供历史评测报告反序列化 |
| `EvalReport` (`1.1`) | [eval_report_v1.1.schema.json](../artifacts/schemas/eval_report_v1.1.schema.json) | 现行默认多基线评测报告契约 |
| `EvolutionRunReport` (`1.0`) | [evolution_report_v1.0.schema.json](../artifacts/schemas/evolution_report_v1.0.schema.json) | 现行默认受控 RSI 多轮账本契约 |

- 运行期可选独立附件不改动上述 6 份冻结 Schema：`rule_overlay.json`（`rule_overlay_v1`）、`runtime_diagnostics.json`（`1.0`）。

### 7.2 缓存键防雪崩与策略版本绑定

为了避免“改一条无关规则导致整仓 LLM 缓存雪崩”或“升级安全策略后复用旧缓存”，SQLite `GatewayCache` 缓存键显式绑定：
- `repo_fingerprint`（仓库确定性内容指纹）
- `finding_rule_hash`（Finding 粒度规则哈希，无法可靠映射时安全回退整包 `rule_bundle_hash`）
- `finding_id` + `stage` + `playbook_hash` + `schema_version`
- 脱敏端点标识 + 实际模型名 + 强类型生成参数（如 `reasoning_effort`）
- 不可变策略版本指纹：`AGENT_LOOP_VERSION`（`loop_v3`）、`TOOL_IMPL_VERSION`（`tools_v3`）、`ACCESS_POLICY_VERSION`（`model_access_v2`）、`REDACTION_POLICY_VERSION`（`redaction_v3`）、`VERIFIER_VERSION`（`verifier_v2`）
- 非空 Stage 0 `rule_overlay_v1` 生效时额外注入 `rule_overlay_hash`（`off`/回退时省略以保持历史缓存键逐字节兼容）
- 严格 `line_range` tuple 往返反序列化，命中缓存后仍须**重新执行当前访问授权、脱敏与源码验真**（`RULE_RECON` 命中后重新执行 `RuleOverlayVerifier` 复验），绝不盲信历史缓存。

---

## 8. 关键架构决策记录（ADR）

| 编号 | 决策主题 | 最终选型 | 放弃方案与核心理由 |
| --- | --- | --- | --- |
| **ADR-01** | 编排底座 | 手写确定性状态机 + `BoundedAgentLoop` | 放弃 LangGraph / CrewAI 等黑盒框架：更易处理多供应商降级、硬预算、Fail-Closed 脱敏，且作者能 100% 脱离 AI 独立讲解与重写。 |
| **ADR-02** | 模型调用协议 | 标准 OpenAI-Compatible HTTP API | 放弃以 ACP 订阅代理作为核心底座：ACP 自带黑盒工具与内部思考，会导致消融实验失真且无法做精确 Token 账单与离线复现。 |
| **ADR-03** | JS/TS 静态切片与工具解析 | 纯 Python 确定性词法大括号扫描器 (`jsts_lexer.py`) | 放弃引入 Node.js / `tree-sitter` 原生编译依赖：保持零额外运行环境、与 `uv sync` 完全一致、词法不配平时优雅降级 `line_window`。 |
| **ADR-04** | 大仓超时与孤儿进程治理 | `--shard-by-subdir` 子目录分片 + Linux `PR_SET_PDEATHSIG(SIGKILL)` | 放弃整仓硬扛长超时：分片将单模块引擎挂起隔离为 `PARTIAL`；`PR_SET_PDEATHSIG` 预加载 `libc` 根治父进程被强杀后 8GB+ 孤儿进程残留问题。 |
| **ADR-05** | 离线 RSI 回滚与零写入保障 | `/tmp` 物理副本评测 + 单写者快照复检原子替换 | 放弃原目录先改再恢复：写后恢复会污染 inode/mtime 且无法防御并发与强杀；`/tmp` 副本保证 `--dry-run` 与被拒轮次对原资产全程零写入。 |
| **ADR-06** | 候选发现与 Agent 形态 | 双通道（YASA 主引擎 + 0-Token Sink 兜底）+ 统一 `BoundedAgentLoop` | 放弃纯单通道或无界自由 ReAct：双通道消除 YASA 入口盲区，有界循环配合硬步数/预算/源码验真把成本与幻觉锁死在可控区间。 |
