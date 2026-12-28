# YASA-Agent 当前架构与完整执行流程（Change 1 + Change 2 基线）

本文档记录 `YASA-Agent` 在完成 Change 1（`mvp-static-audit-core`）与 Change 2（`controlled-rsi-eval-loop`）归档后的当前真实执行流程、核心模块映射以及首场真机实测暴露出的演进方向。

---

## 一、底层引擎：蚂蚁 `YASA-Engine` 扫描 Python 的 4 个阶段（0 Token）

给定一个 Python 源码目录与规则配置（如 `artifacts/rules/python_mvp_cwe.json`），`yasa` 原生二进制内部按以下流程执行确定性静态污点分析：

```text
Python 源码目录 + ruleConfigFile (Sources / Sinks / Sanitizers)
       │
       ▼ 1. uast4py 解析（将 .py 转为统一抽象语法树 UAST）
         * 遇到 uast4py 暂不支持的语法（如 PEP 758 `except A, B:`）会 parse error 并跳过该文件
       │
       ▼ 2. Entrypoint Collector（框架入口点收集）
         * 自动识别 Flask / FastAPI (@app.get 等) / Django / Tornado / Gradio / MCP (@mcp.tool) 入口函数
         * 将外部可控入口参数标记为污点源 (Source)
         * 实测短板：未排除 tests/ 时会误扫单测；嵌套函数内定义的 @server.call_tool() 存在漏识
       │
       ▼ 3. 跨函数符号执行 & 污点传播 (Taint Analysis)
         * 从入口参数出发追踪变量赋值、字符串拼接与跨文件调用（如 routes.py -> helper.py）
         * 遇到规则声明的 Sanitizer（如 shlex.quote）时清除污点
         * 实测短板：复杂控制流/大型依赖可能导致内存暴涨，需配合 YASA_EP_MEM_LIMIT_DELTA_MB 与超时护栏
       │
       ▼ 4. Sink 匹配 & 产物输出
         * 污点流入 FuncCallTaintSink（如 os.system 第 0 个参数）时记录完整跳转链 (codeFlows)
         * 输出 report.sarif（0 告警时不生成该文件）与 scan_summary.json
```

---

## 二、流程 1：单仓静态审计（`yasa-agent audit`）

入口实现：`src/yasa_agent/pipeline/state_machine.py`（当前为**确定性编排状态机 + 单次/固定步 LLM 研判**）：

```text
目标 Python 仓库（只读，绝不修改原仓）
  │
  ├─[Stage 1: STAGING & 隔离] src/yasa_agent/runner/staging.py
  │    物理复制目标仓到系统临时目录，排除 tests/ docs/ .venv/ .git/，
  │    跳过符号链接，计算确定性仓库指纹 repo_fingerprint。
  │
  ├─[Stage 2: YASA_SCAN] src/yasa_agent/runner/yasa_runner.py + sarif_normalizer.py
  │    在独立临时 cwd 下执行 yasa（避免 logs/ 污染原仓），挂进程组超时 (120s) + 内存护栏。
  │    解析 report.sarif 为统一 NormalizedFinding，按 (入口, Sink位置, 规则) 去重，
  │    同时提取 uast4py 的 parse_failures 显式披露覆盖缺口。
  │
  ├─[Stage 3: AST_SLICE (0 Token)] src/yasa_agent/slicer/ast_slicer.py
  │    对每条告警基于 Python ast 提取污点链 hops 所在的最小函数体、import 与 if/try 守卫分支，
  │    控制在 12,000 字符上限内，附带精确行号 (L0001: ...)。
  │    * 当前局限：尚未沿 Sink/Helper 调用继续下钻被调函数定义（如 custom_runtime.py::shell_exec_tool）。
  │
  ├─[Stage 4: PRE_FILTER (fast 层 LLM)] src/yasa_agent/gateway/client.py + artifacts/playbooks/prefilter.md
  │    将 ContextSlice 发给 fast 模型（先查 SQLite 幂等缓存）；
  │    拦截铁证误报（如固定常量字典白名单 ALLOWED.get(...)），被拦告警直接记 FALSE_POSITIVE。
  │
  ├─[Stage 5: FALSIFICATION CRITIC (strong 层 LLM)] artifacts/playbooks/critic.md
  │    通过初筛的告警进入 strong 模型，执行“先证伪”5 维反证研判，
  │    返回严格 Pydantic JSON（源码证据引用、2 分钟人类核对清单、防御性修复建议）。
  │    * 当前形态：单次静态切片调用（无自主代码取证工具），仅在引用验真失败时触发至多 1 次修复重试。
  │
  ├─[Stage 6: EVIDENCE_VERIFIER (0 Token 硬验真)] src/yasa_agent/pipeline/verifier.py
  │    确定性代码去真实源码核对每条引用的 file_path / 行号 / symbol_or_quote；
  │    幻觉拦截不通过则降级为 NEEDS_REVIEW_UNVERIFIED，绝不放行成 HIGH_CONFIDENCE。
  │
  └─[Stage 7: REPORT] src/yasa_agent/report/
       统一递归脱敏 -> 导出自包含 audit_report.json (schema v1.0) / .md / .html。
```

---

## 三、流程 2：离线受控 RSI 进化闭环（`yasa-agent evolve`）

入口实现：`src/yasa_agent/rsi/engine.py`（严格分离不可变内核 `src/yasa_agent/` 与可变资产层 `artifacts/rules/`、`artifacts/playbooks/`）：

```text
历史 CVE 成对数据集（每条 = pre-patch + post-patch，锁死 70% Train / 30% Holdout）
  │
  ├─[Round 0: 初始基线] src/yasa_agent/eval/baselines.py + scorer.py
  │    对每个样本的 pre 与 post 在独立只读临时副本上运行【流程 1】；
  │    强制校验 AuditReport.schema_version == "1.0"：
  │      - pre 检出 -> TP（否则 FN）
  │      - post 不报 -> TN_PATCHED（否则 POST_PATCH_FP）
  │      - 解析失败/超时 -> EVAL_ERROR；预算熔断 -> BUDGET_SKIPPED（不混入 FN/TN）
  │
  └─[Round k = 1..N 受控进化循环]
       │
       ├─(A) Train-Only 失败归因 [src/yasa_agent/rsi/attribution.py]
       │     先按锁定清单做整批 Holdout 隔离检查（混入或伪造即抛 HoldoutLeakageError）。
       │     对有效 Train 失败输出 4 类互斥归因：
       │       1. YASA_ENGINE_GAP -> 仅汇总去重为 UpstreamEngineLead (yasa_engine_leads.md)，不改规则
       │       2. MISSING_SOURCE_SINK -> 目标行附近发现未建模 Sink 调用
       │       3. MISSING_SANITIZER -> post-patch 中存在未建模净化调用
       │       4. PLAYBOOK_MISJUDGMENT -> YASA 已报出但研判漏判/误判
       │
       ├─(B) 单文件候选补丁提议 [src/yasa_agent/rsi/patcher.py]
       │     路径白名单硬锁：仅允许 artifacts/rules/*.json 或 artifacts/playbooks/*.md。
       │     * 当前形态：确定性规则/模板拼接，尚未引入 LLM-backed 提议与多轮取证。
       │
       ├─(C) 隔离临时副本预检 & 双组回归 [src/yasa_agent/rsi/gatekeeper.py]
       │     将 artifacts/rules 与 artifacts/playbooks 物理复制到 /tmp 独立副本，
       │     仅在副本中打补丁、做格式/防御性预检并重跑 Train + Holdout 评测
       │     （--dry-run 或被拒轮次对原 artifacts/ 全程零写入）。
       │
       └─(D) 零退化门禁决策 & 单写者提交
             必须同时满足：Train F1 严格提升 + Holdout F1 不降 + Holdout Post-Patch FP 不增 + 错误数不增
               ├─ 满足 & 非 dry_run -> 复检快照哈希 -> 同目录暂存 + os.replace -> 读回 SHA-256 复验
               └─ 不满足 -> ROLLED_BACK，丢弃临时副本，保留当轮 round_<k>/ 账本与 candidate.diff
```

---

## 四、当前形态定位：Workflow vs Agent

- **当前已实现（v0.1 / Change 1+2）**：属于 **确定性编排流水线（Deterministic Workflow + 单次结构化 LLM 调用）**，强项是隔离安全、可复现、防幻觉验真、Holdout 防泄漏与离线门禁完备。
- **首场真机暴露的本质瓶颈**：
  1. **Critic 被单次静态切片蒙住了眼睛**（看不到被调用的自定义函数实现、跨文件配置或全局中间件鉴权，无法主动追查）；
  2. **全局 `rule_bundle_hash` 绑入 LLM 缓存键**，修改单条规则导致全量缓存雪崩并把 LLM 随机抖动引入 RSI 门禁；
  3. **预算预留熔断规则过严**，与带隐式 thinking tokens 的推理模型存在冲突；
  4. **RSI 补丁提议偏确定性模板**，缺少面对复杂真实仓库的自主代码调查与规则建模能力。
- **推荐演进目标（Change 3 方向）**：升级为 **YASA 锚定的有界取证 Agent（Bounded Investigative Agent）**——保留 YASA + AST 切片作为高性价比起点，但为 Critic 与 RSI 归因/提议赋予受步数与预算硬约束的**只读代码取证工具**（按需查定义、查引用、读指定行），在“盲猜单次调用”与“失控自由 ReAct”之间取得最佳工程平衡。
