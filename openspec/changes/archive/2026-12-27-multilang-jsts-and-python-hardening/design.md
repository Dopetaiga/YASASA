# Design: Multilang JS/TS Audit Support & Python Production Hardening

## Context

Change 1–3 已建立不可变编排内核、可控离线 RSI 闭环与 4 层权限隔离的有界只读取证 Agent，并冻结了 `AuditReport 1.1`、`EvalReport 1.0` 与 `EvolutionRunReport 1.0` 契约。

在归档 Change 3 前后的本机 WSL2（Ubuntu 24.04 + `yasa 0.2.30-inner-dev`）真实开源仓测试中，我们实测确认了以下事实：
- **JS/TS 实测事实**：`yasa --language javascript --checkerIds taint_flow_js_input` 内置 JS/TS 解析器（无需 `--uastSDKPath` / `uast4py`），在 `0.54s` 内完成跨文件 `.ts` 污点链分析并产出与 Python 同构的 SARIF 2.1.0（仅 `result.properties.checkerId` 缺失，需按语言默认填 `taint_flow_js_input`）；对 `AgentHerd`（`packages/host` + `packages/cli`）实测稳定解析 `438` 个 TS 入口且零解析异常。
- **Python 实测事实**：`dulwich` 全包（2.7 MB）在 `makeFullCallGraph` 30% 触发 `120s` 超时，但按子模块切分后 8 模块 `16.7s` 完成；同时外部强杀 `yasa-agent` 时，`start_new_session=True` 下的 `yasa` 子进程会残留为孤儿进程持续消耗 GB 级内存与 Swap；另外捕获了 `dulwich/aiohttp/server.py::get_text_file` 挂起与 `taint_flow_python_input` 自定义 `TaintSource` 挂起 2 条可复现上游引擎 Bug。

## Goals / Non-Goals

**Goals:**
1. 以零外部重型解析器依赖、零破坏既有 `AuditReport 1.1` 契约的方式，把 `YASA-Agent` 升级为同时支持 **Python** 与 **JS/TS** 的多语言静态安全审计 Agent；
2. 保持 4 层权限隔离与零泄漏防线完整迁移到 JS/TS（语言感知 `model_accessible_files` 白名单、`dir_fd + O_NOFOLLOW + fstat + 262_144B`、统一 Fail-Closed 脱敏、默认排除 `node_modules`/`dist`/`build`/`.next`/`coverage`）；
3. 补齐生产稳定性护栏：Linux `PR_SET_PDEATHSIG(SIGKILL)` 子进程防孤儿、`--shard-by-subdir` 大仓分片扫描与单分片超时降级 `PARTIAL`；
4. 补齐 Python 实战 SSRF Sink（`urllib3.PoolManager.request`、`urllib3.request`、`aiohttp.ClientSession.get`/`request`）并沉淀 2 份脱敏、最小可复现的 YASA 上游社区 Bug Issue 报告包。

**Non-Goals:**
- 不生成任何攻击载荷或利用脚本，不自动向外部仓库提交 Issue/PR；
- 不引入 Node.js tree-sitter / TypeScript Compiler API 或要求执行目标仓 `npm install`；
- 不破坏 `AuditReport 1.0/1.1`、`EvalReport 1.0`、`EvolutionRunReport 1.0` 既有 Schema，不修改 `benchmarks/offline_mvp_pairs/`；
- 不在本 Change 引入 Java/Go 实现（仅通过 `LanguageProfile` 注册表预留扩展点）。

## Decisions

### 1. 不可变语言抽象层：`LanguageProfile` 注册表

新增 `src/yasa_agent/languages.py`（不可变内核，显式注册表）：

```python
LanguageChoice = Literal["auto", "python", "javascript"]
ResolvedLanguage = Literal["python", "javascript"]

@dataclass(frozen=True, slots=True)
class LanguageProfile:
    name: ResolvedLanguage
    yasa_language: str                   # "python" | "javascript"
    default_checker_id: str              # "taint_flow_python_input" | "taint_flow_js_input"
    requires_uast4py: bool               # True for python, False for javascript
    default_rule_rel_path: Path          # artifacts/rules/python_mvp_cwe.json | js_ts_mvp_cwe.json
    source_extensions: frozenset[str]    # {".py"} | {".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs"}
```

- **CLI 别名归一化**：CLI `--language` 接受 `auto | python | javascript | typescript`，其中 `typescript` 归一化为 `"javascript"`（YASA `0.2.30-inner-dev` 使用 `--language javascript` 统一解析 `.js/.ts/.jsx/.tsx`）。
- **`auto` 确定性检测规则**：在排除默认目录（`tests`、`test`、`docs`、`.venv`、`__pycache__`、`node_modules`、`dist`、`build`、`.next`、`coverage`、`.git`、`.yasa-cache`）后统计目标范围（含 `--include`）内 `.py` 与 JS/TS 扩展名普通文件数量；仅含一类则选该类，两者并存时选数量严格更多者，相等或均为 0 时默认 `"python"` 并在 `scan_diagnostics.warnings` 记录自动识别结果与文件计数。
- **`doctor --language` 校验**：当 `--language javascript` / `typescript` 时跳过 `uast4py` 必选检查并校验 `artifacts/rules/js_ts_mvp_cwe.json`；默认 `auto`/`python` 仍校验 `yasa` + `uast4py` 与对应规则包。

### 2. JS/TS 规则资产包与 Python 规则补齐（可变资产层）

- 新增 `artifacts/rules/js_ts_mvp_cwe.json`（`checkerIds: ["taint_flow_js_input"]`）：
  - **Sources (`TaintSource`)**：`req.query`、`req.body`、`req.params`、`req.headers`、`ctx.query`、`ctx.request.body`、`process.argv`、`URLSearchParams`；
  - **Sinks (`FuncCallTaintSink`)**：
    - `CWE-78:CommandInjection`：`child_process.exec`、`child_process.execSync`、`child_process.spawn`、`child_process.spawnSync`、`exec`、`execSync`、`spawn`、`spawnSync`、`eval`、`Function`；
    - `CWE-22:PathTraversal`：`fs.readFile`、`fs.readFileSync`、`fs.writeFile`、`fs.writeFileSync`、`fs.createReadStream`、`fs.promises.readFile`、`fs.promises.writeFile`、`readFile`、`readFileSync`；
    - `CWE-918:SSRF`：`fetch`、`axios.get`、`axios.post`、`axios.request`、`http.get`、`http.request`、`https.get`、`https.request`、`got`、`undici.request`；
  - **Sanitizers (`TaintSanitizer`)**：`path.basename`、`encodeURIComponent`、`shellEscape`。
- 更新 `artifacts/rules/python_mvp_cwe.json`：追加实测缺失的实战 SSRF Sink（`urllib3.PoolManager.request`、`urllib3.request`、`aiohttp.ClientSession.get`、`aiohttp.ClientSession.post`、`aiohttp.ClientSession.request`），保留原有规则结构不变。

### 3. Linux `PR_SET_PDEATHSIG` 防孤儿与大仓分片扫描

- **Linux 防孤儿机制 (`src/yasa_agent/runner/executor.py`)**：
  - 定义 `preexec_fn` 辅助函数：先执行 `os.setsid()` 建立独立进程组，随后在 `sys.platform.startswith("linux")` 下通过 `ctypes.CDLL("libc.so.6").prctl(1, signal.SIGKILL, 0, 0, 0)`（`PR_SET_PDEATHSIG = 1`）绑定父进程死亡即发送 `SIGKILL`；若调用平台不支持 `prctl` 则安全降级（不抛异常、保留 `start_new_session=True`）。
  - 这样无论是正常超时（`SIGTERM -> SIGKILL` 杀进程组）还是外部强制中止 `yasa-agent` 进程，内核都会立刻回收 `yasa` 子进程，杜绝孤儿进程吃满内存与 Swap。
- **大仓分片扫描（`--shard-by-subdir`）**：
  - 仅在显式启用 `--shard-by-subdir` 时触发：对目标仓（或 `--include` 集合）收集一级源码子目录/包（若有散落顶层源文件归入独立根分片，跳过排除目录与无目标语言文件的目录）；
  - 每个分片独立创建隔离 `StagingView` 与临时 `cwd`，使用独立 `yasa_timeout_seconds` 运行 YASA；
  - 任一分片触发 `TIMED_OUT` / `ENGINE_ERROR` / `INVALID_OUTPUT` 时，记录分片级诊断到 `scan_diagnostics.warnings`（如 `Shard 'packages/foo' TIMED_OUT after 120s`）并将聚合扫描状态降级为 `PARTIAL`，继续执行其余分片；仅当全部分片均失败且无有效扫描结果时整体报失败状态；
  - 所有成功分片产出的 `NormalizedFinding` 按确定性 `finding_id` 合并去重（跨分片重复项累加 `duplicate_count` 并保留更高优先级入口属性），随后统一在完整目标仓的受控 `StagingView`（保证跨包只读工具可查同仓其他授权包！）上执行 `SLICE -> CRITIC -> VERIFY_EVIDENCE -> REPORT`。

### 4. 语言感知权限隔离、JS/TS 切片器与只读工具

- **`StagingView.model_accessible_files` 扩展**：
  - `check_model_accessibility(rel_path, size_bytes, via_symlink, *, allowed_extensions=...)` 保持全部 4 层硬护栏（拒绝隐藏路径分量、敏感文件名模式、仓内文件与目录软链子树、超 `262_144`B 文件、二进制 NUL），仅将允许扩展名参数化为当前 `LanguageProfile.source_extensions`；
  - 默认 `excluded_dirs` 新增 `node_modules`、`dist`、`build`、`.next`、`coverage`，防止 JS/TS 依赖树撑爆 staging 与扫描时间。
- **JS/TS 确定性上下文切片 (`src/yasa_agent/slicer/ast_slicer.py`)**：
  - `.py` 文件继续走既有 Python 3.12 `ast.parse` 切片逻辑（行为 100% 不变）；
  - `.js/.ts/.jsx/.tsx/.mjs/.cjs` 文件走确定性 JS/TS 块边界切片器：识别文件顶部 `import`/`require` 声明与覆盖跳点的外层 `function` / 箭头函数 / `class` 方法大括号块（词法级跳过单/双引号、模板字面量、行注释与块注释，防字符串内 `{}` 误配），超 `slice_max_func_lines`（120 行）时保留签名、控制流守卫头（`if`/`switch`/`try`/`catch`）与跳点前后窗口，严格遵守 `12,000` 字符上限；词法不配平时降级 `line_window`。
- **JS/TS 静态符号定义与引用工具 (`src/yasa_agent/tools/code_tools.py`)**：
  - `read_symbol_definition(symbol, file_path)`：对 JS/TS 文件采用确定性静态声明匹配（`export? async? function <sym>`、`export? class <sym>`、`export? (const|let|var) <sym> =`、类方法 `<sym>(...) {` 及 TypeScript `interface`/`type`）+ 静态相对路径 `import { sym } from './foo'` / `require('./foo')` 解析（按 `.ts`/`.tsx`/`.js`/`.jsx`/`/index.ts`/`/index.js` 在 `model_accessible_files` 内查找），严禁任何动态执行；
  - `find_references`、`read_file_lines`、`list_repo_files` 与 `EvidenceVerifier` 复用同一 `StagingFileSandbox`（固定 `dir_fd` + 逐组件 `O_NOFOLLOW` + `fstat`），无需修改安全读底层。
  - 更新 `TOOL_IMPL_VERSION = "tools_v2"` 与 `ACCESS_POLICY_VERSION = "model_access_v2"`，保证语言/工具升级后的缓存键严格隔离，不碰撞复用旧策略缓存。

### 5. `AuditReport 1.1` 零破坏兼容与上游 Bug 复现包

- **契约兼容**：保持 `AuditReport.schema_version = "1.1"` 与既有 17 个根字段完全不变；生效语言（`language=python|javascript`）与分片覆盖摘要以清晰元数据写入 `scan_diagnostics.warnings`（或仅在 `run_status != COMPLETED` / 分片场景记录警示，并在 Markdown/HTML 报告头展示语言/分片摘要），确保 `audit_report_v1.1.schema.json` 及 `eval/scorer.py` 100% 向前兼容。
- **YASA 上游社区 Bug 复现包 (`docs/upstream-leads/`)**：
  - `docs/upstream-leads/yasa_issue_01_aiohttp_hang.md`：记录 `yasa 0.2.30-inner-dev` 在 `dulwich/aiohttp/server.py::get_text_file` 符号解释挂起 >110s 的最小脱敏复现步骤、环境信息、观测日志与对比数据（前 152 入口 ~10s vs 第 153 入口 >110s）；
  - `docs/upstream-leads/yasa_issue_02_taintsource_hang.md`：记录 `yasa 0.2.30-inner-dev` 在 `taint_flow_python_input` 注入 `sources.TaintSource`（`scopeFile`/`scopeFunc`）后 `symbolInterpret` 从 `166ms` 退化为 >118s 挂起的最小脱敏复现规则、命令与对比数据。

## Risks / Trade-offs

- **[Risk] 默认 `excluded_dirs` 新增 `node_modules`/`dist`/`build`/`.next`/`coverage` 会改变 `Settings.config_fingerprint()` 与部分既有配置快照测试** → **Mitigation**：在任务 1.1 同步审查并更新受影响的 `test_models_config.py` / `test_eval_config.py` / `test_runner_staging.py`，并保持与 `AuditReport 1.1` Schema 完全兼容。
- **[Risk] 纯 Python 词法大括号匹配对极端复杂 JS/TS 语法（如复杂正则字面量内含 `{}`）可能出现块边界偏差** → **Mitigation**：遇到大括号栈不平衡或超限时确定性回退 `line_window`（带精确行号），绝不抛未捕获异常或截断证据验真；由单测覆盖注释、字符串、模板字面量与畸形语法降级。
- **[Risk] `PR_SET_PDEATHSIG` 依赖 Linux `libc.so.6`，在非 Linux 平台不可用** → **Mitigation**：按 `sys.platform.startswith("linux")` 条件启用并容错回退，在 WSL2 真机测试中实测验证父进程被 `SIGKILL` 后子进程被内核自动回收。

## 资源限制与安全边界说明

- **本机已实测事实**：WSL2 Ubuntu 24.04 下 `yasa 0.2.30-inner-dev --language javascript --checkerIds taint_flow_js_input` 无需 `uast4py`，合成跨文件 `.ts` 样例 `0.54s` 检出完整污点链，真实 `AgentHerd`（`packages/host` + `packages/cli`）稳定解析 438 个 TS 入口；`dulwich` 全包 `120s` 超时但分模块 `16.7s` 完成；外部强杀曾产生占 8.5 GB RAM 的 `yasa` 孤儿进程。
- **安全边界如实声明**：JS/TS 白名单与只读沙箱沿用进程级 `dir_fd + O_NOFOLLOW + fstat` 防护与统一脱敏器，默认仍仅放行环回端点（非环回须显式 `allow_external_source_transfer=True`）；`PR_SET_PDEATHSIG` 针对直接子进程生效，若子进程再次脱离自身进程树则仍需外层资源监控配合。
- **待复验项**：`AgentHerd` 全量分片 + 本机 Magpie 真实 `agent` 审计表现将在任务 5.3 可选实测中复验。
