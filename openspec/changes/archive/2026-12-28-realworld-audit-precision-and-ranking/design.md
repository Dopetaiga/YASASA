# Design: Real-World Audit Precision, Attack-Surface Ranking, and Convergence Hardening (Change 7)

## Context

详见 [proposal.md](./proposal.md) 的背景与实战证据。Change 6 归档后仓库共有 **6 份已冻结 JSON Schema**（`audit_report_v1.0/1.1/1.2`、`eval_report_v1.0/1.1`、`evolution_report_v1.0`）。本变更严格遵循**“工程底线硬、启发式先松后调”**原则，仅优化不可变内核（Immutable Core）中的候选筛选排序、有界循环尾步协议与双模式防占位验真/缓存时序，不改动 `artifacts/rules/`、`artifacts/playbooks/` 或任何冻结 JSON Schema。

## Goals / Non-Goals

**Goals:**
1. 消除 Channel B（`src/yasa_agent/runner/sink_fallback.py`）中 3 类实战偏斜：HTTP 类 3+ 段规则的普通字典 `.get()` 误命中、显式 `shell=False` 列表调用与高危 Sink 同权、以及纯字母序截断与单文件霸占配额；同时闭合读取前 `2 MiB` 累计字节预算。
2. 消除百文件级仓库中 `BoundedAgentLoop` 与 `CRITIC` 的 3 类工程短板：默认 5 步不足以追完跨文件链、尾步无提示强制 `tool_choice` 诱发 `"placeholder"` 占位且存在双 `user` 风险、以及 `single_shot` 在业务验真前提前写入缓存。
3. 保持启发式边界克制（不引入会漏杀真漏洞的接收者白名单、不设会误杀正常短结论的刚性 15 字门槛），并确保全部 6 份冻结 Schema 字节 SHA-256 零改动。

**Non-Goals:**
- 不修改 YASA-Engine 二进制，不新增外部 AST/LSP 依赖。
- 不新增报告契约版本，不改变 `PRE_FILTER` 独立语义（`remediation_suggestion=None`、`NOT_APPLICABLE`）。
- 不改变 `eval`/`evolve` 默认 `sink_fallback_mode="off"` 与 `enable_fast_locator=False`。

## Decisions

### 1. Channel B 轻量 HTTP 接收者黑名单降噪（不碰 `pathlib.Path.*`、不做白名单硬杀）

- **现状缺陷**：`sink_fallback.py:_match_py_sink` 对所有 `len(parts) >= 3` 规则仅判 `parts[0] in imported_roots` 且后缀匹配，导致导入 `aiohttp` 后 `handlers.get(k)` 被误判为 SSRF。
- **方案设计（按规则类别分流 + 极简黑名单）**：
  - 仅对 **HTTP/SSRF 类实例方法规则**（同时满足 `len(parts) >= 3`、`parts[-2][0].isupper()` 且 `cwe_tag` 以 `CWE-918` 开头或类名在 `{"ClientSession", "Session", "Client", "AsyncClient", "PoolManager"}`）启用接收者黑名单校验：
    - 提取接收者末段标识（如 `self._handlers.get(...)` → 去前导下划线并小写得 `handlers`）；
    - 若末段标识命中明确的非 HTTP 字典/映射黑名单 `_NON_HTTP_RECEIVER_NAMES = frozenset({"dict", "map", "mapping", "handlers", "handler", "headers", "header", "params", "param", "query", "kwargs", "args", "config", "cfg", "settings", "options", "opts", "env", "environ", "cache", "store", "registry", "meta", "metadata", "attrs", "state", "data", "row", "record", "item", "entry", "obj", "node"})`（及其复数/下划线后缀变体），跳过该匹配；
    - **不做客户端词根白名单硬杀**：如 `s.get(url)`、`sess.get(url)`、`fetcher.get(url)` 仍放行，宁可交由 `PRE_FILTER` 0.5 秒快速识别，绝不漏杀非常规变量名的真实 SSRF。
  - `pathlib.Path.open`/`read_text`/`read_bytes`（CWE-22）**完全不套用** HTTP 接收者黑名单；`urllib.request.urlopen`（`parts[-2]` 为小写模块名 `request`）仅走精确模块别名解析，不落入实例方法尾段模糊匹配。

### 2. Channel B 4 档软风险子分级（全覆盖无落空区间、不丢弃低优项）

- 删除 `_py_call_has_non_constant_arg` 中的不可达死代码分支，并为每条命中计算确定性 `sink_risk_tier: int`（仅用于排序优先级，**绝不删除 Tier 3**）：
  - **Tier 0（极高危执行）**：
    - `os.system` / `os.popen` / `eval` / `exec` / `Function` / `child_process.exec` / `execSync` / `pickle.loads` / 非 `SafeLoader` `yaml.load`；
    - Python `subprocess.*`：显式 `shell=True`、动态非常量 `shell=<expr>`、第一参数（或 `args=` 关键字）非 `ast.List`/`ast.Tuple`、列表首元素为非常量表达式、或列表首元素为常见 Shell/包装器（跨平台分割 `/` 与 `\` 取 basename、小写去 `.exe`，匹配 `sh`/`bash`/`zsh`/`dash`/`ash`/`ksh`/`cmd`/`powershell`/`pwsh`/`env`）；
    - JS/TS `spawn`/`execFile` 传入 `{ shell: true }` 或非空字符串 `{ shell: "/bin/sh" }`。
  - **Tier 1（高危网络与写入）**：
    - 所有 CWE-918 SSRF Sink（`fetch`、`urllib.request.urlopen`、`requests.*`、`aiohttp.ClientSession.*`、`axios.*`）；
    - 写路径文件 Sink：`fs.writeFile` / `fs.writeFileSync` / `fs.promises.writeFile`；Python `open(path, mode)`（`call.args[1]` 或 `mode=` 关键字）与 `pathlib.Path.open(mode)`（`call.args[0]` 或 `mode=` 关键字）当模式显式含 `w`/`a`/`x`/`+`（或 `mode` 为非常量表达式时保守归 Tier 1）。
  - **Tier 2（中危读取与一般路径）**：读路径文件 Sink（默认读模式 `open` / `Path.open("r")` / `read_text` / `read_bytes` / `readFile` / `readFileSync` / `createReadStream`）及其他未细分高危规则。
  - **Tier 3（低危无 Shell 常量可执行文件列表调用）**：Python `subprocess.*` 未传 `shell` 或 `shell=False` 且第一参数（含 `args=` 关键字）为 `ast.List`/`ast.Tuple` 且首元素为非 Shell 解释器的常量字符串字面量；以及 JS/TS `spawn`/`execFile`（注：当前 `js_ts_mvp_cwe.json` 不含 `execFile`，此规则同时前向兼容自定义/进化规则）无 `shell` 选项的常量可执行文件调用。

### 3. Channel B 跨平台分词攻击面热度、分层两阶段多样性配额与 2 MiB 硬预算

- **路径规范化与优先判定顺序**：
  1. 先统一 `norm_path = rel_path.replace("\\", "/").lower()`（同步修复 `_is_low_priority_path` 跨平台反斜杠）；
  2. **先判低优路径**：命中 `_is_low_priority_path(norm_path)` 直接得 `surface_rank = 2`（避免 `scripts/web_server.py` 被误抬升）；
  3. **再判高攻击面（`surface_rank = 0`）**：将 `norm_path` 按 `/`, `_`, `-`, `.` 及驼峰边界分词得到路径词元集合（防止 `author.py`/`review.py`/`observer.py`/`capital.py` 子串误命中），若与攻击面词表（`server`, `web`, `http`, `api`, `route`, `router`, `handler`, `endpoint`, `view`, `controller`, `client`, `proxy`, `gateway`, `rpc`, `acp`, `mcp`, `lfs`, `bundle`, `archive`, `extract`, `upload`, `download`, `webhook`, `auth`, `session`, `middleware`）有交集，**或**扫描读取 `text` 时一次性计算的纯线性静态特征命中入站/协议标志（大小写不敏感字面量：`@app.route`, `@router.`, `fastapi`, `wsgi`, `asgi`, `aiohttp.web`, `createserver`, `express(`, `req.query`, `req.body`, `req.params`, `request.args`, `request.json`, `parse_qs`, `z.object(`，零嵌套量词、零 ReDoS、零二次读盘），得 `surface_rank = 0`；
  4. 其余常规业务模块得 `surface_rank = 1`。
- **分层两阶段单文件多样性配额（`DEFAULT_MAX_PER_FILE = 2`）**：
  - 将去重后候选分为 **生产池（`surface_rank < 2`）** 与 **低优池（`surface_rank == 2`）**，各池内按确定性键 `(surface_rank, sink_risk_tier, _cwe_rank(rule.cwe_tag), norm_path, line, rule.fsig)` 排序；
  - 对生产池执行 Pass 1（每文件最多取 `2` 条）+ Pass 2（生产池跳过条目按原序回填至 `max_candidates`）；
  - **仅当生产池全部取完仍不足 `max_candidates` 时**，才对低优池执行相同的 Pass 1 + Pass 2 补齐，彻底确保低优脚本/测试绝不挤掉生产高危候选。
- **资源上限与确定性边界**：
  - 每次调用 `sandbox.read_text(rel, deadline=deadline, max_remaining_scan_bytes=MAX_FALLBACK_SCAN_BYTES - scanned_bytes)` 在读取前严守累计 `2 MiB` 上限；读取尝试次数（含被沙箱拒绝/跳过）独立受 `MAX_FALLBACK_SCAN_FILES = 500` 约束；
  - 协作式 `2.0s` 超时沿用既有契约：未触发超时时同输入输出完全确定一致；触发协作式 deadline 时记 `scan_limit_hit = True` 并如实标注扫描截断。

### 4. `BoundedAgentLoop` Persona 无关尾步提示与防双 `user` 协议闭合（`loop_v3`）

- 升级 `AGENT_LOOP_VERSION = "loop_v3"`，在 `AgentLoopConfig` 新增可选 `final_step_prompt_hint: str | None = None`。
- **Persona 无关默认文案**：当 `final_step_prompt_hint is None` 时，循环默认使用通用协议约束：
  `"This is the final step. Call `{terminal_tool_name}` now with a complete, substantive, schema-valid payload based on observed facts. Do not output placeholder text."`
  `FastCodeLocator` 与 `BoundedEvolutionAgent` 不会受到审计领域字段污染；`BoundedCriticAgent` 显式传入审计专属 `final_step_prompt_hint`（强调完整反证摘要、真实源码引文与防御性修复建议），并在自身初始 Prompt 中同步注明禁占位词以覆盖 `max_steps = 1`。
- **显式状态位与防 `user -> user` 合并**：
  - 循环内维护显式布尔位 `last_step_was_verifier_repair = False`（触发 Verifier 修复注入——无论工具态 `role="tool"` 还是纯文本降级态 `role="user"`——均置 `True`；进入下一轮读取后立即复位；`INVALID_SCHEMA` 纠错不置该位，以便尾步仍给出收敛提醒）；
  - 当 `is_last_step and cfg.max_steps > 1 and not last_step_was_verifier_repair` 时构造本轮发送列表 `turn_messages`（不破坏已配对的 `assistant(tool_calls) -> tool` 序列，且保证同一逻辑轮 HTTP 重试/同域回退内容一致）：
    - 若 `messages[-1]["role"] != "user"`，追加 `{"role": "user", "content": hint}`；
    - 若 `messages[-1]["role"] == "user"`（例如上轮触发了 `non_tool_hint`），浅拷贝 `messages` 并将 `hint` 以双换行拼接到最后一条 `user` 消息正文末尾，**杜绝连续 `user -> user` 消息导致严格网关 HTTP 400**。
  - 单步（`max_steps == 1`）与所有修复轮的尾步均保持 `allow_readonly = False` 与强制 `tool_choice`。

### 5. `critic_max_steps = 8`、轻量防占位符守卫与双模式验真后写缓存（`verifier_v2`）

- **默认步数与影响透明化**：
  - `Settings.critic_max_steps` 与 `BoundedCriticAgent.max_steps` 默认值由 `5` 调整为 `8`，`cli.py` `--critic-max-steps` 帮助文本与 `README.md` 同步更新；
  - `eval`/`evolve` 通过 `ExperimentSettings.audit` 继承 `critic_max_steps`（`evolve_agent_max_steps` 仍独立为 `6`），有效配置指纹会按真实步数变化，历史对照实验可通过显式 `--critic-max-steps 5` 或 YAML 锁定旧值。
- **轻量两级防占位符守卫（偏松、不设刚性 15 字门槛）**：
  - 在 `src/yasa_agent/pipeline/verifier.py` 升级 `VERIFIER_VERSION = "verifier_v2"` 并实现：
    ```python
    def check_verdict_substance(
        falsification_summary: str,
        remediation_suggestion: str,
        *,
        status: str,
    ) -> list[str]:
    ```
  - 规范化规则：`norm = re.sub(r"\s+", " ", text).strip().lower()`，剥离首尾 Unicode 非词字符（`re.sub(r"^[\W_]+|[\W_]+$", "", norm)`），提取有效语义字符（字母/数字/CJK，剔除 `_` 与纯标点）：
    - **硬占位（全状态全字段一律拒绝）**：精确命中 `{"", "placeholder", "tbd", "todo", "pending", "待定", "占位"}`，或命中锚定占位短语正则 `^(?:placeholder|tbd|todo|to be determined)(?:\s+(?:text|summary|remediation|value|here|content))?$`，或有效字母数字/CJK 字符数 `< 4`（拦截纯标点 `"......"` 与单/双字敷衍，绝不误杀正常短句如 `"Use allowlist."` 或 `"参数经白名单校验，属误报。"`，也绝不误杀 `"Use parameterized SQL placeholders (?)"`）；
    - **空值词（按状态区分）**：精确命中 `{"n/a", "na", "none", "null", "unknown", "无"}` 时，对 `falsification_summary` 一律拒绝；对 `remediation_suggestion` **仅在 `status != "FALSE_POSITIVE"` 时拒绝**，在 `FALSE_POSITIVE` 下合法放行（同时对 `FALSE_POSITIVE` 修复栏豁免 `< 4` 字符检查，仅保留硬占位词拦截）。
- **`hallucination_rejected` 语义隔离与精准修复提示**：
  - `BoundedCriticAgent` 内部独立追踪 `citation_rejected_once: bool`（仅当 `EvidenceVerifier.verify()` 源码引用失败时置 `True`），**纯 `STUB_SUMMARY_REJECTED` 不置 `hallucination_rejected=True`**；
  - 仅占位失败时返回 `failure_status_code="STUB_SUMMARY_REJECTED"` 与专属 `repair_instruction`（要求补全实质性反证摘要与具体防御修复，禁止占位词）；同时存在引用失败时返回 `EVIDENCE_FAILED` 并合并双项修复提示。
- **闭合 `single_shot` 与 `agent` 双模式验真后写缓存**：
  - 在 `TieredModelGateway.call_structured()` 新增可选参数 `store_in_cache: bool = True`（返回缓存键或提供显式持久化入口 `store_structured_cache()`），保持其他调用方默认行为不变；
  - `state_machine.py` 的 `single_shot` Critic 路径传入 `store_in_cache=False`：缓存命中时同步执行 `EvidenceVerifier.verify()` 与 `check_verdict_substance()` 复验；未命中时先完成引用 + 轻量防占位业务验真，**仅当双项均通过、非混合/备用模型且无 `RedactionError` 时才持久化缓存**；若首轮验真失败且预算允许，按 `STUB_SUMMARY_REJECTED` 或 `EVIDENCE_FAILED` 注入精准修复反馈触发最多 1 次重审（保持 `PRE_FILTER` 独立语义不变，其 `remediation_suggestion=None` 与 `NOT_APPLICABLE` 不受影响）。

### 6. 冻结 Schema 零变动基线

全部 **6 份冻结 Schema** 字节 SHA-256 保持不变（`STUB_SUMMARY_REJECTED` 符合 `AuditReport 1.2` `status_code` 非空白 `maxLength=64` 约束）：
- `audit_report_v1.0.schema.json`: `63fcf479fc55c628fe6f9d4c7c5c27213c76fc420122e88c3afa860edb01ae03`
- `audit_report_v1.1.schema.json`: `5d54f63c88016ed93f53284ad39a6bb63363fda50068583a3d6b59d17ff8112d`
- `audit_report_v1.2.schema.json`: `4625fc6bee2be33129c467b82fafb7dbf739a01c150f90600ffc77769539f652`
- `eval_report_v1.0.schema.json`: `0d071d6299a75449b97ca331db2c72421ca3e3fed8bfea6b483ec68737a403e`
- `eval_report_v1.1.schema.json`: `f4e8a2185443b996f99cec7d84462b400b8c00df510ced1b02c692af2407c0cf`
- `evolution_report_v1.0.schema.json`: `5afceb0aebe1e86eb6298ae4513b6560c8eb8aef062d4143bfafda7a6569349e`

## Risks / Trade-offs

- **[Risk] HTTP 接收者采用极简黑名单（不加白名单）可能仍放行少量未列名的普通字典 `.get()`（如 `refs.get()`）** → Mitigation：该选择是有意为之的“宁松勿漏”策略；零星漏网字典 `.get()` 会被 `PRE_FILTER` 快速过滤且绝不会误杀 `s.get(url)` 等真实 SSRF，后续可据实测日志按需增补黑名单。
- **[Risk] 默认 `critic_max_steps` 升至 8 会增加复杂候选最大耗时与实验配置指纹变化** → Mitigation：简单误报仍在 2–4 轮提前收敛；预算硬熔断与显式 `--critic-max-steps` 覆盖继续生效，历史对照可显式指定 `5`。
- **[Risk] `single_shot` 延迟缓存写入需确保不破坏 `test_gateway_cache.py` 既有默认行为** → Mitigation：`call_structured()` 保持 `store_in_cache: bool = True` 默认值，仅 `state_machine.py` 的 Critic 阶段显式传 `False` 并在验真通过后落盘。
