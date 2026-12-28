# Proposal: Real-World Audit Precision, Attack-Surface Ranking, and Convergence Hardening (Change 7)

## Why

在 Change 6 归档后的两场真实中大型开源仓实战（`dulwich` 115 个 Python 模块与 `claude-agent-acp` 181 个 TypeScript 模块，`agentrouter/deepseek-v4.1-flash` + 6 工具 + `FastCodeLocator`）中，后端 Agent 调查与 0-Token 验真均保持 `LLM_ERROR = 0`，但实战集中暴露出 3 处直接限制真实漏洞发现率与收敛完整度的“临门一脚”工程瓶颈：

1. **Channel B 候选发现存在噪声误命中与字母序截断偏斜**：`dulwich` 全仓 115 文件触发 YASA 60s 超时退回 Channel B 后，`_match_py_sink` 对 3 段实例方法规则（如 `aiohttp.ClientSession.get`）未排除常见字典接收者，将普通字典查找 `handlers.get(...)` 误判为高优 CWE-918 SSRF；`_py_call_has_non_constant_arg` 对 `shell=False` 列表参数调用未降权（且存在死代码分支）；且截断排序纯按 `(cwe_rank, file_path)` 字母序、`filters.py` 与 `hooks.py` 两文件即占去 8/15 配额，导致 `web.py`、`server.py`、`lfs_server.py`、`client.py`、`bundle_uri.py`、`archive.py` 等真正面向外部网络的模块在 `max_fallback_candidates` 截断前根本排不上队。
2. **默认 `critic_max_steps = 5` 在百文件级仓库中不足以追完跨文件调用链**：在 `claude-agent-acp` 实战中，Agent 查 `session-index/transcript-scan.ts:644` 时一路追至 `findTranscript(sessionId)` 却在第 5 步耗尽步数，差最后 1 步未能读到 `resumed-session.ts:317` 与 `session-read.ts:55` 中的路径拼接逻辑；同时 `session-env.ts:78` 与 `live-registry.ts:168` 亦在第 5 步超步中止。
3. **尾步强制 `tool_choice` 缺少显式收敛提示、Verifier 未拦截占位词且 `single_shot` 存在验真前写缓存漏洞**：在 `claude-agent-acp` 的 3 条候选（`gateway-models.ts:247`、`worktrees.ts:51`、`session-rewind.ts:383`）中，循环进入尾步直接强制切换 `tool_choice=submit_verdict` 而未注入尾步收敛提示，导致模型偶发吐出字面 `"placeholder"` 作为 `falsification_summary` / `remediation_suggestion`，其中 2 条甚至以 `verification_status="PASSED"` 静默通过；同时核查发现 `single_shot` 模式在业务验真之前即写入缓存，同样存在占位或失实结论污染缓存的风险。

上述现象与 Phase 0 实测结论高度一致：YASA 在非 Web 框架纯库或百文件级单块目录上易因缺少框架入口或超时而依赖 Channel B + 反向追踪，因此采用**“工程底线硬、启发式先松后调”**策略补齐候选排序与收敛守卫。

## What Changes

1. **Channel B 轻量精准降噪、软风险子分级与分层攻击面多样性排序（`deterministic-sink-fallback`）**：
   - 仅对 HTTP/SSRF 类 3+ 段实例方法规则（不波及 `pathlib.Path.*` 与 `urllib.request.urlopen`）施加极简非 HTTP 字典/映射接收者黑名单降噪（如 `handlers`/`headers`/`params`/`kwargs`/`config`/`env`/`cache`/`mapping`），**不加白名单硬杀**，宁可放行给 `PRE_FILTER` 也绝不漏杀非常规变量名的真 SSRF。
   - 修复 `_py_call_has_non_constant_arg` 死代码，引入 4 档**软风险子分级**（不丢弃低优项，仅按风险排序：Tier 0 `shell=True`/Shell 解释器/动态命令串/`eval` > Tier 1 SSRF/写文件（含 `Path.open("w")` 与 `fs.promises.writeFile`）> Tier 2 读文件 > Tier 3 非常量参数的无 Shell 常量可执行文件列表调用）。
   - 引入纯静态 0-Token **分词化攻击面热度排序**（先判低优脚本/测试为 `surface_rank=2`，再按跨平台路径分词与线性静态入站特征判高攻击面 `surface_rank=0`）与**分层两阶段单文件多样性配额**（生产池 `surface_rank < 2` 独立完成 Pass 1 每文件 `<= 2` + Pass 2 余量回填，仅在仍有空余时进入低优池），同时透传 `max_remaining_scan_bytes` 闭合 2 MiB 读取前硬预算。
2. **有界循环尾步 Persona 无关收敛提示与角色交替防护（`bounded-agent-runtime`）**：
   - 升级 `AGENT_LOOP_VERSION = "loop_v3"`，新增 `AgentLoopConfig.final_step_prompt_hint`（默认文案严格 Persona 无关，绝不污染 `FastCodeLocator` 与 `BoundedEvolutionAgent`）。
   - 使用显式布尔位 `last_step_was_verifier_repair` 追踪工具型与文本型两类修复反馈；尾步（`max_steps > 1` 且非修复轮）仅在 `messages[-1]["role"] != "user"` 时追加 `role="user"`，否则浅拷贝合并至末尾 `user` 消息正文，杜绝 `user -> user` 连续消息触发 HTTP 400。
3. **审计 Critic 默认步数扩容、轻量防占位符守卫与双模式缓存时序闭合（`falsification-audit-pipeline`）**：
   - 将 `Settings.critic_max_steps` 与 `BoundedCriticAgent.max_steps` 默认值由 `5` 调整为 `8`（保持 CLI/环境变量/YAML 显式覆盖与 `>= 1` 校验不变；同步说明 `eval`/`evolve` 继承 `critic_max_steps` 并更新 `cli.py` 帮助与 `README.md`）。
   - 升级 `VERIFIER_VERSION = "verifier_v2"` 与 `_AGENT_PROMPT_VERSION = "agent_prompt_v3"`，在 `verifier.py` 实现轻量两级防占位检查 `check_verdict_substance(falsification_summary, remediation_suggestion, *, status)`：**只硬拦明显字面占位符/纯标点/极短敷衍（`< 4` 有效字母数字或 CJK 字符），不设刚性 15 字门槛**，且 `FALSE_POSITIVE` 的修复栏允许 `"N/A"`/`"None"`/`"无"` 绝不误杀正常短结论与 SQL `"placeholders (?)"`。
   - **分离 `hallucination_rejected` 语义**：仅源码引用失败置 `hallucination_rejected=True`，纯 `STUB_SUMMARY_REJECTED` 修复通过不剥夺 `--emit-advisories` / `package-disclosure` 资格，并给出专属修复提示。
   - **闭合 `single_shot` 与 `agent` 双模式验真后写缓存**：`single_shot` Critic（保留 `PRE_FILTER` 独立语义）同样执行引用 + 防占位检查，且仅在业务验真通过后延迟持久化缓存并在缓存命中时复验。
4. **严格向后兼容（零 Schema 破坏）**：
   - 全部 6 份既有冻结 JSON Schema（`audit_report_v1.0/1.1/1.2`、`eval_report_v1.0/1.1`、`evolution_report_v1.0`）保持字节 SHA-256 零变动并在测试中全量固定 6 份哈希。

## Capabilities

### New Capabilities
（无新建独立能力目录，全部增量演进归属既有主规格。）

### Modified Capabilities
- `deterministic-sink-fallback`: 增补 HTTP 类多段实例方法极简黑名单降噪（保留 `pathlib.Path.*` 与非常规 HTTP 变量）、4 档软风险子分级、跨平台分词化攻击面热度排序、生产/低优分层两阶段单文件多样性配额及读取前 2 MiB 硬预算透传。
- `bounded-agent-runtime`: 升级 `AGENT_LOOP_VERSION = "loop_v3"`，新增 Persona 无关 `final_step_prompt_hint` 尾步收敛提示，通过显式修复状态位与防双 `user` 合并逻辑闭合消息交替协议。
- `falsification-audit-pipeline`: 将默认 `critic_max_steps` 从 `5` 提升至 `8`，在 `agent` 与 `single_shot` 双模式统一接入轻量防占位符守卫（`STUB_SUMMARY_REJECTED`、`verifier_v2` / `agent_prompt_v3`）、验真后写缓存与 `hallucination_rejected` 独立语义隔离。

## Out of Scope

- **不改变防御性静态分析红线**：严禁生成漏洞利用载荷、PoC 攻击脚本、动态执行目标代码或自动向 GitHub/上游仓库提交 Issue/PR。
- **不修改 6 份已冻结的报告 JSON Schema**：不新增 `AuditReport 1.3` 或 `EvalReport 1.2`，全部字段与枚举保持 100% 兼容。
- **不做过硬的白名单过滤或刚性字数门槛**：启发式降噪与防占位采用“先松后调、软排序不丢弃”原则，避免误杀合法短结论或真实漏洞。
- **不引入新的重型外部依赖、云端直连或修改 YASA 二进制**：保持纯 Python 0-Token 确定性内核与标准 OpenAI-Compatible HTTP 协议。

## Impact

- **受影响源码**：
  - `src/yasa_agent/runner/sink_fallback.py`（HTTP 字典接收者黑名单、4 档软风险分级、分词攻击面打分、分层多样性配额、2 MiB 预算透传）
  - `src/yasa_agent/agent/types.py`、`src/yasa_agent/agent/loop.py`（`loop_v3`、Persona 无关 `final_step_prompt_hint`、显式修复位与防双 `user` 合并）
  - `src/yasa_agent/config.py`、`src/yasa_agent/cli.py`、`README.md`（默认 `critic_max_steps = 8` 及帮助/文档同步）
  - `src/yasa_agent/gateway/client.py`（`call_structured` 支持延迟缓存写入选项以闭合 `single_shot` 验真后写缓存）
  - `src/yasa_agent/pipeline/verifier.py`、`src/yasa_agent/pipeline/agent_critic.py`、`src/yasa_agent/pipeline/state_machine.py`（`verifier_v2`、`agent_prompt_v3`、轻量防占位校验、双模式验真后写缓存与 `hallucination_rejected` 语义分离）
- **受影响测试**：`tests/test_sink_fallback.py`、`tests/test_bounded_agent_loop.py`（含 `:89` `loop_v3`）、`tests/test_change6_e2e_offline.py`（含 `:111` `loop_v3` + 补齐全部 6 份冻结 Schema SHA-256 断言）、`tests/test_agent_critic.py`、`tests/test_audit_pipeline.py`、`tests/test_models_config.py`、`tests/test_eval_config.py`、`tests/test_fast_locator.py`、`tests/test_rsi_agent_patcher.py`。
- **兼容性**：6 份冻结 Schema 0 变动；`eval`/`evolve` 默认 `sink_fallback_mode="off"` 与 `enable_fast_locator=False` 不变（继承 `critic_max_steps=8`，对比历史基线时可通过显式配置锁定步数并记录配置指纹）。
