# Proposal

## Why

在 Change 1–4 的真实开源仓实测（`yasa 0.2.30-inner-dev` + Magpie 对本地 `AgentHerd` 与 `dulwich/dulwich` 分片审计）及代码审查中，系统暴露出四项核心架构缺口：
1. **单通道扫描盲区与 JS/TS 反向取证缺陷**：`AgentHerd` 最关键的 6 个业务分片（`packages/host`、`packages/channel-feishu`、`packages/herder`、`apps/desktop` 等）在分片限额下超时于 `makeFullCallGraph`，而 `dulwich` 作为纯 Python 库因缺少 Web 框架装饰器导致 YASA 0 告警；同时现存 `tools/code_tools.py` 的 `find_references`/`list_repo_files` 仍硬编码 `pattern="*.py"`，阻碍 JS/TS 反向追查。
2. **多轮 Agent 循环与进化侧未统一**：当前多轮标准 OpenAI `tools` 协议循环与 `agent_critic.py` 强耦合，进化侧（`rsi/patcher.py`）仍停留在固定 `args: [0]` 模板拼接且 `rsi/attribution.py` 仅支持 Python；直接让模型全文覆写规则/模板又会在默认 `max_output_tokens=2048` 下极易截断。
3. **脱敏边界分散与 Fail-Closed 不等价**：脱敏正则与凭据提取分散在 `gateway/redaction.py`、`report/_sanitize.py`、`eval/reporting.py`、`runner/executor.py` 与 `cli.py` 五处，且脱敏异常在网关层未被视为终止性错误。
4. **分片结构化范围与配置分流耦合**：`RunResult` 尚未携带结构化超时分片列表，且 `eval/config.py` 将所有非 `audit` 实验字段统一按 `int()` 解析，需在新增字符串型实验配置前解耦。

本变更将系统升级为**统一不可变 `BoundedAgentLoop` + 双通道候选发现 + 最小结构化补丁的进化侧有界 Agent + 统一 `security/` 脱敏层**，为 Change 6 真实开源 CVE 基准与公开消融实验打下对称、可复现的工程底座。

## What Changes

- **收敛统一权威脱敏层（`src/yasa_agent/security/redaction.py`，`REDACTION_POLICY_VERSION = "redaction_v3"`）**：合并现有三处最强正则并集（含带空格引号认证赋值与 `sk-[A-Za-z0-9_-]{5,}`），统一凭据提取入口，所有已配置端点凭据与默认 `extra_secrets` **保持不分长度全域严格脱敏**（绝不因短长度放宽保密契约）；保留报告与评测各自类型化导出适配器，并将 `RedactionError` 升级为终止性错误（禁止跨端点继续路由或落盘）。
- **抽取统一不可变 `BoundedAgentLoop` 运行时（`src/yasa_agent/agent/`，`AGENT_LOOP_VERSION = "loop_v1"`）**：定义独立于冻结 `ToolTraceStep` 的通用内部 `AgentTraceStep`，统一封装多轮标准 OpenAI `tools`/`tool_calls` 调度、单轮 `<=3` 调用与禁混用终止工具协议校验、重复调用抑制、尾步强制终止工具收敛（兼容 JSON 文本回退与非尾步 `INVALID_SCHEMA` 纠错）、同信任域端点锁定、原子 `BudgetTracker` 控制与确定性 `verifier_hook`（至多 1 次结构化修复重审）。`BoundedCriticAgent` 迁移至该内核并显式映射至冻结 `ToolTraceStep`。
- **修复 JS/TS 只读工具并新增 Channel B 0-Token 确定性 Sink 兜底扫描器（`src/yasa_agent/runner/sink_fallback.py`）**：
  - 修复 `tools/code_tools.py` 中 `find_references`/`list_repo_files` 默认 `pattern="*"` 与 `_SYMBOL_RE` 支持 `$`；
  - `RunResult` 新增内存字段 `timed_out_shards: tuple[SourceShard, ...]`，精确映射超时分片（含 `<root>` 与子目录边界）；
  - Channel B 严格通过 `StagingFileSandbox` 读取 `model_accessible_files`，支持文件级 `import`/`require` 别名还原、有限深度常量容器与模板插值判定、正则 `/.../.exec()` 与 `dict.get()` 降噪，输出 `NormalizedFinding(checker_id="deterministic_sink_fallback")` 供同一 `BoundedCriticAgent` 反向追查与 `EvidenceVerifier` 硬验真；
  - `Settings.sink_fallback_mode` 默认 `"timeout_only"`（仅超时分片/全量超时自动补盲，保留既有 0 告警零 LLM 短路契约），另支持 `"auto"`（超时 + 0 告警补盲）、`"always"`、`"off"`；`eval/baselines.py` 默认固定 `"off"` 保护四基线与 RSI 门禁纯净性。
- **进化侧升级为 Train-Only 有界 Agent（`src/yasa_agent/rsi/agent_patcher.py`）**：
  - 构建物理隔离 Holdout 的 `TrainOnlyEvolutionSandbox`（从锁定 manifest 复核可信来源与 Train/Holdout 源重叠检查、首次导出即按 `model_accessible_files` + `via_symlink` 过滤、不透明目录名 + `dir_fd`/`O_NOFOLLOW` + `ExitStack` 异常安全清理）；
  - 终止工具 `submit_patch_proposal` 采用**最小结构化操作补丁**（`add_sink` / `add_sanitizer` / `update_sink_args` / `append_guidance` / `replace_section`），由不可变内核合成 `new_content` 与 `unified_diff`（杜绝 2,048 Token 截断与误删既有规则/红线）；
  - 升级 `rsi/attribution.py` 解除 Python-only 硬编码以支持 JS/TS 归因；`rsi/engine.py` 引入内部 `ProposalOutcome` 明确区分普通未收敛回退与禁止回退的终止条件（预算熔断、`HoldoutLeakageError`、`RedactionError`、`REJECTED_PRECHECK`）。
- **配置分流解耦与 CLI 扩展（零 Schema 破坏）**：`eval/config.py` 拆分为整数/字符串实验字段集合；`audit` 新增 `--sink-fallback` 与 `--max-fallback-candidates`，`evolve` 新增 `--proposer-mode` 与 `--evolve-agent-max-steps`；保持 `AuditReport 1.0/1.1`、`EvalReport 1.0`、`EvolutionRunReport 1.0` 冻结 Schema 字节级不变。

## Out of Scope

本变更严格坚守防御性静态分析与不可变内核红线，明确排除以下范围：
- **严禁利用载荷与动态攻击**：不生成 Exploit / PoC 攻击载荷、不执行目标仓库代码、不发起真实目标探测或自动化单元测试生成。
- **严禁 Level 3 自修改内核**：`BoundedEvolutionAgent` 仅拥有对 `artifacts/rules/*.json` 与 `artifacts/playbooks/*.md` 的单文件结构化补丁“提议权”，绝不允许修改 `src/yasa_agent/` 不可变内核代码或绕过 `rsi/gatekeeper.py` 门禁。
- **严禁引入外部解析器或黑盒 Agent 框架**：不引入 Node.js / `tree-sitter` / LangGraph / CrewAI，不以 ACP 订阅代理替代标准 OpenAI-Compatible HTTP 协议。
- **严禁自动向外部开源社区提交 Issue/PR**：所有披露草稿与上游线索仍需人工审核后手动提交。
- **不在此变更中大规模扩建真实历史 CVE 数据集**：12–20 对真实开源 CVE 成对基准建设与公开消融实验归属 Change 6；本变更保持既有 `benchmarks/offline_mvp_pairs/` 与全部冻结 Schema 不变。

## Capabilities

### New Capabilities
- `bounded-agent-runtime`: 不可变、零特权的通用有界多轮工具调用运行时（`BoundedAgentLoop` + 内部 `AgentTraceStep`），统一协议校验、步数与预算熔断、Fail-Closed 脱敏、确定性 Verifier 修复钩子与脱敏元数据 Trace，供审计侧与进化侧复用。
- `deterministic-sink-fallback`: 基于 `model_accessible_files` 的 0-Token Python/JS&TS 确定性高危 Sink 兜底发现通道（Channel B），按结构化分片结果与策略模式（`timeout_only`/`auto`/`always`/`off`）生成有界候选供反向取证。

### Modified Capabilities
- `falsification-audit-pipeline`: 接入 Channel B 双通道发现、结构化超时分片补盲与反向追查提示上下文，`BoundedCriticAgent` 切换为基于 `BoundedAgentLoop` 驱动，保持 `EvidenceVerifier` 零豁免硬验真与既有 0 告警默认短路契约。
- `controlled-artifact-evolution`: 补丁提议升级为基于 `BoundedAgentLoop` 的 Train-Only 有界进化 Agent（物理隔离 Holdout、来源授权闭环、最小结构化操作补丁与多语言归因），明确 `ProposalOutcome` 禁止回退边界，保持确定性模板回退与不可变门禁提交语义。
- `tiered-model-gateway`: 统一脱敏层收敛至 `src/yasa_agent/security/`（`redaction_v3`），整合全仓最强脱敏正则并集、不分长度全域保护已配置凭据，并将 `RedactionError` 确立为终止性错误。
- `audit-cli-reporting`: 扩展 `audit`（`--sink-fallback`、`--max-fallback-candidates`）与 `evolve`（`--proposer-mode`、`--evolve-agent-max-steps`）CLI 参数，修正 `doctor --config` 混合字段拆分，保持现有冻结 Schema 字节级零破坏兼容。

## Impact

- **新增不可变核心模块**：`src/yasa_agent/security/{__init__,redaction}.py`、`src/yasa_agent/agent/{__init__,types,loop}.py`、`src/yasa_agent/runner/sink_fallback.py`、`src/yasa_agent/rsi/agent_patcher.py`。
- **更新核心模块**：`src/yasa_agent/config.py`、`src/yasa_agent/eval/{config,baselines,reporting}.py`、`src/yasa_agent/gateway/{client,redaction}.py`、`src/yasa_agent/tools/{sandbox,code_tools}.py`、`src/yasa_agent/runner/{executor,sharding,normalizer}.py`、`src/yasa_agent/pipeline/{state_machine,agent_critic}.py`、`src/yasa_agent/rsi/{attribution,patcher,engine}.py`、`src/yasa_agent/report/{_sanitize,_advisory}.py`、`src/yasa_agent/cli.py`。
- **冻结资产零破坏**：`artifacts/schemas/audit_report_v1.0.schema.json`、`audit_report_v1.1.schema.json`、`eval_report_v1.0.schema.json`、`evolution_report_v1.0.schema.json` 与 `benchmarks/offline_mvp_pairs/` 保持字节级不变。
- **依赖与运行环境**：零新增外部依赖，继续纯 Python 3.12 + `uv` + Linux/WSL2 基线。
