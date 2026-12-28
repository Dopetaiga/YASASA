# Proposal

## Why

Change 1 与 Change 2 已建成隔离、可复验、防幻觉的静态审计与离线进化底座，但在 WSL2 真实 `yasa 0.2.30-inner-dev` + 推理模型（`gpt-6-luna` / `gpt-6.2-sol`）的首场真机实验及权限隔离深度评审中，暴露出 5 类直接制约开源仓实战安全与社区提 Issue 质量的瓶颈：
1. **Critic 缺乏只读代码取证能力**：面对跨文件自定义 Sink 封装（如 `from custom_runtime import shell_exec_tool`）、模块级白名单常量或应用级鉴权中间件时，模型被锁死在单次静态切片中无法按需查实，只能保守误拒。
2. **文件访问、模型出站、子进程环境与持久化权限尚未严格分离**：现有 `StagingView.file_manifest` 会复制目标仓内 `.env`/私钥/凭据 YAML 等普通文件且解引用仓内符号链接；`yasa` 子进程继承完整宿主机环境变量；`eval --offline` 的 `single_pass_llm` 分支存在真实外发旁路；非法 `output_dir` 在 `CONFIG_ERROR` 路径仍会落盘诊断报告。
3. **全局 `rule_bundle_hash` 导致缓存雪崩与门禁抖动**：修改单条规则使全部无关样本的缓存失效，且缓存身份未绑定端点、工具策略与脱敏策略版本。
4. **预算预留熔断规则与推理模型冲突且缺少受控推理深度配置**：带隐式 thinking tokens 的推理模型在远未触及总预算时因单次实报大于粗略预留即被整场熔断；同时 `Endpoint` 缺少强类型 `reasoning_effort` 白名单控制初筛开销。
5. **缺少面向开源社区的防御性披露草稿输出**：尚无默认关闭、仅针对验真通过且无历史幻觉拒绝的 `HIGH_CONFIDENCE` 告警生成的脱敏防御性 Security Advisory / Issue 草稿。

现在优先在**严格权限隔离与零泄漏护栏**前提下，将审计侧升级为基于标准 OpenAI `tools` 协议的 **有界只读取证 Agent（Bounded Investigative Agent）** 并一次性堵死上述现存泄漏旁路与工程短板。

## What Changes

- **建立分层权限隔离与只读代码取证工具集（`readonly-code-tools`）**：
  - 将 `StagingView.file_manifest`（引擎扫描清单）与 `model_accessible_files`（模型可访问白名单）严格分离：模型默认仅允许访问受控 `.py` 普通文件，拒绝隐藏路径、敏感文件名（`.env`/私钥/凭据文件）、任何符号链接来源及超限文件；切片器、只读工具与验真反馈统一执行同一授权策略；
  - 在固定根目录 `dir_fd` + 逐组件 `O_NOFOLLOW` + `fstat` + 有界读取下提供 4 项纯 Python 只读工具（`read_file_lines`、`read_symbol_definition`、`find_references`、`list_repo_files`）与终止工具 `submit_verdict`，施加强标识符校验、单文件/累计扫描字节、AST 深度、执行时间与输出字符硬上限；
  - 将 `yasa` 子进程环境变量收紧为最小白名单，彻底隔离宿主机模型凭据。
- **升级网关支持标准 OpenAI Tool Calling、统一出站脱敏与安全增量缓存（`tiered-model-gateway`）**：
  - 新增 `call_with_tools(...)` 支持标准 OpenAI `tools`/`tool_calls`/`role: "tool"` 多轮往返，协议适配交给外部兼容网关（如 Magpie）；多轮工具会话默认禁止跨信任域 Fallback；
  - `Endpoint` 仅新增强类型非敏感标量参数白名单 `reasoning_effort`（拒绝任意 `extra_body` 字典）；
  - 建立统一出站与持久化脱敏边界（覆盖初始切片、跳点、工具参数、观察、历史消息、SQLite、日志、报告与草稿，脱敏失败即熔断），并在网关传输层硬锁 `offline` 零出站；对非环回外部端点源码传输提供显式授权开关；
  - 缓存键纳入脱敏端点标识、告警级 `finding_rule_hash`（无法唯一映射时安全回退整包指纹）、工具/访问/脱敏/验真策略版本，命中后重新执行授权、脱敏与验真校验。
- **升级审计状态机 Critic 为有界取证 Agent（`falsification-audit-pipeline`）**：
  - 支持 `audit_mode: Literal["single_shot", "agent"]`（默认 `agent`，保留 `single_shot` 对照）；
  - 所有模型决策轮（含格式修复与验真重审）共享 `critic_max_steps`（默认 5）硬上限；`investigation_trace` 仅记录受控元数据（文件路径、行号、命中数、状态码），严禁截存源码正文；
  - 统一由 `EvidenceVerifier` 在 `model_accessible_files` 授权范围内对所有源码引用执行 0-Token 硬验真。
- **扩展报告契约、严格输出边界与可选社区披露草稿（`audit-cli-reporting`）**：
  - **BREAKING（版本分离与演进）**：保留历史 `AuditReport 1.0` 读取兼容与 `audit_report_v1.0.schema.json` 不变（绝不把旧 1.0 报告误标为 `agent`）；新报告开发期使用 `"1.1-draft"`，双必过门禁通过后冻结为 `"1.1"` 并导出 `artifacts/schemas/audit_report_v1.1.schema.json`；
  - 在任何报告（含诊断报告）写入前拦截目标仓内或越界非法输出目录；
  - 新增默认关闭的 `--emit-advisories` 选项，仅为 `HIGH_CONFIDENCE` + `verification_status="PASSED"` + `hallucination_rejected=False` 的条目经严格安全文件名与固定 `dir_fd` 原子写出脱敏防御性 `<output_dir>/advisories/<finding_id>.md` 草稿，禁止自动提交；
  - `yasa-agent doctor --config` 精确拆分 4 个已知实验预算字段（保持 `extra="forbid"`），补齐错误脱敏、本地失败阻断网络探测与 CLI 端点覆盖。
- **统一预算裁决、修复离线旁路与冻结版本兼容（`cve-pair-benchmark`）**：
  - 统一由 `BudgetTracker` 原子裁决预算（移除 `RunBudgetLedger` 动态替换方法）：单次实报超预留时足额记账并记警示，仅累计触及总预算上限时熔断；工具 Token 估算覆盖完整消息与 `tools` Schema；
  - 修复 `eval --offline` 下 `single_pass_llm` 外发旁路，并对 `single_pass_llm` 接入本地确定性证据校验（禁止直接生成披露草稿）；
  - 打分器 `eval/scorer.py` 接受冻结版本集合 `{"1.0", "1.1"}`，继续拒绝任何 `*-draft`；开发期评测使用严格冻结兼容投影，6.4 冻结为 `1.1` 后重跑完整评测回归。

### Out of Scope（严格防御性边界）

- **不做**任何攻击载荷（Exploit / Payload）生成、PoC 自动化利用脚本、动态目标探测、自动提交外部社区 Issue 或单元测试生成。
- **不做**脱离 YASA 锚点的全仓盲搜自由 ReAct，不赋予 Agent 任何写文件、执行命令、动态导入代码或联网工具。
- **暂不改造**进化侧（RSI）补丁提议器为 Agent（留待 Change 5），不修改既有 `benchmarks/offline_mvp_pairs/` 基准内容。
- **暂不新增** Web UI，不绑定 Magpie 私有协议扩展。

## Capabilities

### New Capabilities
- `readonly-code-tools`: 建立扫描清单与模型访问白名单分离的只读代码取证沙箱（默认仅受控 `.py`、固定 `dir_fd` + `O_NOFOLLOW` + 资源硬上限），提供 4 项纯 Python 取证工具与 `submit_verdict` 的标准 OpenAI `tools` Schema 及重复调用抑制。

### Modified Capabilities
- `tiered-model-gateway`: 新增标准 OpenAI `tools`/`tool_calls` 多轮调用、强类型 `reasoning_effort` 白名单、传输层 `offline` 零出站硬锁、多轮跨信任域 Fallback 禁止、统一出站/持久化脱敏边界及绑定策略与端点身份的增量缓存。
- `falsification-audit-pipeline`: 将 `CRITIC` 升级为 `agent | single_shot` 双模式有界取证循环，所有决策轮共享 `critic_max_steps`，`investigation_trace` 仅存元数据，`yasa` 子进程最小环境变量隔离，验真器与切片器共用同一授权白名单。
- `audit-cli-reporting`: 分离历史 `1.0` 读取与 `1.1-draft` -> `1.1` 写出契约，修复非法输出目录诊断报告写入旁路，新增默认关闭的严格条件社区防御性披露草稿导出，完善 `doctor` 混合配置拆分与 CLI 端点覆盖。
- `cve-pair-benchmark`: 修复 `single_pass_llm` 离线外发旁路并接入本地确定性验真，统一 `BudgetTracker` 推理模型友好熔断口径与完整工具 Token 估算，使打分器支持冻结版本 `{"1.0", "1.1"}` 并保持拒绝 `*-draft`。

## Impact

- **核心不可变代码**：`src/yasa_agent/config.py`、`src/yasa_agent/models/contracts.py`、`src/yasa_agent/runner/staging.py`、`src/yasa_agent/runner/executor.py`、`src/yasa_agent/slicer/ast_slicer.py`、`src/yasa_agent/tools/`（新增只读工具沙箱）、`src/yasa_agent/gateway/`、`src/yasa_agent/pipeline/`、`src/yasa_agent/report/`、`src/yasa_agent/eval/scorer.py`、`src/yasa_agent/eval/baselines.py`、`src/yasa_agent/cli.py`。
- **可变资产与契约**：更新实际加载的 `artifacts/playbooks/critic_v1.md`（不新建错误路径 `critic.md`）；保留 `artifacts/schemas/audit_report_v1.0.schema.json` 不变，6.4 冻结后新增 `artifacts/schemas/audit_report_v1.1.schema.json`。
- **验收与安全哨兵**：必过离线回归（含全链路敏感内容哨兵测试）、独立完整夹具的 WSL2 真实 `yasa 0.2.30-inner-dev` 集成门禁、可选本机 Magpie 消融实测、以及 6.4 冻结 `1.1` 后的完整回归复测。
