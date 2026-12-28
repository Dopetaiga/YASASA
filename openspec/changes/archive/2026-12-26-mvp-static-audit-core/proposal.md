# Proposal

## Why

Phase 0 在 WSL2（Ubuntu 24.04）下对蚂蚁开源静态分析引擎 `YASA-Engine` 的 Python 能力进行了实测验证：其多文件污点追踪底座和 AI/Web 框架入口（Flask、FastAPI、Django、Tornado、Gradio、MCP、`@tool`）表现扎实，但裸跑真实开源 Python 仓库暴露出四个直接阻碍实战落地的问题：
1. 默认 Python 规则几乎为空（仅内置 `os.system` 1 个 Sink 与 2 个 Source），必须依赖可版本化、可扩展的规则资产库驱动扫描；
2. 裸跑真实仓库极易因 `tests/` 入口点膨胀（单仓可达 400~500+ 入口）或特定入口点符号解释失控（实测 `fastapi/full-stack-fastapi-template` 曾飙升至 11GB 内存并卡死）导致任务失败，且 `uast4py` 单文件解析失败会造成静默漏报；
3. 同一路由常被框架入口与 `fullCallGraphMade` 重复上报，原始 SARIF 缺乏语义级误报过滤与修复指导，对非安全专家用户复核门槛过高；
4. 直接把全仓源码喂给大模型既昂贵又易产生行号/符号幻觉，且耦合单一模型或黑盒框架不利于成本控制、公开复验与后续离线受控进化（Change 2）。

因此，本 Change 优先构建 `YASA-Agent` 的 **不可变核心审计管道（MVP）**，先把“单仓确定性扫描 -> 最小 AST 切片 -> 逆向反证降误报 -> 确定性证据验真 -> 自包含 CLI 报告”跑成稳定、低成本、可独立复现的第一版可演示原型，同时把规则与研判模板隔离为独立的版本化可变资产层，为下一阶段 `controlled-rsi-eval-loop` 奠定清晰边界。

## What Changes

- 引入独立的 **版本化可变资产层（Mutable Artifacts）** 初始目录结构，沉淀面向 Python 3 类 MVP 污点漏洞（CWE-78 命令注入、CWE-22 路径遍历、CWE-918 SSRF）的初始 YASA 规则配置（`rules/`）与逆向反证研判模板（`playbooks/`）。
- 引入 **确定性 YASA Python 执行适配层**，在 WSL2/Linux 下安全调用预编译 `yasa` 与 `uast4py`，提供目录范围裁剪（默认排除测试目录）、引擎内部内存参数（`YASA_EP_MEM_LIMIT_DELTA_MB`）与进程组超时控制，使用物理隔离临时副本及独立可写临时 `cwd`。归一化并去重 SARIF 告警，披露解析失败文件。
- 引入 **Python AST 上下文切片器**，提供带原始行号与控制流守卫的最小可读代码片段，单条上限 12,000 字符，不保证裁剪结果可作为完整模块独立解析。
- 引入 **标准 OpenAI-Compatible 分层模型网关**，支持快/强模型分层路由、失败重试与降级、基于确定性哈希键的磁盘幂等缓存，以及单任务 Token/调用步数硬熔断与成本账单统计（本地可对接 Magpie 等兼容网关，对外保持协议解耦）。
- 引入 **手写确定性状态机编排内核与逆向反证 Critic**，默认采用“先证伪（Falsification-first）”策略排查 Sanitizer、不可达分支与前置条件，拦截无源码依据的幻觉引用并辅以 2 分钟人工核对清单，结论仍需人工复核。
- 引入 **CLI 入口与自包含报告生成器**，输出版本化 JSON、Markdown 与静态 HTML 审计报告，包含完整污点证据链、面向非安全专家的“2 分钟是非核对清单”、最小修复建议、扫描健康度指标与 Token 成本明细。

## Out of Scope

本 Change 严格限定为面向授权开源代码审计与协同披露（Coordinated Disclosure）的防御性静态分析系统，以下内容明确不在范围内：
- 自动化漏洞利用代码（Exploit / Payload）生成、在线目标探测或攻击行为、二进制逆向分析；
- 为第三方被测仓库自动配置运行环境或生成/执行单元测试；
- 离线 CVE 对基准测试、自动化失败归因与受控 RSI 规则自进化闭环（归属后续 Change 2 `controlled-rsi-eval-loop`）；
- Agent 自身核心代码的自修改（Level 3 RSI）；
- Web 前端 UI、Windows 原生运行时适配、以及除 Python 之外的其他目标语言支持。

## Capabilities

### New Capabilities

- `yasa-python-runner`: 在 Linux/WSL2 环境中受控执行 YASA Python 污点扫描、解析并去重 SARIF 告警、记录引擎内存参数、处理进程组超时并披露解析失败与扫描健康度诊断信息。
- `ast-context-slicer`: 基于 Python `ast` 模块与污点路径跳点展示带原始行号与控制流守卫的最小可读代码片段，披露省略范围和字符预算。
- `tiered-model-gateway`: 面向标准 OpenAI-Compatible HTTP API 的分层模型调用网关，提供分层路由、结构化 JSON 输出解析、磁盘幂等缓存与硬预算熔断。
- `falsification-audit-pipeline`: 不可变确定性状态机编排、基于先证伪原则的误报研判 Critic、确定性源码证据验真以及 2 分钟人工核对清单生成。
- `audit-cli-reporting`: 提供 `yasa-agent` 命令行接口与自包含 Markdown / 静态 HTML 审计报告渲染，整合高置信候选、污点路径、扫描覆盖告警与成本账单。

### Modified Capabilities

（无——本项目当前为绿色田野初始化阶段，尚无既有主规格变更。）

## Impact

- **代码与目录**：在当前 Linux/WSL2 原生文件系统 Git 工作树根目录新建 Python 3.12 (`uv`) 工程骨架，核心代码划分 `src/yasa_agent/`（不可变内核）与 `artifacts/rules/`、`artifacts/playbooks/`（可变资产层）。
- **外部工具依赖**：强依赖 Linux 版预编译 `yasa` 与 `uast4py` 二进制（默认路径 `~/.yasa-agent/tools/linux-x86-64/yasa/`），不依赖 Node 编译环境。
- **外部 API 依赖**：仅依赖标准 OpenAI-Compatible HTTP 接口（通过环境变量/配置文件指定 `base_url`、按需提供的 `api_key` 与分层模型名），无特定网关厂商绑定。
- **数据契约**：`NormalizedFinding`、`ContextSlice`、`AuditVerdict`、`ScanDiagnostics`、`RunTelemetry` 与 `RuleManifest` 由唯一对外版本化根对象 `AuditReport` 汇总，供 Change 2 消费。开发期使用 `schema_version: "1.0-draft"`，Change 1 离线确定性回归与本地 WSL2 真实 YASA 集成验收均通过后，归档前冻结为 `"1.0"`。在线 API / Magpie 实验可选。
