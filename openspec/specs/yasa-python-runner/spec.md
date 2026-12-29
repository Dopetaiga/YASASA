# yasa-python-runner Specification

## Purpose

在 Linux/WSL2 环境中受控执行 YASA Python 静态污点分析，隔离工作目录并记录资源配置与超时风险，并将原始 SARIF 报告归一化、去重及附带解析健康度诊断信息，供下游切片与研判流水线消费。

## Requirements

### Requirement: 扫描范围裁剪与安全隔离
系统 MUST 在调用 YASA 前对目标仓库执行确定性范围裁剪，默认排除测试、文档、虚拟环境、前端依赖与构建产物目录（如 `tests/`、`test/`、`docs/`、`.venv/`、`__pycache__/`、`node_modules/`、`dist/`、`build/`、`.next/`、`coverage/`、`.git/`），可显式覆盖普通排除项。系统 MUST 仅使用目标外的物理隔离临时副本，始终排除 `.git/`、`.yasa-cache/` 与报告输出，拒绝在目标内写入缓存或报告。复制、回映与后续读取按解析后的路径组件校验边界与清单，不在副本中保留软链接或硬链接。

#### Scenario: 默认排除测试目录避免入口点膨胀
- **WHEN** 用户对包含 `src/`、`tests/`、`node_modules/` 与 `dist/` 的仓库启动默认扫描
- **THEN** 系统 MUST 仅将非排除目录下的源码纳入 YASA 扫描范围，并在扫描元数据中记录被排除的目录列表

#### Scenario: 显式覆盖扫描范围
- **WHEN** 用户通过配置显式指定包含特定子目录或覆盖默认排除模式
- **THEN** 系统 MUST 按用户指定的路径集合执行扫描且不修改目标仓库中的任何原始文件

#### Scenario: 链接越界或无法安全解析
- **WHEN** 目标含指向仓外的符号链接、断链或循环链接
- **THEN** 系统 MUST 跳过并将相对路径及原因记录到 `skipped_symlinks`，不得读取仓外内容。仓内链接仅允许复制范围内的实际内容

#### Scenario: 扫描成功、失败或超时后的文件完整性
- **WHEN** 对同一目标分别模拟三种退出路径
- **THEN** 系统 MUST 保持原仓文件清单与内容指纹不变，目标及调用者目录均无新增 `logs/`，清理失败须写入 `warnings`

### Requirement: 受控执行 YASA 与资源护栏
系统 MUST 支持按语言配置执行 YASA（`python` 使用 `--language python --checkerIds taint_flow_python_input --uastSDKPath <uast4py>`；`javascript` / `typescript` 使用 `--language javascript --checkerIds taint_flow_js_input` 且不要求 `uast4py`）。系统 MUST 为每次 `yasa` 子进程调用（含 `doctor` 探测与 `audit`）指定独立可写临时 `cwd`，与调用者目录、目标和 staging 分开；使用独立进程组并在 Linux 下绑定 `PR_SET_PDEATHSIG(SIGKILL)` 防止父进程异常中止后残留孤儿引擎进程，持续排空标准输出和错误流，流式提取诊断，仅保留脱敏有界 `log_excerpt`。正式扫描不传 `--dumpEntrypoint`。

#### Scenario: 记录引擎配置和实际结果
- **WHEN** 工具可执行且扫描正常退出（Python 或 JS/TS）
- **THEN** 系统 MUST 注入引擎内部参数 `YASA_EP_MEM_LIMIT_DELTA_MB`（默认 512），记录 `mem_limit_env_mb`、`timeout_seconds`（默认 120）、实际版本与退出码，校验本次产物。不得声称该参数强制限制 OS 进程内存

#### Scenario: JS/TS 模式零 uast4py 依赖执行
- **WHEN** 目标为 JS/TS 项目且 `language="javascript"`（或 `auto` 自动识别为 JS/TS），即使未配置或缺少 `uast4py`
- **THEN** 执行器 MUST 调用 `yasa --language javascript --checkerIds taint_flow_js_input` 而不传 `--uastSDKPath`，正常产出并归一化 SARIF 结果

#### Scenario: 超时或异常退出
- **WHEN** 执行超过时限、异常终止、返回非零退出码，或在 Linux 下启动方进程意外被 `SIGKILL` 终止
- **THEN** 超时 MUST 标为 `TIMED_OUT` 且 `timed_out=true`，其余引擎失败标为 `ENGINE_ERROR`，向进程组发 `SIGTERM` 并在宽限期后向存活成员发 `SIGKILL` 并回收子进程；Linux 下的 `PR_SET_PDEATHSIG(SIGKILL)` MUST 保证直接子进程随父进程终止而被内核回收，不残留孤儿 `yasa` 进程

#### Scenario: 引擎二进制缺失或不可执行
- **WHEN** 配置的 `yasa` 不可执行，或 Python 模式下 `uast4py` 不存在或缺少可执行权限
- **THEN** 系统 MUST 在启动扫描前快速失败（Fail Fast），返回 `CONFIG_ERROR` 与安装/路径修复提示

### Requirement: 规则配置加载与版本指纹
系统 MUST 从版本化可变资产层按生效语言加载默认规则包（Python 默认 `artifacts/rules/python_mvp_cwe.json` 含 `urllib3`/`aiohttp` 实战 Sink；JS/TS 默认 `artifacts/rules/js_ts_mvp_cwe.json`）或用户显式指定的一个或多个规则文件，合并其中的 `sources`、`sinks`、`sanitizers` 与 `entrypoints`，并计算归一化规则集合的确定性 SHA-256 指纹。执行器（含分片扫描）MUST 支持接收可选的已合并运行期 `RuleBundle`（`rule_bundle_override`）以注入经 Stage 0 验真的 `rule_overlay.json`，而不改写 `artifacts/rules/` 或在 `rule_manifest.rule_files` 泄漏宿主临时路径。

#### Scenario: 合并默认 MVP 规则包与自定义规则文件
- **WHEN** 扫描同时启用对应语言内置 CWE-78/22/918 规则包与用户追加的规则文件
- **THEN** 系统 MUST 生成合法的合并后 `ruleConfigFile` 传给 YASA，并在运行结果中输出 `rule_manifest.rule_bundle_hash`

#### Scenario: 注入经 Stage 0 验真的运行期 overlay 规则包
- **WHEN** `run_scan()` 或 `run_sharded_scan()` 接收到由 `merge_rule_overlay()` 生成的 `rule_bundle_override`
- **THEN** 执行器 MUST 直接将该规范排序去重后的 `merged_rules` 写入隔离临时 `work_dir/merged_rules.json` 传给 YASA，`rule_manifest.rule_bundle_hash` MUST 等于 `effective_rule_bundle_hash`，`rule_manifest.rule_files` 仅记录逻辑标识（如 `"rule_overlay.json"`，不含宿主临时目录绝对路径），且 `artifacts/rules/` 文件字节保持不变

#### Scenario: 规则 JSON 结构非法
- **WHEN** 输入规则文件存在 JSON 语法错误或缺少必需字段（如 `checkerIds`）
- **THEN** 系统 MUST 拒绝启动 YASA 并返回包含具体文件路径与字段校验信息的错误

### Requirement: SARIF 告警归一化与确定性去重
系统 MUST 将 YASA 的 `report.sarif` 解析为标准 `NormalizedFinding` 列表，缺失 `properties.checkerId` 时按语言级 `default_checker_id`（`taint_flow_python_input` / `taint_flow_js_input`）填充；保留入口点、Sink 位置、规则属性与 `codeFlows` 轨迹，按 `(entrypoint_file, entrypoint_func, sink_file, sink_line, rule_name)` 确定性去重并生成 16 位十六进制 `finding_id`，优先保留框架语义入口而非 `fullCallGraphMade`。

#### Scenario: 同一路由同时被框架入口与全调用图入口重复上报
- **WHEN** SARIF 中存在两条指向同一路由与同一 Sink 行的结果，分别标记为 `HTTP` 与 `fullCallGraphMade`
- **THEN** 系统 MUST 合并为 1 条 `NormalizedFinding`，保留 `HTTP` 入口属性并记录 `duplicate_count=2`

#### Scenario: JS/TS SARIF 缺少 properties.checkerId 时正确归类
- **WHEN** `yasa --language javascript` 输出的 SARIF 结果未携带 `properties.checkerId`
- **THEN** 归一化器 MUST 使用语言级默认 `checker_id="taint_flow_js_input"`，正确提取 `sinkInfo.sinkRule` 与相对路径，不得误标为 `taint_flow_python_input`

### Requirement: 输出完整性判定
系统 MUST 先检查退出状态，再验证本次产物结构和结果一致性。非空结果须有有效 SARIF 明细，未知统计不得记作 0。

#### Scenario: 有效空结果
- **WHEN** 退出码为 0，有效 `report.sarif` 明示空结果或有效 `scan_summary.json` 明示零条，所有已生成产物有效且一致，无解析失败
- **THEN** 系统 MUST 返回空列表，记录 `scan_diagnostics.run_status="COMPLETED"` 并保留可用统计

#### Scenario: 引擎退出码为零但无法确认结果
- **WHEN** 两份产物均缺失、任一已生成产物损坏、相互矛盾或缺少确认结果所需的字段或明细
- **THEN** 系统 MUST 标为 `INVALID_OUTPUT`，输出显著警示的诊断报告，禁止按正常零告警处理

### Requirement: 解析失败与引擎短板可观测性
系统 MUST 解析 YASA 标准输出与诊断日志，提取所有 `uast4py` 解析失败的源文件路径及错误原因，以及有效 `scan_summary.json` 中可用的文件数、入口点数、Source 标记数与 Sink 命中数。

#### Scenario: 目标仓库包含 uast4py 不支持的 Python 新语法文件
- **WHEN** YASA 日志中出现 `Failed to parse file:` 或 `Syntax error in file` 错误行
- **THEN** 系统 MUST 将对应文件路径与原因写入 `ScanDiagnostics.parse_failures`，在产物有效时标记扫描为 `PARTIAL` 并披露覆盖缺口，不能覆盖超时、引擎错误或非法输出状态

### Requirement: 大仓子目录分片扫描与部分超时容错
系统 MUST 支持显式开启 `--shard-by-subdir` 对大型单仓或 Monorepo 按一级源码子目录/子包独立隔离执行 YASA 扫描。每个分片拥有独立超时预算与隔离临时目录；单个分片超时或失败不得阻断其余分片执行，最终合并去重全部成功分片的 `NormalizedFinding` 并在诊断中完整披露失败/超时分片。

#### Scenario: 部分分片超时而其余分片成功检出
- **WHEN** 启用 `--shard-by-subdir` 扫描包含 3 个子包的仓库，其中 1 个子包触发 `TIMED_OUT` 而另外 2 个子包正常 `COMPLETED` 并产出告警
- **THEN** 系统 MUST 将聚合扫描状态记为 `PARTIAL`，在 `scan_diagnostics.warnings` 披露超时子包名称与原因，保留并去重另外 2 个子包的 `NormalizedFinding` 进入后续切片与 Agent 取证；原仓全程零修改

#### Scenario: 全部分片均失败或超时
- **WHEN** 启用 `--shard-by-subdir` 且所有分片均 `TIMED_OUT` 或 `ENGINE_ERROR`
- **THEN** 系统 MUST 保留失败状态（全超时记 `TIMED_OUT`，否则 `ENGINE_ERROR`），跳过 LLM 阶段并输出带分片失败明细的诊断报告
