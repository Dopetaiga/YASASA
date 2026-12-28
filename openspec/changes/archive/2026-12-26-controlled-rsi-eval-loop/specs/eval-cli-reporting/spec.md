# Spec Delta

## Purpose

为离线基准评测和受控进化提供一致的命令行配置、运行状态和输出目录。分别定义可机读的版本化报告，并提供脱敏、无需外部资源的 Markdown 与静态 HTML 视图。

## ADDED Requirements

### Requirement: 独立实验配置
`eval` 与 `evolve` MUST 使用独立的 `ExperimentSettings` 组合 `audit: Settings` 和四个非负预算字段，保持 Change 1 的 `Settings` 与 `extra="forbid"` 不变。采用 `YASA_AGENT_` 前缀和逐字段 `CLI > 环境变量 > YAML > 默认值` 优先级。

#### Scenario: 默认值与显式零值
- **WHEN** 未提供实验覆盖值
- **THEN** `eval_max_llm_calls=100`、`eval_max_total_tokens=500_000`、`evolve_max_llm_calls=150`、`evolve_max_total_tokens=800_000`
- **AND** 若 YAML 调用上限为 20、`YASA_AGENT_EVAL_MAX_LLM_CALLS=10` 且 CLI 显式传 0，则 eval 取 0。命令任一预算为 0 均禁止外部 LLM 请求

#### Scenario: 同一 YAML 混合配置
- **WHEN** YAML 同时提供 `yasa_timeout_seconds` 与 `evolve_max_total_tokens`
- **THEN** 按已知字段拆分校验，审计配置只收到审计字段。未知字段、负预算和非法类型返回 `CONFIG_ERROR`，不得静默丢弃
- **AND** `config_fingerprint()` 仅散列规范化脱敏配置，改变有效预算会改变指纹，凭据与认证头不参与散列

### Requirement: 两命令输出路径和文件集
两命令 MUST 支持 `--dataset`、`--output`、`--offline`，在目标仓与原资产外的 `<dir>/<run_id>/` 写出结果，默认根目录为 `eval_runs/`。`evolve` 另支持 `--max-rounds` 和 `--dry-run`，演练仍执行副本门禁并导出报告。

#### Scenario: 评测输出
- **WHEN** 执行 `yasa-agent eval --dataset <manifest> --output <dir>`
- **THEN** 写入 `<dir>/<run_id>/eval_report.{json,md,html}`，不生成轮次账本或线索文档

#### Scenario: 进化输出
- **WHEN** 执行 `yasa-agent evolve --dataset <manifest> --output <dir> --max-rounds 1 --dry-run`
- **THEN** 写入 `<dir>/<run_id>/evolution_report.{json,md,html}`、同目录的 `yasa_engine_leads.md` 与实际发生的 `round_<k>/` 账本。仅 `eval/reporting.py` 写出线索文档，无线索时明确显示为空

### Requirement: 退出码和部分写入可见性
两命令 MUST 按原运行状态映射退出码，输出逐文件临时暂存后用 `os.replace` 替换。任一报告、线索、Diff 或账本写出失败均优先退出 5，保留原运行状态，不承诺整组文件同时可见。

#### Scenario: 写出成功
- **WHEN** 输出完成
- **THEN** `COMPLETED` 退出 0，内部错误或提交中止 `ABORTED_ERROR` 退出 1，配置、依赖、清单或泄漏错误 `CONFIG_ERROR` 退出 2，严重引擎或基准失败 `ENGINE_ERROR/TIMED_OUT/INVALID_OUTPUT` 退出 3，部分完成或预算熔断 `PARTIAL` 退出 4

#### Scenario: 后续文件写出失败
- **WHEN** 原状态对应 0、1、2、3 或 4，创建目录、暂存或替换任一输出文件失败
- **THEN** 抛出 `ReportWriteError`，CLI 优先退出 5，终端显示原状态、脱敏错误及可能已可见的文件，不将资产提交错误本身当作报告写入失败

### Requirement: 公共版本与严格数据契约
新增 Pydantic 模型 MUST 继承 `_Record`，拒绝额外字段、非有限浮点数和负计数，隐藏错误输入。`created_at` 必须带时区且归一化为 UTC。两个报告的版本默认 `"1.0-draft"`，仅在必过门禁都通过后冻结为 `"1.0"`。

#### Scenario: 校验时间及非法输入
- **WHEN** 输入 `2026-12-26T16:00:00+08:00` 并往返序列化
- **THEN** 输出表示 `2026-12-26T08:00:00Z` 的 UTC 时间，拒绝无时区时间、NaN、Infinity、负计数和未知键，错误不回显输入

#### Scenario: 归档前独立冻结
- **WHEN** 离线回归 6.1 与 WSL2 真 YASA 集成 6.2 均为 `PASSED`，且 6.2 实际执行了测试、全部通过、0 skipped
- **THEN** 6.4 将两根对象默认版本冻结为 `"1.0"`，导出 JSON Schema 至 `artifacts/schemas/` 并复跑模型与报告测试
- **AND** 任一必过门禁为 `SKIPPED` 或 `FAILED` 均不得冻结或归档。6.3 在线实验可选

### Requirement: EvalReport 独立往返
`eval_report.json` MUST 以 `EvalReport` 为唯一根对象，保留 `schema_version`、`run_id`、`created_at`、`app_version`、`yasa_version`、`dataset_name`、`dataset_fingerprint`、`config_fingerprint`、`run_status`、`baselines`、`total_tokens`、`total_llm_calls`、`tokens_by_tier`、`usage_status`、`cache_hits`、`cache_misses` 和 `warnings`。

#### Scenario: 正常与配置失败结果
- **WHEN** 分别往返读取已完成评测和清单加载失败的 JSON
- **THEN** 前者保留各基线的分组指标、资产标识与样本结果。后者为 `CONFIG_ERROR`、`baselines=[]`，未知版本或指纹等按可空约定填 `null` 并说明原因，不接受进化专属字段

### Requirement: EvolutionRunReport 独立往返
`evolution_report.json` MUST 以 `EvolutionRunReport` 为唯一根对象，保留 `schema_version`、`run_id`、`created_at`、`app_version`、`yasa_version`、`dataset_name`、`dataset_fingerprint`、`config_fingerprint`、`run_status`、`stop_reason`、`dry_run`、`initial_baseline`、`final_baseline`、`rounds`、`upstream_leads`、`total_tokens`、`total_llm_calls`、`tokens_by_tier`、`usage_status`、`cache_hits`、`cache_misses` 和 `warnings`。

#### Scenario: 进化启动失败或提前中止
- **WHEN** 启动期 `CONFIG_ERROR` 或初始基线产生前 `ABORTED_ERROR`
- **THEN** 两个基线字段允许为 `null`，无轮次和线索时分别为空列表，保留停止原因和警示，不构造零值基线

#### Scenario: 正常进化与未评测轮次
- **WHEN** 读取含有效评测、`REJECTED_PRECHECK` 或 `NO_CANDIDATE` 轮次的进化 JSON
- **THEN** 保留初始和最终生效基线、归因、资产哈希链与提交结果，后两类轮次的 `train_metrics` 和 `holdout_metrics` 均为 `null`，不填零或借用上一轮数据

### Requirement: 报告与账本统一递归脱敏
`eval/reporting.py` MUST 在任何序列化写出或终端展示前独立递归脱敏，不依赖 `AuditReport.model_validate`。覆盖两类根对象、嵌套键值、Unified Diff、上游线索、轮次账本、异常、日志和终端摘要，禁止未脱敏内容落盘。

#### Scenario: 凭据嵌入多种输出
- **WHEN** 模拟 API Key、认证头和敏感参数出现在嵌套列表、映射、候选正文、Diff 或异常中
- **THEN** 最终文件、临时输出、日志和终端均无原值，脱敏 JSON 仍可按对应根对象往返，脱敏失败停止写出

### Requirement: 自包含 Markdown 与模板内联 SVG
系统 MUST 用 Jinja2 `autoescape=True` 模板直接输出固定的 `<svg>` 标签和自动转义文本。`svg_charts.py` 只提供有限数值坐标与结构化数据，禁止整段 SVG 字符串和 `|safe`。Markdown 转义原始 HTML 并使用动态围栏。

#### Scenario: 解析离线视图
- **WHEN** 四基线或多轮结果含脚本样式文本、事件属性片段及连续反引号
- **THEN** 解析 HTML 后存在真实 `<svg>` 元素，无 `<script>`、`on*=` 事件属性或外链资源。Markdown 围栏长于内容中同类连续定界符
- **AND** 评测页展示基线指标柱状图与成本，进化页展示 Train/Holdout F1 曲线、门禁判定、归因及线索摘要。缺失数据明确标注，不绘制虚假零点
