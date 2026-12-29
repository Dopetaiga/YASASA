# eval-cli-reporting Specification

## Purpose

为离线基准评测和受控进化提供一致的命令行配置、运行状态和输出目录。分别定义可机读的版本化报告，并提供脱敏、无需外部资源的 Markdown 与静态 HTML 视图。

## Requirements

### Requirement: 独立实验配置
`eval` 与 `evolve` MUST 使用独立的 `ExperimentSettings` 组合 `audit: Settings`（含新增 `max_readonly_calls_per_turn`、`enable_fast_locator` 与 `locator_max_steps`）及四个非负预算字段，保持 `extra="forbid"` 不变。环境变量拆分加载器 MUST 同步识别新增整型与布尔键并严拒整数位 `bool`，采用 `YASASA_` 前缀和逐字段 `CLI > 环境变量 > YAML > 默认值` 优先级。

#### Scenario: 默认值与显式零值
- **WHEN** 未提供实验覆盖值
- **THEN** `eval_max_llm_calls=100`、`eval_max_total_tokens=500_000`、`evolve_max_llm_calls=150`、`evolve_max_total_tokens=800_000`、`audit.max_readonly_calls_per_turn=8`、`audit.enable_fast_locator=false`、`audit.locator_max_steps=4`
- **AND** 若 YAML 调用上限为 20、`YASASA_EVAL_MAX_LLM_CALLS=10` 且 CLI 显式传 0，则 eval 取 0。命令任一预算为 0 均禁止外部 LLM 请求

#### Scenario: 同一 YAML 混合配置
- **WHEN** YAML 同时提供 `yasa_timeout_seconds`、`max_readonly_calls_per_turn`、`enable_fast_locator` 与 `evolve_max_total_tokens`
- **THEN** 按已知整型/布尔/字符串字段精确拆分校验，审计配置只收到审计字段。未知字段、整数位 `bool`、负预算和非法类型返回 `CONFIG_ERROR`，不得静默丢弃
- **AND** `config_fingerprint()` 仅散列规范化脱敏配置，改变有效预算或定位开关会改变指纹，凭据与认证头不参与散列

### Requirement: 两命令输出路径和文件集
两命令 MUST 支持 `--dataset`、`--output`、`--offline`，在目标仓与原资产外的 `<dir>/<run_id>/` 写出结果，默认根目录为 `eval_runs/`。`evolve` 另支持 `--max-rounds` 和 `--dry-run`，演练仍执行副本门禁并导出报告。

#### Scenario: 评测输出
- **WHEN** 执行 `yasasa eval --dataset <manifest> --output <dir>`
- **THEN** 写入 `<dir>/<run_id>/eval_report.{json,md,html}`，不生成轮次账本或线索文档

#### Scenario: 进化输出
- **WHEN** 执行 `yasasa evolve --dataset <manifest> --output <dir> --max-rounds 1 --dry-run`
- **THEN** 写入 `<dir>/<run_id>/evolution_report.{json,md,html}`、同目录的 `yasa_engine_leads.md` 与实际发生的 `round_<k>/` 账本。仅 `eval/reporting.py` 写出线索文档，无线索时明确显示为空

#### Scenario: 运行目录及完成标志
- **WHEN** 发布任一类实验报告，或同一运行目录已存在
- **THEN** CLI 返回实际文件路径。已存在的运行目录不得复用或覆盖，目录冲突以写入失败处理。顶层 JSON 是最后发布的文件，不自动创建反馈

### Requirement: 退出码和部分写入可见性
两命令 MUST 按原运行状态映射退出码，输出逐文件临时暂存后用 `os.replace` 替换。先写展示文件和附属文件，最后原子发布顶层 JSON。任一报告、线索、Diff 或账本写出失败均优先退出 5，保留原运行状态，不承诺整组文件同时可见。

#### Scenario: 写出成功
- **WHEN** 输出完成
- **THEN** `COMPLETED` 退出 0，内部错误或提交中止 `ABORTED_ERROR` 退出 1，配置、依赖、清单或泄漏错误 `CONFIG_ERROR` 退出 2，严重引擎或基准失败 `ENGINE_ERROR/TIMED_OUT/INVALID_OUTPUT` 退出 3，部分完成或预算熔断 `PARTIAL` 退出 4

#### Scenario: 后续文件写出失败
- **WHEN** 原状态对应 0、1、2、3 或 4，创建目录、暂存或替换任一输出文件失败
- **THEN** 抛出 `ReportWriteError`，CLI 优先退出 5，终端显示原状态、脱敏错误及可能已可见的文件，不将资产提交错误本身当作报告写入失败。已发布的附件可以保留，不得留下本次新的顶层 JSON 或改写已有运行

#### Scenario: 终端计时覆盖最后一次写出
- **WHEN** 任一命令从进入执行函数开始按单调时钟计时，执行用时 1000 ms，展示文件和附件写入 200 ms，最终 JSON 序列化与发布 5 ms
- **THEN** 发布成功后终端显示 `ElapsedMs=1205`。现行默认版本不增加字段，目标版本在最终序列化前取 `elapsed_ms=1200`。每次只发布一次顶层 JSON，不回填终端值

#### Scenario: 完整报告超过本地统计上限
- **WHEN** 任一顶层 JSON 大于 16 MiB
- **THEN** 完整发布，CLI 提示该报告不参与本地反馈和统计，不改变原运行退出码

### Requirement: 公共版本与严格数据契约
新增与演进的 Pydantic 模型 MUST 继承 `_Record`，拒绝额外字段、非有限浮点数和负计数，隐藏错误输入。`created_at` 必须带时区且归一化为 UTC。系统 MUST 严格隔离嵌套模型版本。`EvolutionRunReport 1.0` 保持冻结且引用 `BaselineResultV1` 和 `CaseEvalOutcomeV1`。保留 `EvalReportV1` 的 `1.0` 结构与冻结的 `EvalReport 1.1`。目标 `EvalReport 1.2`、`EvolutionRunReport 1.1` 仅在各自上一版根对象添加必填 `elapsed_ms`，不改变嵌套对象。

#### Scenario: 校验时间及非法输入
- **WHEN** 输入 `2026-12-26T16:00:00+08:00` 并往返序列化，或向 `EvalReportV1` / `EvolutionRunReport 1.0` 传入 `"yasa_agent_locator"` 或 `language` 扩展字段
- **THEN** 时间输出表示 `2026-12-26T08:00:00Z` 的 UTC 时间，拒绝无时区时间、NaN、Infinity、负计数和未知键；历史 `1.0` 模型 MUST 拒绝 `1.1` 新增基线名与扩展字段，错误不回显输入

#### Scenario: 归档前独立冻结
- **WHEN** 核对已归档版本的冻结及回归记录
- **THEN** `EvalReport 1.0`、`EvalReport 1.1` 和 `EvolutionRunReport 1.0` 三份 Schema 与历史基准逐字节一致。此场景只核对已完成的冻结结果，不触发重新冻结或默认版本变更

#### Scenario: 实验报告分别切换默认版本
- **WHEN** 本次离线验收完成，评测和进化的目标版本尚未正式启用
- **THEN** 默认输出分别为 `EvalReport 1.1` 和 `EvolutionRunReport 1.0`，均不含 `elapsed_ms`。允许用合成输入验证目标版本的序列化和展示。仅接受冻结版本的消费者继续拒绝未冻结输入
- **AND** 两类报告各自完成正式冻结及消费者验证后才可切换。只切换评测时，进化仍输出 `1.0`，反之亦然。草案不得作为默认版本

#### Scenario: 实验报告的运行耗时
- **WHEN** 分别读取目标 `EvalReport 1.2`、`EvolutionRunReport 1.1`，新增根字段为 `{"elapsed_ms":1200}`
- **THEN** 解析、脱敏与序列化保留 `elapsed_ms`。它是从执行入口至最终 JSON 序列化前的严格非负整数毫秒。缺失、null、负数、布尔值、浮点数及字符串均拒绝。根对象沿用原有顶层用量，不复制人工反馈

### Requirement: EvalReport 独立往返
`eval_report.json` MUST 以 `EvalReport`（目标 `1.2`，现行 `1.1` 和历史 `1.0` 沿用原结构）为根对象，保留全部既定根字段，并在 `1.1` 和 `1.2` 中支持 6 条 `BaselineKind` 与 `CaseEvalOutcome.language`。`parse_eval_report_json()` 与 `sanitize_eval_report()` MUST 按版本精确分派与脱敏往返，不将历史 `1.0` 强行改写为 `1.1`。

#### Scenario: 正常与配置失败结果
- **WHEN** 分别往返读取历史 `1.0` 评测报告、既有 `1.1`（含 6 路基线与 `language`）评测报告以及清单加载失败的 JSON
- **THEN** 历史 `1.0` 保持原结构；既有 `1.1` 保留各基线分组指标、资产标识与带 `language` 的样本结果；失败报告为 `CONFIG_ERROR`、`baselines=[]`，未知版本或指纹按可空约定填 `null` 并说明原因，不接受进化专属字段

#### Scenario: 新评测版本往返
- **WHEN** 读取 `1.2` 评测报告并重新序列化
- **THEN** 保留`elapsed_ms`及原有顶层数据，不能将基线内的调用和用量再累计到顶层

### Requirement: EvolutionRunReport 独立往返
`evolution_report.json` MUST 以 `EvolutionRunReport` 为唯一根对象。目标 `1.1` 仅新增 `elapsed_ms`，保留 `schema_version`、`run_id`、`created_at`、`app_version`、`yasa_version`、`dataset_name`、`dataset_fingerprint`、`config_fingerprint`、`run_status`、`stop_reason`、`dry_run`、`initial_baseline`、`final_baseline`、`rounds`、`upstream_leads`、`total_tokens`、`total_llm_calls`、`tokens_by_tier`、`usage_status`、`cache_hits`、`cache_misses` 和 `warnings`。

#### Scenario: 进化启动失败或提前中止
- **WHEN** 启动期 `CONFIG_ERROR` 或初始基线产生前 `ABORTED_ERROR`
- **THEN** 两个基线字段允许为 `null`，无轮次和线索时分别为空列表，保留停止原因和警示，不构造零值基线

#### Scenario: 正常进化与未评测轮次
- **WHEN** 读取含有效评测、`REJECTED_PRECHECK` 或 `NO_CANDIDATE` 轮次的进化 JSON
- **THEN** 保留初始和最终生效基线、归因、资产哈希链与提交结果，后两类轮次的 `train_metrics` 和 `holdout_metrics` 均为 `null`，不填零或借用上一轮数据

#### Scenario: 新进化版本往返
- **WHEN** 读取 `1.1` 进化报告并重新序列化
- **THEN** 保留`elapsed_ms`、顶层用量和原有轮次数据，不启动进化或重复计入轮次用量

### Requirement: 报告与账本统一递归脱敏
`eval/reporting.py` MUST 在任何序列化写出或终端展示前独立递归脱敏，不依赖 `AuditReport.model_validate`。覆盖两类根对象、嵌套键值、Unified Diff、上游线索、轮次账本、异常、日志和终端摘要，禁止未脱敏内容落盘。

#### Scenario: 凭据嵌入多种输出
- **WHEN** 模拟 API Key、认证头和敏感参数出现在嵌套列表、映射、候选正文、Diff 或异常中
- **THEN** 最终文件、临时输出、日志和终端均无原值，脱敏 JSON 仍可按对应根对象往返，脱敏失败停止写出

### Requirement: 自包含 Markdown 与模板内联 SVG
系统 MUST 用 Jinja2 `autoescape=True` 模板直接输出固定的 `<svg>` 标签和自动转义文本。`svg_charts.py` 只提供有限数值坐标与结构化数据，禁止整段 SVG 字符串和 `|safe`。Markdown 转义原始 HTML 并使用动态围栏，评测页柱状图 MUST 动态兼容 0、1、2、4、6 条任意基线组合渲染。

#### Scenario: 解析离线视图
- **WHEN** 0、1、2、4 或 6 组基线或多轮结果含脚本样式文本、事件属性片段及连续反引号
- **THEN** 解析 HTML 后存在真实 `<svg>` 元素（无越界截断），无 `<script>`、`on*=` 事件属性或外链资源。Markdown 围栏长于内容中同类连续定界符
- **AND** 评测页展示多基线指标柱状图与成本，进化页展示 Train/Holdout F1 曲线、门禁判定、归因及线索摘要。缺失数据明确标注，不绘制虚假零点

### Requirement: 实验结果与执行环境分离
`EvalReport`（现行 `1.1`、目标 `1.2`）和 `EvolutionRunReport`（现行 `1.0`、目标 `1.1`） MUST 支持在空工作目录中通过 Python 读取内存 JSON、往返序列化及生成现有 Markdown 和 HTML。只需数据契约、脱敏、展示依赖及随包模板。纯展示不得加载 CLI、运行器、网关、工具、业务流程、评测执行或 RSI，不访问数据集、工作树、外部配置和网络，不产生新实验。

#### Scenario: 新进程展示两类实验报告
- **WHEN** 分别在新的独立进程中禁止执行组件导入、子进程和网络，逐一传入两类报告的现行及目标版本样例，包含有效运行编号、状态与用量
- **THEN** 每份 JSON 往返后内容一致，Markdown 和 HTML 均保留相应运行编号、状态和顶层用量，页面无需外部资源，无磁盘写入

#### Scenario: 失败和缺失数据保持原意
- **WHEN** 评测超时或中止，某轮没有指标，或记录中包含模拟凭据
- **THEN** 保留原有失败状态、未知数据及拒绝结果，缺失值不画作零点，不推断成功，不展示模拟凭据，不通过执行引擎或模型补全

#### Scenario: 输入校验或脱敏失败
- **WHEN** 输入不支持的版本、非有限数值或触发脱敏错误
- **THEN** 解析或渲染失败且不返回半份结果，不启动额外文件读取或重试。纯内存渲染不承诺进程级内存硬上限，已有受限文件入口的大小和路径限制保持生效

### Requirement: 评测对比的运行条件和用量来源
显式选择运行诊断时，系统 MUST 沿用 `runtime_diagnostics.json` 1.0 白名单与发布约定，以 `kind="eval"` 给出每条已执行基线的对比来源。独立记录不进入冻结的样本、指标、基线、评测或进化对象。以基线执行区间的差量统计，不将累计值相加，不修改评分、共享预算或离线锁。

#### Scenario: 基线记录完整往返
- **WHEN** 对未载入 benchmark manifest、零请求且无可用模型的基线严格往返下例 `comparisons[]` 元素
- **THEN** 所有键必填，`baseline` 沿用六种合法名称，`workload_hash`、`config_hash`、`routes_hash` 为规范化工作负载、有效公开配置与实际模型路由的 SHA-256 小写十六进制，缺失时才为 null。布局为 `legacy|stable`，复用与笔记为布尔，缓存初态为 `cold|warm|unknown`，来源沿用顶层四种值。其余为非负整数，只有无有效缓存实报时 `cached_tokens` 为 null。载入 manifest 后即使 `pure_yasa_default` 没有模型也必须填 `workload_hash`，仅缺少 manifest 时该值为 null

```json
{
  "baseline":"pure_yasa_default","workload_hash":null,"config_hash":null,
  "routes_hash":null,"layout":"legacy","reuse":false,"notes":false,
  "cache_state":"unknown","usage_status":"none","requests":0,"retries":0,
  "result_hits":0,"result_misses":0,"physical_reads":0,"bytes_read":0,
  "read_hits":0,"observation_hits":0,"known_cache_requests":0,"cached_tokens":null
}
```

#### Scenario: 基线区间独立计数
- **WHEN** 两条基线共享网关，首条发生一次失败重试和一次 schema 修复，第二条没有请求
- **THEN** `RunBudgetLedger` 按结算事件的 `is_retry` 与 `cached_tokens` 计算 `retries`、`known_cache_requests` 和缓存量差量，重试分别为 1、0。向 `AuditPipeline` 注入基线作用域计数回调，分别取 `physical_reads`、`bytes_read`、`read_hits`、`observation_hits` 差量，禁用复用也计实际读取。冻结 `RunTelemetry` 不变

#### Scenario: 缓存指标相互隔离
- **WHEN** 一条基线命中 1 次本地结果，实际读取 3 次，另外命中 2 次读取与 1 次观察，发送 2 次请求，其中仅一次实报缓存 0，下一基线不发请求
- **THEN** 第一条分别记录 1、3、2、1，缓存实报覆盖 1/2 且总值 0。第二条覆盖 0/0，总值 null。重试只统计实际传输重试笔数。用量总数仍仅取共享账本，禁止从附件重新计算账单

### Requirement: 优化默认值的固定负载门禁
系统 MUST 在相同有序样本、快照、配置、工具输入、预算与模拟响应下分别比较旧布局、稳定前缀、读取与观察复用、笔记。未经验证的选项保持关闭。缺失来源、记录被舍弃或实验条件不可比时不得宣称收益。

#### Scenario: 可重复的离线对比
- **WHEN** 以隔离空库启动各组并各自回放暖库，固定响应覆盖重复读取、变更快照、引用拒绝、预算耗尽和降级
- **THEN** 离线零真实网络，冷态各组结论、验真、拒绝历史和安全边界一致，`notes=False` 的 `legacy`、`stable`、`reuse` 组同输入且缓存有效的会话暖回放零新增请求。启用复用时重复负载的物理读取次数与字节数均下降。稳定前缀按相同配置下的公共字节数比较，禁止把字节增长或模拟用量当作供应商实测节省

#### Scenario: 笔记组逐条按暖跑实际输入验收
- **WHEN** `notes=True`（含组合）时冷跑条目 1 为条目 2 生成笔记，暖跑条目 1 命中并跳过工具
- **THEN** 暖跑笔记初始为空，禁止从缓存轨迹回填。条目 1 的 Agent 会话零请求，条目 2 仅笔记部分变为空，`prompt_params_hash` 改变。预筛独立计数。仅有冷跑记录时条目 2 必须 miss，按预算和离线锁执行。若新键另有有效记录则零请求复验，禁止沿用旧键
- **AND** 单列此组实际命中、未命中及请求，拒发计零请求。输入变化导致的正常 miss 不违反回放契约，新增请求仍计入实验成本，不得据此放宽默认启用门禁

#### Scenario: 负向结果或缺少实报
- **WHEN** 对比出现越权、幻觉漏拒、预算突破、调用增加、无目标指标收益或供应商不提供缓存用量
- **THEN** 安全或正确性退化立即阻断相关实验，未证明收益的选项保持关闭。缺少实报只能说明供应商收益未知，不影响第一阶段修复验收
