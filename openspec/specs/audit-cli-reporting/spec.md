# audit-cli-reporting Specification

## Purpose

提供简洁、可脚本化的命令行入口（`yasasa`）与自包含 Markdown / 静态 HTML 审计报告渲染能力，使本地 WSL2 开发者与后续远端 Linux 服务器上的复现者能够一键完成单仓静态安全审计并审阅高置信结果与成本账单。

## Requirements

### Requirement: 配置优先级与离线自检
系统 MUST 逐项按 `CLI > 环境变量 > YAML > 默认值` 合并配置。`yasasa doctor` 支持 `--language`，默认离线检查本地工具、执行权限、对应语言规则包与配置结构（JS/TS 不要求 `uast4py`），仅显式 `--check-api` 且本地全过时才允许网络探测。`doctor --config` MUST 委托拆分整数、布尔与字符串实验字段的加载器兼容混合 YAML（含 `proposer_mode`、`evolve_agent_max_steps`、`rule_overlay_mode`、`rule_overlay_include_entrypoints`、`recon_max_steps` 与 4 项预算键），保持 `extra="forbid"` 拒绝未知字段并脱敏校验错误。支持 CLI 端点覆盖，且每次执行 `yasa` 须使用独立临时 `cwd` 与最小环境变量白名单。

#### Scenario: 默认或显式离线自检
- **WHEN** 本地依赖可用，未设置云端 Key，用户执行 `doctor`、`doctor --offline` 或 `doctor --language typescript`
- **THEN** CLI MUST 输出本地检查结果并以 0 退出，JS/TS 模式下跳过 `uast4py` 必选校验并校验 `js_ts_mvp_cwe.json`，标记网络检查已跳过，不发请求，原仓及调用者目录均无新增 `logs/`

#### Scenario: 使用混合审计与实验配置 YAML 运行自检
- **WHEN** 用户传入同时包含 `fast`/`strong`、`sink_fallback_mode`、`max_fallback_candidates`、`rule_overlay_mode`、`rule_overlay_include_entrypoints`、`recon_max_steps`、`proposer_mode`、`evolve_agent_max_steps` 与 4 项预算键的配置文件及对应 `YASASA_*` 环境变量运行 `yasasa doctor --config <yaml>`
- **THEN** CLI MUST 按整数、严格布尔与字符串字段集合精确拆分校验，不因字符串型 `proposer_mode` 或 `rule_overlay_mode` 触发解析错误，也不允许向 `rule_overlay_include_entrypoints` 传入整数或未知字符串；若含未知字段或非法值 MUST 以退出码 2 拒绝且终端不回显凭据

#### Scenario: 显式检查本地兼容端点
- **WHEN** 用户执行 `doctor --check-api`，通过 CLI 参数指定免鉴权本地端点覆盖环境变量或 YAML；或本地工具/规则检查失败同时传入 `--check-api`
- **THEN** 本地检查通过时 CLI MUST 只探测 CLI 指定端点（以无源码探活方式）并以 0/2 反映结果；本地检查任一项失败时 MUST 在发出任何网络请求前中止并以 2 退出

#### Scenario: 依赖缺失或参数冲突
- **WHEN** Python 模式下 `uast4py` 不可执行、`yasa` 不可执行、规则或配置结构无效，或同时指定 `--offline` 与 `--check-api`
- **THEN** CLI MUST 在发出请求前列出脱敏失败项和修复提示，以 2 退出

### Requirement: 审计输出与退出码
系统 MUST 支持 `yasasa audit <target_path> --output <root>`（产物写入 `<root>/<run_id>/`）。保留 `--max-tools-per-turn` 及三态 `--enable-locator/--no-locator`、`--overlay-entrypoints/--no-overlay-entrypoints`（缺省不覆盖下层配置）；`agent` 摘要行 MUST 含 `dropped_early_stop` 与 `pivots`。写出前拒绝链接或仓内路径。退出码：0 成功、1 内部错误、2 配置错误、3 引擎失败/超时、4 部分完成、5 写入失败。

#### Scenario: 通过三态开关控制 `rule_overlay_include_entrypoints` 并输出诚实摘要
- **WHEN** 用户执行 `yasasa audit <target> --output <dir> --audit-profile agent --overlay-entrypoints`（或省略以保留 YAML 中的 `rule_overlay_include_entrypoints: true`）
- **THEN** 显式 CLI 开关覆盖环境变量与 YAML，省略三态开关 MUST 不覆盖下层配置；终端 `Caseboard:` 摘要行包含 `early_stopped=...`、`dropped_early_stop=...`、`pivots=...`

#### Scenario: 运行完成或异常终止
- **WHEN** 命令得到运行状态且报告成功写出（含双通道 `--sink-fallback`、JS/TS 审计、`--shard-by-subdir`、`--max-tools-per-turn`、`--enable-locator`、`--overlay-entrypoints` 或 `--proposer-mode agent` 进化）
- **THEN** CLI MUST 将 `COMPLETED` 映射到 0（与告警数无关），`CONFIG_ERROR` 映射到 2，`ENGINE_ERROR`、`TIMED_OUT`、`INVALID_OUTPUT` 映射到 3，`PARTIAL`（含单分片/全量超时补盲）映射到 4，未归类内部错误或运行期脱敏异常退出 1。六份历史冻结 Schema 的 SHA-256 均保持不变

#### Scenario: 通过 CLI 控制单轮工具上限与三态分层定位开关
- **WHEN** 用户执行 `yasasa audit <target> --output <dir> --max-tools-per-turn 6 --enable-locator`，或省略开关以保留 YAML 中的 `enable_fast_locator: true`，或传入非法值 `--max-tools-per-turn 0` / `99`
- **THEN** 显式 CLI 参数 MUST 覆盖环境变量与 YAML，省略三态开关 MUST 不覆盖下层配置，`doctor --config` 同步校验新增整型与布尔键并严拒整数位 `bool`；非法值 MUST 以退出码 2 拒绝且终端不回显凭据

#### Scenario: 输出目录落入目标仓内被前置拦截
- **WHEN** 用户将 `--output` 指向目标仓库目录或其子目录，或 `--output` 自身为符号链接
- **THEN** CLI MUST 在写入任何报告或诊断文件前拒绝该输出目录并以退出码 2 退出，不得在目标仓内创建目录或诊断报告，原仓完整指纹保持不变

#### Scenario: 报告目录不可写
- **WHEN** 合法输出目录内任一报告或草稿文件写入失败
- **THEN** CLI MUST 优先退出 5，在终端保留原运行状态和脱敏错误说明，不宣称输出完整

#### Scenario: 连续发布到同一根目录
- **WHEN** 两次运行的编号分别为 `0123456789abcdef` 和 `abcdef0123456789`，指定同一输出根目录
- **THEN** 两个独立目录分别包含各自的 `audit_report.{json,md,html}`，CLI 返回实际子目录内的文件路径。相对附件链接保持有效，第一次的文件及人工反馈不被改写，根目录无固定文件名副本

#### Scenario: 运行目录冲突与发布中断
- **WHEN** 同一编号的目录已存在，或写出 Markdown、HTML、附件时失败
- **THEN** 发布失败退出 5，不复用旧目录、不覆盖任何旧文件。顶层 JSON 最后原子发布，前置文件失败时本次目录不得留下新的顶层 JSON。非法根路径或链接仍按配置错误在写入前拒绝

#### Scenario: 终端计时覆盖最后一次写出
- **WHEN** 从进入执行函数开始按单调时钟计时，执行用时 1000 ms，展示文件和附件写入 200 ms，最终 JSON 序列化与发布 5 ms
- **THEN** 发布成功后终端显示 `ElapsedMs=1205`。当前默认 `1.2` 不增加字段，目标 `1.3` 在最终序列化前取 `elapsed_ms=1200`。两种版本均只发布一次 JSON，不回填终端值

#### Scenario: 完整报告超过本地统计上限
- **WHEN** 最终 JSON 大于 16 MiB
- **THEN** 完整发布，CLI 提示该报告不参与本地反馈和统计，不改变原运行退出码

### Requirement: 自包含 Markdown 与静态 HTML 报告
系统 MUST 生成无需外网资源加载即可离线打开的自包含 `audit_report.md` 与 `audit_report.html`，报告内容必须按清晰分区呈现：执行摘要、高置信告警（按置信度排序，含完整污点路径、源码锚点、2 分钟是非核对清单、防御性修复建议）、已排除/降级告警折叠明细、扫描覆盖健康度（含 `uast4py` 解析失败文件与是否触发超时/预算熔断）、以及分层模型 Token 与缓存命中账单。

#### Scenario: 存在高置信告警的报告渲染
- **WHEN** 审计产出至少 1 条 `HIGH_CONFIDENCE` 告警与若干条 `FALSE_POSITIVE` 告警
- **THEN** 报告 MUST 将 `HIGH_CONFIDENCE` 置顶展示完整证据链与 2 分钟核对清单，将 `FALSE_POSITIVE` 归入次级折叠明细区，且 HTML 文件不依赖任何外部 CDN 链接

#### Scenario: 发生解析失败或预算熔断时的显著提示
- **WHEN** 本次扫描的 `parse_failures` 或 `skipped_symlinks` 非空，或运行状态非 `COMPLETED`，包括 `INVALID_OUTPUT`、超时、模型错误或预算熔断
- **THEN** 报告顶部执行摘要 MUST 展示显眼的覆盖度告警提示，列出已知受影响范围及原因，未知范围明确标注未知，避免产生“零告警即完全安全”的误解

### Requirement: 不可信内容转义与凭据保护
系统 MUST 对目标源码、文件名、模型输出与错误内容统一防护。HTML 使用 Jinja2 `autoescape=True`，禁止不可信内容绕过转义。Markdown 转义原始 HTML，安全处理代码围栏。所有报告、日志、缓存及终端输出均须在写出前脱敏，禁止写入 API Key 或认证头。

#### Scenario: 内容包含脚本、围栏与模拟凭据
- **WHEN** 输入含 `<script>`、连续反引号或认证头回显
- **THEN** HTML MUST 仅显示转义文本，Markdown 的代码围栏须长于内容中最长的同类连续定界符，所有输出与日志均不得含模拟密钥或认证头

### Requirement: 可机读结构化结果导出
系统 MUST 严格版本化分离历史 `AuditReportV1`（`1.0`）、`AuditReportV11`（`1.1`，仅允许旧 5 项 `ToolName`）与 `1.2` 报告（扩展 `ToolName` 含 `"search_code"`、`"locate_code_context"`），保持 `audit_report_v1.0.schema.json` 与 `audit_report_v1.1.schema.json` 字节 SHA-256 零改动。本次默认输出冻结的 `1.2`。目标 `1.3` 仅在 `1.2` 顶层新增必填 `elapsed_ms`，保留既有字段与约束。现有内部记录和冻结版本不得插入新键。

#### Scenario: 完整结果或诊断报告往返
- **WHEN** 下游通过 `parse_audit_report_json()` 与 `sanitize_report()` 分别读取历史 `"1.0"`、`"1.1"` 与现行 `"1.2"` 审计报告并往返序列化
- **THEN** 历史 `"1.0"` 与 `"1.1"` MUST 保持各自原结构且 `"1.1"` 严拒新工具名；现行 `"1.2"` MUST 完整保留新增工具轨迹（`line_range` 合法元组）与 `extra="forbid"` 约束；启动失败导致的未知值按契约为 `null` 并在诊断解释

#### Scenario: 归档前独立冻结 1.1 契约并复跑全量回归
- **WHEN** 核对已归档版本的冻结及回归记录
- **THEN** `AuditReport 1.0`、`1.1`、`1.2` 三份 Schema 与历史基准逐字节一致。此场景只核对已完成的冻结结果，不触发重新冻结或默认版本变更

#### Scenario: 默认版本与正式切换
- **WHEN** 仅通过本次离线验收，或 `1.3` 尚未完成正式冻结及相关消费者验证
- **THEN** 默认文件仍为 `AuditReport 1.2`，不含 `elapsed_ms`。允许用合成输入验证 `1.3` 的序列化和展示。仅接受冻结版本的消费者继续拒绝未冻结输入。正式冻结且验证通过后才可切换为 `1.3`，不发布草案作为默认版本

#### Scenario: 主报告的运行耗时
- **WHEN** 读取目标 `1.3` 的完整或诊断报告，新增字段为 `{"elapsed_ms":1200}`
- **THEN** `elapsed_ms` 与 `run_id`、`created_at`、`app_version`、`config_fingerprint`、`run_status` 及顶层 `telemetry` 一并往返。耗时为执行入口至最终 JSON 序列化前的严格非负整数毫秒，不含人工阅读。缺失、null、负数、布尔值、浮点数及字符串均拒绝

### Requirement: 面向开源社区的防御性披露草稿导出
系统 MUST 在 `yasasa audit` 提供默认关闭的 `--emit-advisories` 选项。仅当显式启用时，系统在 `<output_dir>/advisories/<finding_id>.md` 为严格合格的高置信已验真非 `single_pass_llm` 告警生成脱敏防御性草稿，严禁自动提交或含攻击载荷。文件名须为 16 位十六进制，经固定 `dir_fd`（`O_NOFOLLOW`）原子写入。

#### Scenario: 严格筛选并安全写出社区草稿
- **WHEN** 显式启用 `--emit-advisories`，审计产出 1 条满足 `HIGH_CONFIDENCE`、`verification_status="PASSED"`、`hallucination_rejected=False`、非空 `verified=True` 引用且对应 `NormalizedFinding` 满足 `checker_id != "single_pass_llm"` 与 `entrypoint_attr != "single_pass_llm"` 的告警，另有曾触发幻觉拒绝、来自 `single_pass_llm`、`NEEDS_REVIEW_UNVERIFIED` 与 `FALSE_POSITIVE` 的条目
- **THEN** `<output_dir>/advisories/` MUST 仅写出第 1 条严格合格告警对应的 Markdown 草稿（含静态数据流证据链、2 分钟核对清单、防御性修复建议与透明度声明，不含非白名单文件源码），动态转义围栏并先脱敏后落盘；`audit_report.md` 与 `audit_report.html` 提供到该草稿的相对索引

#### Scenario: 默认关闭或非法 finding_id 拦截
- **WHEN** 未传 `--emit-advisories`，或导入报告中存在含 `../`、重复 ID 或非十六进制的 `finding_id`，或 `advisories` 目录为符号链接
- **THEN** 默认不生成 `advisories/` 目录；遇到非法 ID 或链接目录 MUST 拒绝写出并抛出 `ReportWriteError`（CLI 退出 5），绝不写出 `<output_dir>/advisories/` 之外的文件

### Requirement: 离线防御性披露与上游反哺打包命令
系统 MUST 提供纯离线、只读输入、零网络的 `yasasa package-disclosure --report <audit_report.json> --output <bundle_dir>` 命令（可选 `--eval-report`、`--upstream-leads`、`--target-root`）。命令 MUST 逐分量校验所有输入与输出路径无符号链接，要求 `--output` 尚不存在且不与输入目录或 `--target-root` 重叠，仅接受受限普通文件与冻结版报告（先校验 `finding_id` 唯一性与引用完整性），全量内存脱敏并经 `contains_unredacted_credential()` 复检后整包暂存单次 `os.rename` 原子发布（`manifest.json` 排除自身），严禁自动提交或含攻击载荷。

#### Scenario: 正常打包严格合格告警、空合格集合、消融摘要与上游线索
- **WHEN** 用户传入冻结 `AuditReport`（含 1 条严格合格 `HIGH_CONFIDENCE` 已验真非 `single_pass_llm` 条目、1 条 `hallucination_rejected=True` 条目与 1 条 `single_pass_llm` 条目；或合格集合为空）、冻结 `EvalReport`、`--upstream-leads` 普通 `.md` 目录与 `--target-root`，`--output` 为独立尚不存在路径
- **THEN** 命令 MUST 以退出码 0 整包原子发布 `<bundle_dir>/`（含 `DISCLOSURE_INDEX.md`、严格合格条目的 `advisories/<16位十六进制finding_id>.md`、`ablation_summary.md`、`upstream_leads/` 脱敏副本与排除自身的 SHA-256 `manifest.json`），零网络请求且不产生半成品目录

#### Scenario: 拒绝草案报告、重复 ID、越界/链接路径或凭据残留
- **WHEN** 输入报告为 `*-draft`、含重复 `finding_id`/孤立 verdict、超大小/非普通文件，或 `--output` 已存在/含祖先符号链接/落入输入或 `--target-root` 内，或 `--upstream-leads` 含符号链接/非 `.md` 文件，或待写出文本经脱敏后仍命中 `contains_unredacted_credential()`
- **THEN** 非法输入或非法路径 MUST 以退出码 2 拒绝且零写入；脱敏复检失败或发布异常 MUST 清理暂存目录并以退出码 5 退出，绝不落盘未脱敏凭据

### Requirement: 主报告离线读取与渲染边界
当前 `AuditReport 1.2` 与目标 `1.3` MUST 能在仅具备报告所需 Python 依赖和随包模板的环境内，从内存中的 JSON 往返解析、脱敏并生成 Markdown 与自包含 HTML。该路径不得加载命令行、运行器、分析流程、模型网关、工具、实验执行与进化组件，不读取原仓、外部规则或配置，不调用引擎或网络。该读取路径不执行报告发布、历史迁移或重新判断。

#### Scenario: 新进程展示当前报告
- **WHEN** 在独立进程的空工作目录中禁止执行组件导入、网络和子进程。分别传入符合 `1.2` 与 `1.3` 的完整脱敏样例，均含 `run_id="0123456789abcdef"`、`run_status="PARTIAL"` 和 `audit_mode="agent"`
- **THEN** JSON 往返保持原语义，Markdown 和 HTML 都能显示该编号、状态、模式和原有用量，保留不完整提示，不写磁盘

#### Scenario: 诊断报告不补造结果
- **WHEN** 输入带 `TIMED_OUT`、未知计数、既有拒绝记录和含模拟凭据的诊断报告
- **THEN** 两种格式均保留超时和未知语义，不将拒绝内容升级为已确认，不输出模拟凭据或可执行标签，不发起重试

#### Scenario: 非法数据或脱敏失败
- **WHEN** 输入未知版本、缺少必要字段，或脱敏器报告失败
- **THEN** 解析或渲染停止，不返回部分正文或未脱敏内容，不回退到运行流程。纯内存接口不增加文件读取、外部等待和自动重试，受限文件入口的现有大小与路径检查继续生效

### Requirement: 可选的独立运行诊断附件
`yasasa audit` 与 `yasasa eval` 仅在显式传入 `--runtime-diagnostics` 时 MUST 于本运行目录原子写入 `runtime_diagnostics.json`，独立版本 `1.0`，沿用报告目录校验、脱敏和顶层 JSON 最后发布规则。六份冻结 Schema 及嵌套记录保持原字节和字段。附件不作为账本、反馈、评分、渲染、披露或缓存输入。

#### Scenario: 默认发布和附件失败
- **WHEN** 省略开关、开启开关或在写出所选附件时遇到链接、脱敏残余、权限错误
- **THEN** 默认文件集不变。开启后在展示文件之后、顶层 JSON 之前发布附件。写出失败退出 5，不留本次新顶层 JSON，不覆盖旧文件。运行期脱敏失败仍立即中止。删除、损坏或孤立的附件不影响 `feedback`、`stats` 或主报告解析

#### Scenario: 报告导入隔离与附件脱敏
- **WHEN** 隔离进程禁止导入网关、流水线和工具，或执行层显式启用附件
- **THEN** 1.0 模型与序列化器位于仅依赖标准库、`pydantic`、`yasasa.security` 的叶模块。读取和渲染无需执行层。`write_reports()` 与 `write_eval_reports()` 仅在展示文件写完后调用可选构建回调，原子发布附件后再发布顶层 JSON
- **AND** 递归脱敏跳过 `Literal` 字段，严格复验并对最终 JSON 执行 `contains_unredacted_credential()`，残余阻止发布

#### Scenario: 零请求审计的完整往返
- **WHEN** 运行目录名为 `0123456789abcdef`，空审计的附件为下例
- **THEN** 严格读写保持相同对象。时间从执行入口到附件采样，阶段之和取同次报告，差值含阶段外时间与向下取整余量。终端另覆盖后续附件和最终 JSON 发布

```json
{
  "schema_version":"1.0","run_id":"0123456789abcdef","kind":"audit",
  "sampled_ms":105,"stage_sum_ms":100,"unattributed_ms":5,
  "dropped_records":0,"sessions":[],"locators":[],"observations":[],
  "requests":[],"cache_events":[],"comparisons":[]
}
```

#### Scenario: 输入限制和容量
- **WHEN** 版本未知、编号与目录不符、出现额外键、布尔冒充计数、负耗时、未知枚举、自由文本或超过 2 MiB 的输入
- **THEN** 独立读取拒绝该附件且不回显内容。采集端最多保留 4,096 条明细且最终 UTF-8 编码总长不超过 `2 * 1024 * 1024` 字节。计入空封套和分隔符，固定预留 128 字节供 `dropped_records`、`sampled_ms`、`stage_sum_ms`、`unattributed_ms` 位数增长。超限舍弃完整记录，更新 `dropped_records` 并复测最终字节数，不拆 JSON、不影响主流程，缺失明细不可视作零

### Requirement: 诊断 1.0 的字段白名单
系统 MUST 严格限制附件为上例全部必填键。`kind` 为 `audit|eval`，`run_id` 为 16 位小写十六进制。仅 eval 的 `stage_sum_ms`、`unattributed_ms` 为 null。审计的 `comparisons` 为空，评测条目由评测规格定义。以下各记录的键全部必填，`?` 表示仅在无相应对象或信息未知时允许 null。计数、毫秒和索引均为严格非负整数，标志为严格布尔。禁止原始提示、源码、工具参数、模型文本、路径、地址、凭据、异常正文和任意附加字典。

#### Scenario: 会话与非会话请求
- **WHEN** 条目分别走 Agent 调查、`single_shot`、`PRE_FILTER` 淘汰、`offline` 或预算跳过
- **THEN** 仅进入 Agent `investigate` 才建一条 `sessions[]`，含命中及进入后预算中止。其余路径含事前预算跳过均无会话。预筛和 `single_shot` 的实际请求以 `session_id=null` 记录，离线和拒发不生成请求

#### Scenario: 父子循环与交付记录
- **WHEN** 写出一次有子调用的审计或回放缓存
- **THEN** `sessions[]` 仅含 `session_id, finding_id, cache_hit, terminated_reason?, attempted_turns, verifier_rejected_once?, hallucination_rejected, status, verification_status, llm_ms, readonly_ms, verifier_ms`。会话号为运行内序号，条目号为 16 位小写十六进制。状态沿用报告枚举，终止沿用循环六种值。回放无本次终止，轮数为零，`had_hallucination_rejection` 为真时 `verifier_rejected_once=true`，为假时后者为 null
- **AND** `locators[]` 仅含 `session_id, locator_id, terminated_reason?, failure_class?, attempted_turns, requests, total_tokens, usage_status, elapsed_ms, degraded, used_fallback_or_mixed`。定位号为运行内序号，未启动时无终止，成功时无失败类别，用量来源沿用 `actual|estimated|mixed|none`
- **AND** `observations[]` 仅含 `session_id, locator_id?, turn, ordinal, tool_name, status_code, truncated, reasons, delivered_chars, elapsed_ms`，以所属循环和轮内序号定位，仅取已注册只读工具与内核状态码。原因是去重的 `LINE_LIMIT|CHAR_LIMIT|ENVELOPE_LIMIT|ITEM_LIMIT|TURN_LIMIT|RESOURCE_LIMIT` 数组。无裁剪为空。回放不生成历史调用明细

#### Scenario: 请求和缓存校验明细
- **WHEN** 同一次运行包含非循环请求、本地会话回放和网关异常
- **THEN** `requests[]` 每次真实发送一项，仅含 `session_id?, locator_id?, call_id, tier, retry_index, fallback_index, max_output_tokens, finish_reason?, failure_class?, prompt_tokens, total_tokens, usage_status, cached_tokens?`。非循环或非定位请求对应编号为 null。逻辑调用号为本地序号，档位为 `fast|strong`，重试按当前端点从零计，回退按实际切换从零计，上限为正整数。结束原因限 `stop|length|tool_calls|content_filter|function_call|other`，单笔来源限 `actual|estimated`，缓存值遵循网关实报规则
- **AND** 失败类别限 `NO_SAME_DOMAIN|INVALID_ARGUMENT|POLICY|TIMEOUT|CONNECTION|RATE_LIMIT|SERVER|EMPTY|LENGTH|PROTOCOL|MAX_STEPS|BUDGET|VERIFIER|OTHER`，成功为 null。所有标识均由内核分配，不接收上游自报文本
- **AND** `cache_events[]` 仅含 `session_id?, stage, event, error_class?`。阶段限 `PRE_FILTER|CRITIC|OTHER`，事件限 `MISS|HIT|STORED|EXCLUDED|READ_INVALID|WRITE_INVALID`，仅校验失败记录 `tuple_type|invalid_json|schema`。坏行只发 `READ_INVALID`，不再发 `MISS`。附件不包含任何缓存载荷或可反查的请求键

### Requirement: 审计 CLI 的 rule-overlay 开关与运行期产物发布
`yasasa audit` MUST 提供 `--rule-overlay off|auto`（默认 `off`）与 `--recon-max-steps`（`1..12`，默认 `6`）。当启用 `auto` 且产出通过验真的 `rule_overlay_v1` 时，`write_reports()` MUST 通过可选叶回调在 `run_dir.mkdir(exist_ok=False)` 与展示文件之后、顶层 `audit_report.json` 发布之前原子写出 `<output_dir>/<run_id>/rule_overlay.json`（经符号链接检查、脱敏与 `contains_unredacted_credential()` 复检）；6 份冻结报告 Schema 字节 SHA-256 与 `test_report_imports.py` 隔离边界保持不变。

#### Scenario: 默认关闭不改变输出文件集与终端格式
- **WHEN** 执行 `yasasa audit <target> --output <root>` 且未传 `--rule-overlay`
- **THEN** 运行目录 MUST 不生成 `rule_overlay.json`，终端与报告文件集与变更前完全一致

#### Scenario: 启用 auto 发布 rule_overlay.json 并摘要统计或回退原因
- **WHEN** 执行 `yasasa audit <target> --output <root> --rule-overlay auto` 且 Stage 0 成功产出 overlay（或触发 `FALLBACK_BASE`）
- **THEN** 成功时 `<output_dir>/<run_id>/rule_overlay.json` MUST 在 `audit_report.json` 之前原子发布且不含未脱敏凭据；终端摘要 MUST 输出 overlay 状态、各分类条数（`sources`/`sinks`/`sanitizers`/`entrypoints`）或回退原因；若写出 `rule_overlay.json` 失败 MUST 优先退出 5 且不留本次新顶层 `audit_report.json`

#### Scenario: 非法 CLI 参数前置拦截
- **WHEN** 用户传入 `--rule-overlay invalid` 或 `--recon-max-steps 0` / `--recon-max-steps 99`
- **THEN** CLI MUST 在启动扫描前以退出码 2 拒绝且终端不回显凭据

### Requirement: 内存可见性观测指标不破坏诊断 1.0 契约
系统 MUST 在保持 `runtime_diagnostics.json 1.0`（`extra="forbid"`）与 6 份冻结报告 Schema 逐字节零改动的前提下，通过内存只读 `VisibilityMetrics` 统计 Change 10a 可见性与脱敏指标：`staging_excluded_source_files`、`tool_empty_result_counts`、`redacted_lines_count` 与 `redacted_files_count`，并挂载于 `AuditPipeline.last_visibility_metrics` 供调用方与诊断汇总使用。

#### Scenario: 保持 runtime_diagnostics.json 1.0 严格契约不变
- **WHEN** 启用 `--runtime-diagnostics` 运行审计并通过 `read_runtime_diagnostics()` 读取产出文件
- **THEN** 文件仍为严格 `schema_version="1.0"` 且不含任何新增键；`pipeline.last_visibility_metrics` 准确反映被排除源码数、只读工具空结果计数与脱敏行/文件计数

### Requirement: `agent` 模式独立 Sidecar `caseboard.json` 与 `review_queue.md` 发布
启用 `--audit-profile agent` 时，系统 MUST 在运行目录原子发布独立、经 `redaction_v4` 双端脱敏的 `caseboard.json`（`caseboard_v1`）与 `review_queue.md`（仅列出待人工复核的 `CONFIRMED`/`NEEDS_REVIEW` 条目与检查清单）。`caseboard.json` MUST 保留全部假设（含 `DROPPED_SINGLE_CAP`、`DROPPED_GLOBAL_BUDGET`、`DROPPED_DEDUP`）与 `unselected_signals`。

#### Scenario: Sidecar 原子落盘且不含未脱敏凭据
- **WHEN** `--audit-profile agent` 完成运行（含触发 `DROPPED_DEDUP` 与含测试哨兵凭据的源码片段）
- **THEN** `caseboard.json` 与 `review_queue.md` 均存在、经 `contains_unredacted_credential()` 复核通过，`caseboard.json` 包含 `DROPPED_DEDUP` 记录而 `review_queue.md` 仅列出活跃待复核项

### Requirement: `audit_report.json 1.2` 活跃假设映射与披露透明度声明
在 `agent` 模式下，系统 MUST 仅将活跃结果态假设（`CONFIRMED`/`NEEDS_REVIEW`/`DISPROVED`）映射进冻结 `audit_report.json 1.2`：`origin == "pivot"` 使用 `checker_id="agent_pivot"`，其余非原引擎/fallback 独立假设使用 `checker_id="agent_hypothesis"`，`hops` 允许为 `[]`；`DROPPED_*` 仅保留在 `caseboard.json`。`src/yasasa/report/_advisory.py` MUST 针对 `agent_hypothesis` 与 `agent_pivot` 输出明确的自主假设驱动通道透明度声明。

#### Scenario: 披露草稿准确标注通道来源
- **WHEN** 一条 `checker_id="agent_pivot"` 且 `verification_status="PASSED"` 的 `HIGH_CONFIDENCE` 发现通过 `render_advisory_markdown()` 渲染
- **THEN** 草稿顶部透明说明明确注明来自自主假设派生调查通道（不含 exploit/payload），且不误标为静态污点分析或 `deterministic_sink_fallback`

### Requirement: CLI `--audit-profile` 与可覆盖子开关
`yasasa audit` 与 `src/yasasa/config.py` MUST 支持 `--audit-profile default|agent`、`--map-model-tier fast|strong`、`--enable-falsifier` 与 `--no-early-stop`，所有开关均支持独立覆盖且严格保持 `doctor --config` 对 `_STRICT_BOOL_KEYS` 与混合 YAML 的一致校验。

#### Scenario: `doctor --config` 严格校验新增环境变量
- **WHEN** 设置非法环境变量 `YASASA_ENABLE_FALSIFIER=maybe` 后执行 `yasasa doctor --config`
- **THEN** 命令以配置校验错误失败且不泄露任何密钥值
