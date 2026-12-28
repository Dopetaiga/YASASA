# 主报告发布与独立展示

## MODIFIED Requirements

### Requirement: 审计输出与退出码
系统 MUST 支持 `yasa-agent audit <target_path> --output <root>`。`<root>` 为输出根目录，`output_dir` 为本次新建的 `<root>/<run_id>/`，报告及其相对附件均以此目录为准。保留 `--max-tools-per-turn`（`1..16`，默认 `8`）与三态 `--enable-locator` / `--no-locator`（缺省不覆盖环境变量或 YAML）；`eval` 支持 6 路 `--baseline` 与 `--round-n-rule`；`evolve` 支持 `--proposer-mode` 与 `--evolve-agent-max-steps`。写出前 MUST 拒绝链接或落入目标仓内的根目录或运行目录。退出码为 0 成功、1 内部错误、2 配置错误、3 引擎失败/超时、4 部分完成、5 写入失败。

#### Scenario: 运行完成或异常终止
- **WHEN** 命令得到运行状态且报告成功写出（含双通道 `--sink-fallback`、JS/TS 审计、`--shard-by-subdir`、`--max-tools-per-turn`、`--enable-locator` 或 `--proposer-mode agent` 进化）
- **THEN** CLI MUST 将 `COMPLETED` 映射到 0（与告警数无关），`CONFIG_ERROR` 映射到 2，`ENGINE_ERROR`、`TIMED_OUT`、`INVALID_OUTPUT` 映射到 3，`PARTIAL`（含单分片/全量超时补盲）映射到 4，未归类内部错误或运行期脱敏异常退出 1。六份历史冻结 Schema 的 SHA-256 均保持不变

#### Scenario: 通过 CLI 控制单轮工具上限与三态分层定位开关
- **WHEN** 用户执行 `yasa-agent audit <target> --output <dir> --max-tools-per-turn 6 --enable-locator`，或省略开关以保留 YAML 中的 `enable_fast_locator: true`，或传入非法值 `--max-tools-per-turn 0` / `99`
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

## ADDED Requirements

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
