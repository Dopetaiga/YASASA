# Spec Delta

## Purpose

提供简洁、可脚本化的命令行入口（`yasa-agent`）与自包含 Markdown / 静态 HTML 审计报告渲染能力，使本地 WSL2 开发者与后续远端 Linux 服务器上的复现者能够一键完成单仓静态安全审计并审阅高置信结果与成本账单。

## ADDED Requirements

### Requirement: 配置优先级与离线自检
系统 MUST 逐项按 `CLI > 环境变量 > YAML > 默认值` 合并配置。`yasa-agent doctor` 默认离线检查 Linux/WSL2 本地工具、执行权限、规则包完整性与配置结构，只有显式 `--check-api` 允许真实网络探测。每次执行 `yasa`（含探测与扫描）必须指定独立可写临时 `cwd`。

#### Scenario: 默认或显式离线自检
- **WHEN** 本地依赖可用，未设置云端 Key，用户执行 `doctor` 或 `doctor --offline`
- **THEN** CLI MUST 输出本地检查结果并以 0 退出，标记网络检查已跳过，不发请求，原仓及调用者目录均无新增 `logs/`

#### Scenario: 显式检查本地兼容端点
- **WHEN** 用户执行 `doctor --check-api`，CLI 指定免鉴权本地端点，环境变量或 YAML 指向其他端点
- **THEN** CLI MUST 只探测 CLI 指定端点，不要求真实云端 Key，报告脱敏结果，成功退出 0，连通检查失败退出 2

#### Scenario: 依赖缺失或参数冲突
- **WHEN** `uast4py` 不可执行、规则或配置结构无效，或同时指定 `--offline` 与 `--check-api`
- **THEN** CLI MUST 在发出请求前列出失败项和修复提示，以 2 退出

### Requirement: 审计输出与退出码
系统 MUST 支持 `yasa-agent audit <target_path> --output <report_dir>`，将报告写入目标外目录并打印脱敏摘要（条目数、解析失败数、Token、耗时）。退出码为 0 完整成功、1 内部错误、2 配置或依赖错误、3 引擎失败或超时或输出非法、4 部分完成或预算熔断、5 输出写入失败。

#### Scenario: 运行完成或异常终止
- **WHEN** 命令得到运行状态且报告成功写出
- **THEN** CLI MUST 将 `COMPLETED` 映射到 0（与告警数无关），`CONFIG_ERROR` 映射到 2，`ENGINE_ERROR`、`TIMED_OUT`、`INVALID_OUTPUT` 映射到 3，`PARTIAL` 映射到 4，未归类内部错误退出 1

#### Scenario: 报告目录不可写
- **WHEN** 任一报告文件写入失败
- **THEN** CLI MUST 优先退出 5，在终端保留原运行状态和脱敏错误说明，不宣称输出完整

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
系统 MUST 以 `AuditReport` 作为 `audit_report.json` 唯一对外版本化根对象。开发期使用 `schema_version: "1.0-draft"`，Change 1 离线回归及本地 WSL2 真实 YASA 集成验收通过后、归档前冻结为 `"1.0"`。可选在线实验不阻塞冻结。

#### Scenario: 完整结果或诊断报告往返
- **WHEN** 下游按对应 JSON Schema 读取并用 Pydantic v2 往返序列化报告
- **THEN** 根对象 MUST 保留 `schema_version`、`run_id`、`created_at`、`app_version`、`yasa_version`、`target_repo_name`、`repo_fingerprint`、脱敏 `config_fingerprint`、`rule_manifest`、`playbook_hashes`、`run_status`、`scan_diagnostics`、`findings`、`slices_summary`、`verdicts`、`telemetry`。规则哈希位于 `rule_manifest.rule_bundle_hash`，各阶段模板哈希位于 `playbook_hashes`。启动失败导致的未知值按契约为 `null` 并在诊断解释
