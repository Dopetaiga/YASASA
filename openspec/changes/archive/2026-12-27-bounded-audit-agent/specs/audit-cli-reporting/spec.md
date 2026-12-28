# Spec Delta

## MODIFIED Requirements

### Requirement: 配置优先级与离线自检
系统 MUST 逐项按 `CLI > 环境变量 > YAML > 默认值` 合并配置。`yasa-agent doctor` 默认离线检查 Linux/WSL2 本地工具、执行权限、规则包完整性与配置结构，只有显式 `--check-api` 且本地检查全部通过时才允许真实网络探测。`doctor --config` MUST 复用精确 4 项实验预算字段拆分逻辑兼容混合 YAML，同时保持 `extra="forbid"` 拒绝未知字段并脱敏配置校验错误。支持通过 CLI 参数（`--fast-base-url`、`--fast-model`、`--strong-base-url`、`--strong-model`）显式覆盖探测端点。每次执行 `yasa`（含探测与扫描）必须指定独立可写临时 `cwd` 并使用最小环境变量白名单。

#### Scenario: 默认或显式离线自检
- **WHEN** 本地依赖可用，未设置云端 Key，用户执行 `doctor` 或 `doctor --offline`
- **THEN** CLI MUST 输出本地检查结果并以 0 退出，标记网络检查已跳过，不发请求，原仓及调用者目录均无新增 `logs/`

#### Scenario: 使用混合审计与实验配置 YAML 运行自检
- **WHEN** 用户传入同时包含 `fast`/`strong`、`reasoning_effort` 与 4 项 `eval_max_*`/`evolve_max_*` 字段的配置文件运行 `yasa-agent doctor --config <yaml>`
- **THEN** CLI MUST 精确拆分并校验配置，不因合法实验预算字段触发 `extra_forbidden`；若含真正未知字段或非法值 MUST 以退出码 2 拒绝且终端错误不回显凭据

#### Scenario: 显式检查本地兼容端点
- **WHEN** 用户执行 `doctor --check-api`，通过 CLI 参数指定免鉴权本地端点覆盖环境变量或 YAML；或本地工具/规则检查失败同时传入 `--check-api`
- **THEN** 本地检查通过时 CLI MUST 只探测 CLI 指定端点（以无源码探活方式）并以 0/2 反映结果；本地检查任一项失败时 MUST 在发出任何网络请求前中止并以 2 退出

#### Scenario: 依赖缺失或参数冲突
- **WHEN** `uast4py` 不可执行、规则或配置结构无效，或同时指定 `--offline` 与 `--check-api`
- **THEN** CLI MUST 在发出请求前列出脱敏失败项和修复提示，以 2 退出

### Requirement: 审计输出与退出码
系统 MUST 支持 `yasa-agent audit <target_path> --output <report_dir>`，并支持 `--audit-mode`、`--critic-max-steps` 与默认关闭的 `--emit-advisories`。在写出任何文件（包括 `CONFIG_ERROR` 诊断报告）之前，系统 MUST 独立校验输出根目录：允许操作系统级标准祖先软链（如 `/var`），但 MUST 拒绝 `output_dir` 自身为符号链接或解析后落入目标仓内，确保原目标仓指纹全程零变化。退出码为 0 完整成功、1 内部错误、2 配置或依赖错误、3 引擎失败或超时或输出非法、4 部分完成或预算熔断、5 输出写入失败。

#### Scenario: 运行完成或异常终止
- **WHEN** 命令得到运行状态且报告成功写出
- **THEN** CLI MUST 将 `COMPLETED` 映射到 0（与告警数无关），`CONFIG_ERROR` 映射到 2，`ENGINE_ERROR`、`TIMED_OUT`、`INVALID_OUTPUT` 映射到 3，`PARTIAL` 映射到 4，未归类内部错误退出 1

#### Scenario: 输出目录落入目标仓内被前置拦截
- **WHEN** 用户将 `--output` 指向目标仓库目录或其子目录，或 `--output` 自身为符号链接
- **THEN** CLI MUST 在写入任何报告或诊断文件前拒绝该输出目录并以退出码 2 退出，不得在目标仓内创建目录或诊断报告，原仓完整指纹保持不变

#### Scenario: 报告目录不可写
- **WHEN** 合法输出目录内任一报告或草稿文件写入失败
- **THEN** CLI MUST 优先退出 5，在终端保留原运行状态和脱敏错误说明，不宣称输出完整

### Requirement: 可机读结构化结果导出
系统 MUST 分离历史 `1.0` 报告读取兼容与新版 `1.1` 报告写出契约，保持 `artifacts/schemas/audit_report_v1.0.schema.json` 不变。新版 `AuditReport` 开发期默认输出 `"1.1-draft"`，要求显式 `audit_mode`、`NormalizedFinding.sink_rule`（可选）与条目级元数据-only `investigation_trace`；离线回归与 WSL2 真 YASA 双必过门禁全部 `PASSED` 后、归档前冻结为 `"1.1"` 并导出 `artifacts/schemas/audit_report_v1.1.schema.json`。读取历史 `"1.0"` 报告时不得将其误标为 `audit_mode="agent"`。

#### Scenario: 完整结果或诊断报告往返
- **WHEN** 下游通过统一入口分别读取历史 `"1.0"` JSON 报告与新版 `"1.1"` JSON 报告并往返序列化
- **THEN** `"1.0"` 报告 MUST 保持原结构且不附加虚假 `audit_mode="agent"`；`"1.1"` 根对象 MUST 保留全部既有字段、`audit_mode`、`NormalizedFinding.sink_rule` 与每条 `AuditVerdict.investigation_trace`（单次或跳过阶段为空列表）。启动失败导致的未知值按契约为 `null` 并在诊断解释

#### Scenario: 归档前独立冻结 1.1 契约并复跑全量回归
- **WHEN** 离线确定性回归 6.1 与 WSL2 真 YASA 集成 6.2 均实际执行、全部 `PASSED` 且 0 skipped
- **THEN** 6.4 将 `AuditReport` 默认写出版本冻结为 `"1.1"`，导出 `artifacts/schemas/audit_report_v1.1.schema.json`，并复跑模型、报告、敏感哨兵与评测打分器完整回归确认往返与冻结校验全部通过

## ADDED Requirements

### Requirement: 面向开源社区的防御性披露草稿导出
系统 MUST 在 `yasa-agent audit` 提供默认关闭的 `--emit-advisories` 选项。仅当显式启用时，系统在 `<output_dir>/advisories/<finding_id>.md` 为严格合格的高置信已验真非 `single_pass_llm` 告警生成脱敏防御性草稿，严禁自动提交或含攻击载荷。文件名须为 16 位十六进制，经固定 `dir_fd`（`O_NOFOLLOW`）原子写入。

#### Scenario: 严格筛选并安全写出社区草稿
- **WHEN** 显式启用 `--emit-advisories`，审计产出 1 条满足 `HIGH_CONFIDENCE`、`verification_status="PASSED"`、`hallucination_rejected=False`、非空 `verified=True` 引用且对应 `NormalizedFinding` 满足 `checker_id != "single_pass_llm"` 与 `entrypoint_attr != "single_pass_llm"` 的告警，另有曾触发幻觉拒绝、来自 `single_pass_llm`、`NEEDS_REVIEW_UNVERIFIED` 与 `FALSE_POSITIVE` 的条目
- **THEN** `<output_dir>/advisories/` MUST 仅写出第 1 条严格合格告警对应的 Markdown 草稿（含静态数据流证据链、2 分钟核对清单、防御性修复建议与透明度声明，不含非白名单文件源码），动态转义围栏并先脱敏后落盘；`audit_report.md` 与 `audit_report.html` 提供到该草稿的相对索引

#### Scenario: 默认关闭或非法 finding_id 拦截
- **WHEN** 未传 `--emit-advisories`，或导入报告中存在含 `../`、重复 ID 或非十六进制的 `finding_id`，或 `advisories` 目录为符号链接
- **THEN** 默认不生成 `advisories/` 目录；遇到非法 ID 或链接目录 MUST 拒绝写出并抛出 `ReportWriteError`（CLI 退出 5），绝不写出 `<output_dir>/advisories/` 之外的文件
