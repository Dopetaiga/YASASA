# Spec Delta

## MODIFIED Requirements

### Requirement: 配置优先级与离线自检
系统 MUST 逐项按 `CLI > 环境变量 > YAML > 默认值` 合并配置。`yasasa doctor` 支持 `--language`，默认离线检查本地工具、执行权限、对应语言规则包与配置结构（JS/TS 不要求 `uast4py`），仅显式 `--check-api` 且本地全过时才允许网络探测。`doctor --config` MUST 委托拆分整数与字符串实验字段的加载器兼容混合 YAML（含 `proposer_mode`、`evolve_agent_max_steps`、`rule_overlay_mode`、`recon_max_steps` 与 4 项预算键），保持 `extra="forbid"` 拒绝未知字段并脱敏校验错误。支持 CLI 端点覆盖，且每次执行 `yasa` 须使用独立临时 `cwd` 与最小环境变量白名单。

#### Scenario: 默认或显式离线自检
- **WHEN** 本地依赖可用，未设置云端 Key，用户执行 `doctor`、`doctor --offline` 或 `doctor --language typescript`
- **THEN** CLI MUST 输出本地检查结果并以 0 退出，JS/TS 模式下跳过 `uast4py` 必选校验并校验 `js_ts_mvp_cwe.json`，标记网络检查已跳过，不发请求，原仓及调用者目录均无新增 `logs/`

#### Scenario: 使用混合审计与实验配置 YAML 运行自检
- **WHEN** 用户传入同时包含 `fast`/`strong`、`sink_fallback_mode`、`max_fallback_candidates`、`rule_overlay_mode`、`recon_max_steps`、`proposer_mode`、`evolve_agent_max_steps` 与 4 项预算键的配置文件及对应 `YASASA_*` 环境变量运行 `yasasa doctor --config <yaml>`
- **THEN** CLI MUST 按整数与字符串字段集合精确拆分校验，不因字符串型 `proposer_mode` 或 `rule_overlay_mode` 触发整数解析错误或 `extra_forbidden`；若含未知字段或非法值（如 `bool`、`0` 或未知 `rule_overlay_mode`）MUST 以退出码 2 拒绝且终端不回显凭据

#### Scenario: 显式检查本地兼容端点
- **WHEN** 用户执行 `doctor --check-api`，通过 CLI 参数指定免鉴权本地端点覆盖环境变量或 YAML；或本地工具/规则检查失败同时传入 `--check-api`
- **THEN** 本地检查通过时 CLI MUST 只探测 CLI 指定端点（以无源码探活方式）并以 0/2 反映结果；本地检查任一项失败时 MUST 在发出任何网络请求前中止并以 2 退出

#### Scenario: 依赖缺失或参数冲突
- **WHEN** Python 模式下 `uast4py` 不可执行、`yasa` 不可执行、规则或配置结构无效，或同时指定 `--offline` 与 `--check-api`
- **THEN** CLI MUST 在发出请求前列出脱敏失败项和修复提示，以 2 退出

## ADDED Requirements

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
