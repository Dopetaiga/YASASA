# Spec Delta

## MODIFIED Requirements

### Requirement: 配置优先级与离线自检
系统 MUST 逐项按 `CLI > 环境变量 > YAML > 默认值` 合并配置。`yasa-agent doctor` 支持 `--language`，默认离线检查本地工具、执行权限、对应语言规则包与配置结构（JS/TS 不要求 `uast4py`），仅显式 `--check-api` 且本地全过时才允许网络探测。`doctor --config` MUST 委托拆分整数与字符串实验字段的加载器兼容混合 YAML（含 `proposer_mode`、`evolve_agent_max_steps` 与 4 项预算键），保持 `extra="forbid"` 拒绝未知字段并脱敏校验错误。支持 CLI 端点覆盖，且每次执行 `yasa` 须使用独立临时 `cwd` 与最小环境变量白名单。

#### Scenario: 默认或显式离线自检
- **WHEN** 本地依赖可用，未设置云端 Key，用户执行 `doctor`、`doctor --offline` 或 `doctor --language typescript`
- **THEN** CLI MUST 输出本地检查结果并以 0 退出，JS/TS 模式下跳过 `uast4py` 必选校验并校验 `js_ts_mvp_cwe.json`，标记网络检查已跳过，不发请求，原仓及调用者目录均无新增 `logs/`

#### Scenario: 使用混合审计与实验配置 YAML 运行自检
- **WHEN** 用户传入同时包含 `fast`/`strong`、`sink_fallback_mode`、`max_fallback_candidates`、`proposer_mode`、`evolve_agent_max_steps` 与 4 项预算键的配置文件及对应 `YASA_AGENT_*` 环境变量运行 `yasa-agent doctor --config <yaml>`
- **THEN** CLI MUST 按整数与字符串字段集合精确拆分校验，不因字符串型 `proposer_mode` 触发整数解析错误或 `extra_forbidden`；若含未知字段或非法值（如 `bool` 或 `0`）MUST 以退出码 2 拒绝且终端不回显凭据

#### Scenario: 显式检查本地兼容端点
- **WHEN** 用户执行 `doctor --check-api`，通过 CLI 参数指定免鉴权本地端点覆盖环境变量或 YAML；或本地工具/规则检查失败同时传入 `--check-api`
- **THEN** 本地检查通过时 CLI MUST 只探测 CLI 指定端点（以无源码探活方式）并以 0/2 反映结果；本地检查任一项失败时 MUST 在发出任何网络请求前中止并以 2 退出

#### Scenario: 依赖缺失或参数冲突
- **WHEN** Python 模式下 `uast4py` 不可执行、`yasa` 不可执行、规则或配置结构无效，或同时指定 `--offline` 与 `--check-api`
- **THEN** CLI MUST 在发出请求前列出脱敏失败项和修复提示，以 2 退出

### Requirement: 审计输出与退出码
系统 MUST 支持 `yasa-agent audit <target_path> --output <report_dir>`，提供 `--language`、`--shard-by-subdir`、`--sink-fallback`（`timeout_only`/`auto`/`always`/`off`）、`--max-fallback-candidates`、`--audit-mode`、`--critic-max-steps` 与 `--emit-advisories`；`evolve` 支持 `--proposer-mode`（`agent`/`deterministic`）与 `--evolve-agent-max-steps`。写出任何文件前 MUST 拒绝链接或落入目标仓内的 `output_dir`。退出码为 0 成功、1 内部错误、2 配置错误、3 引擎失败/超时、4 部分完成、5 写入失败。

#### Scenario: 运行完成或异常终止
- **WHEN** 命令得到运行状态且报告成功写出（含双通道 `--sink-fallback`、JS/TS 审计、`--shard-by-subdir` 或 `--proposer-mode agent` 进化）
- **THEN** CLI MUST 将 `COMPLETED` 映射到 0（与告警数无关），`CONFIG_ERROR` 映射到 2，`ENGINE_ERROR`、`TIMED_OUT`、`INVALID_OUTPUT` 映射到 3，`PARTIAL`（含单分片/全量超时补盲）映射到 4，未归类内部错误退出 1；既有 `AuditReport 1.0/1.1`、`EvalReport 1.0`、`EvolutionRunReport 1.0` 冻结 Schema 保持字节级零破坏兼容

#### Scenario: 输出目录落入目标仓内被前置拦截
- **WHEN** 用户将 `--output` 指向目标仓库目录或其子目录，或 `--output` 自身为符号链接
- **THEN** CLI MUST 在写入任何报告或诊断文件前拒绝该输出目录并以退出码 2 退出，不得在目标仓内创建目录或诊断报告，原仓完整指纹保持不变

#### Scenario: 报告目录不可写
- **WHEN** 合法输出目录内任一报告或草稿文件写入失败
- **THEN** CLI MUST 优先退出 5，在终端保留原运行状态和脱敏错误说明，不宣称输出完整
