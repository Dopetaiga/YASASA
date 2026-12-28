# Spec Delta

## MODIFIED Requirements

### Requirement: 配置优先级与离线自检
系统 MUST 逐项按 `CLI > 环境变量 > YAML > 默认值` 合并配置。`yasa-agent doctor` 支持 `--language`（`auto`/`python`/`javascript`/`typescript`，默认 `auto`），默认离线检查 Linux/WSL2 本地工具、执行权限、对应语言规则包完整性与配置结构（JS/TS 模式下不要求 `uast4py`），只有显式 `--check-api` 且本地检查全部通过时才允许真实网络探测。`doctor --config` MUST 复用精确 4 项实验预算字段拆分逻辑兼容混合 YAML，同时保持 `extra="forbid"` 拒绝未知字段并脱敏配置校验错误。支持通过 CLI 参数（`--fast-base-url`、`--fast-model`、`--strong-base-url`、`--strong-model`）显式覆盖探测端点。每次执行 `yasa`（含探测与扫描）必须指定独立可写临时 `cwd` 并使用最小环境变量白名单。

#### Scenario: 默认或显式离线自检
- **WHEN** 本地依赖可用，未设置云端 Key，用户执行 `doctor`、`doctor --offline` 或 `doctor --language typescript`
- **THEN** CLI MUST 输出本地检查结果并以 0 退出，JS/TS 模式下跳过 `uast4py` 必选校验并校验 `js_ts_mvp_cwe.json`，标记网络检查已跳过，不发请求，原仓及调用者目录均无新增 `logs/`

#### Scenario: 使用混合审计与实验配置 YAML 运行自检
- **WHEN** 用户传入同时包含 `fast`/`strong`、`reasoning_effort` 与 4 项 `eval_max_*`/`evolve_max_*` 字段的配置文件运行 `yasa-agent doctor --config <yaml>`
- **THEN** CLI MUST 精确拆分并校验配置，不因合法实验预算字段触发 `extra_forbidden`；若含真正未知字段或非法值 MUST 以退出码 2 拒绝且终端错误不回显凭据

#### Scenario: 显式检查本地兼容端点
- **WHEN** 用户执行 `doctor --check-api`，通过 CLI 参数指定免鉴权本地端点覆盖环境变量或 YAML；或本地工具/规则检查失败同时传入 `--check-api`
- **THEN** 本地检查通过时 CLI MUST 只探测 CLI 指定端点（以无源码探活方式）并以 0/2 反映结果；本地检查任一项失败时 MUST 在发出任何网络请求前中止并以 2 退出

#### Scenario: 依赖缺失或参数冲突
- **WHEN** Python 模式下 `uast4py` 不可执行、`yasa` 不可执行、规则或配置结构无效，或同时指定 `--offline` 与 `--check-api`
- **THEN** CLI MUST 在发出请求前列出脱敏失败项和修复提示，以 2 退出

### Requirement: 审计输出与退出码
系统 MUST 支持 `yasa-agent audit <target_path> --output <report_dir>`，并支持 `--language`（`auto`/`python`/`javascript`/`typescript`）、`--shard-by-subdir`、`--audit-mode`、`--critic-max-steps` 与默认关闭的 `--emit-advisories`。在写出任何文件（包括 `CONFIG_ERROR` 诊断报告）之前，系统 MUST 独立校验输出根目录：允许操作系统级标准祖先软链（如 `/var`），但 MUST 拒绝 `output_dir` 自身为符号链接或解析后落入目标仓内，确保原目标仓指纹全程零变化。退出码为 0 完整成功、1 内部错误、2 配置或依赖错误、3 引擎失败或超时或输出非法、4 部分完成或预算熔断、5 输出写入失败。

#### Scenario: 运行完成或异常终止
- **WHEN** 命令得到运行状态且报告成功写出（含 JS/TS 审计或 `--shard-by-subdir` 分片审计）
- **THEN** CLI MUST 将 `COMPLETED` 映射到 0（与告警数无关），`CONFIG_ERROR` 映射到 2，`ENGINE_ERROR`、`TIMED_OUT`、`INVALID_OUTPUT` 映射到 3，`PARTIAL`（含单分片超时）映射到 4，未归类内部错误退出 1

#### Scenario: 输出目录落入目标仓内被前置拦截
- **WHEN** 用户将 `--output` 指向目标仓库目录或其子目录，或 `--output` 自身为符号链接
- **THEN** CLI MUST 在写入任何报告或诊断文件前拒绝该输出目录并以退出码 2 退出，不得在目标仓内创建目录或诊断报告，原仓完整指纹保持不变

#### Scenario: 报告目录不可写
- **WHEN** 合法输出目录内任一报告或草稿文件写入失败
- **THEN** CLI MUST 优先退出 5，在终端保留原运行状态和脱敏错误说明，不宣称输出完整
