## MODIFIED Requirements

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
