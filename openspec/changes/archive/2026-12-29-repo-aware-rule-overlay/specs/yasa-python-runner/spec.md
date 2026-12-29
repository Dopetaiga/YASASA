# Spec Delta

## MODIFIED Requirements

### Requirement: 规则配置加载与版本指纹
系统 MUST 从版本化可变资产层按生效语言加载默认规则包（Python 默认 `artifacts/rules/python_mvp_cwe.json` 含 `urllib3`/`aiohttp` 实战 Sink；JS/TS 默认 `artifacts/rules/js_ts_mvp_cwe.json`）或用户显式指定的一个或多个规则文件，合并其中的 `sources`、`sinks`、`sanitizers` 与 `entrypoints`，并计算归一化规则集合的确定性 SHA-256 指纹。执行器（含分片扫描）MUST 支持接收可选的已合并运行期 `RuleBundle`（`rule_bundle_override`）以注入经 Stage 0 验真的 `rule_overlay.json`，而不改写 `artifacts/rules/` 或在 `rule_manifest.rule_files` 泄漏宿主临时路径。

#### Scenario: 合并默认 MVP 规则包与自定义规则文件
- **WHEN** 扫描同时启用对应语言内置 CWE-78/22/918 规则包与用户追加的规则文件
- **THEN** 系统 MUST 生成合法的合并后 `ruleConfigFile` 传给 YASA，并在运行结果中输出 `rule_manifest.rule_bundle_hash`

#### Scenario: 注入经 Stage 0 验真的运行期 overlay 规则包
- **WHEN** `run_scan()` 或 `run_sharded_scan()` 接收到由 `merge_rule_overlay()` 生成的 `rule_bundle_override`
- **THEN** 执行器 MUST 直接将该规范排序去重后的 `merged_rules` 写入隔离临时 `work_dir/merged_rules.json` 传给 YASA，`rule_manifest.rule_bundle_hash` MUST 等于 `effective_rule_bundle_hash`，`rule_manifest.rule_files` 仅记录逻辑标识（如 `"rule_overlay.json"`，不含宿主临时目录绝对路径），且 `artifacts/rules/` 文件字节保持不变

#### Scenario: 规则 JSON 结构非法
- **WHEN** 输入规则文件存在 JSON 语法错误或缺少必需字段（如 `checkerIds`）
- **THEN** 系统 MUST 拒绝启动 YASA 并返回包含具体文件路径与字段校验信息的错误
