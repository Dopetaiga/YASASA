## ADDED Requirements

### Requirement: 受控 opt-in 的 `rule_overlay_include_entrypoints` 入口合并
系统 MUST 在 `src/yasasa/config.py` 新增严格布尔配置 `rule_overlay_include_entrypoints: StrictBool = False`（纳入 `_STRICT_BOOL_KEYS`），并在 `state_machine.py` 的 `MAP` 与 `RECON` 合并处透传至 `merge_rule_overlay(..., include_entrypoints=...)`。默认 `False` 逐字节兼容既有行为；开启 `True` 时保留 YASA 入口结构、锚点校验、数量上限与缓存隔离。

#### Scenario: 默认关闭保持逐字节兼容
- **WHEN** 未设置 `rule_overlay_include_entrypoints`（默认 `False`），`MAP` 或 `RECON` 产出含 `entrypoints` 的 `rule_overlay_v1`
- **THEN** 合并后的 `RuleBundle` 中 `entrypoints` 列表 MUST 不包含新增自定义入口，所有入口计入 `skipped_entrypoints`，`effective_rule_bundle_hash` 与既有实现逐字节一致，且 `MAP`/`RECON` 缓存键省略 `include_entrypoints`

#### Scenario: 显式开启输出受校验的 YASA 入口对象并隔离缓存
- **WHEN** 设置 `rule_overlay_include_entrypoints=True`（YAML/环境变量/`--overlay-entrypoints`），且 `MAP` 或 `RECON` 产出通过 `RuleOverlayVerifier` 校验的 `entrypoints`（如 `file_path="deploy/docker/mcp_bridge.py"`, `func_name="handle_request"`, `kind="MCP"`）
- **THEN** 合并产物 MUST 包含 `{"attribute": "MCP", "filePath": "/deploy/docker/mcp_bridge.py", "functionName": "handle_request"}`，`skipped_entrypoints` 不含该项，若存在未授权路径或越界锚点仍被 `RuleOverlayVerifier` 拒绝，且 `MAP`/`RECON` 缓存键因纳入 `include_entrypoints=True` 而与关闭态隔离

#### Scenario: 环境变量与混合 YAML 严格布尔校验
- **WHEN** 通过 `YASASA_RULE_OVERLAY_INCLUDE_ENTRYPOINTS=true` 启用，或传入非法值 `yes`/`2`/非布尔值
- **THEN** 合法布尔字符串（`true`/`false`/`1`/`0`）正常生效；非法值在 `load_config` 与 `doctor --config` 中 MUST 以退出码 2 拒绝且不回显敏感信息
