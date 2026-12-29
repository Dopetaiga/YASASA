# Spec Delta

## ADDED Requirements

### Requirement: 运行期 rule_overlay 缓存隔离与 RULE_RECON 复验
当非空 Stage 0 `rule_overlay_v1` 生效时，系统 MUST 将 `rule_overlay_hash` 额外纳入规范缓存键的 `prompt_params_hash` 并基于合并后规则计算 `finding_rule_hash`；`rule_overlay_mode="off"` 或回退至基础规则包时 MUST 省略 `rule_overlay_hash` 以保持既有缓存键逐字节兼容。可选 `stage="RULE_RECON"` 缓存仅在通过 `RuleOverlayVerifier`、无 Fallback、无混合模型且无 `RedactionError` 时落盘，命中后 MUST 重新执行锚点复验。

#### Scenario: 非空 rule_overlay 隔离 SQLite 缓存键
- **WHEN** 两次运行的基础规则包、源码与模型配置完全一致，但一次为 `--rule-overlay off`（或回退基础包）而另一次启用 `--rule-overlay auto` 并生效非空 `rule_overlay_v1`（或两次生效了不同的 overlay，哪怕仅增删一条 sanitizer/source）
- **THEN** `prompt_params_hash` MUST 因纳入 `rule_overlay_hash` 而产生不同规范缓存键，严禁串用缓存；且回退至基础规则包时省略 `rule_overlay_hash`，键与 `rule_overlay_mode="off"` 保持逐字节一致

#### Scenario: Stage 0 RULE_RECON 缓存仅在验真通过且无回退时写入并在命中后复验
- **WHEN** `stage="RULE_RECON"` 的侦察结果通过 `RuleOverlayVerifier`、无 Fallback、无混合模型且无 `RedactionError` 时落盘，随后以相同输入重跑
- **THEN** 命中缓存后系统 MUST 对当前快照重新执行 `RuleOverlayVerifier` 锚点复验；复验通过零请求复用，复验失败视为无效不得交付过期规则
