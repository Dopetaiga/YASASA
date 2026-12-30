# repo-aware-rule-overlay Specification (Delta)

## ADDED Requirements

### Requirement: Stage 2 `MAP` 扩展原 Stage 0 `RECON` 与 `map_model_tier` 配置
在 `--audit-profile agent` 模式下，系统 MUST 将原 Stage 0 `RECON` 扩展为 Stage 2 `MAP`（最多 6 步），复用既有 `RuleBundle` / `rule_overlay_v1` 校验合并链路（失败回退 `FALLBACK_BASE`），并额外产出 `repo_archetype`、`entry_surfaces`（上限 50）与 `trust_boundaries`（上限 20）写入 `Caseboard`。`src/yasasa/config.py` MUST 新增 `map_model_tier: Literal["fast", "strong"] = "strong"`，支持环境变量与 CLI 覆盖。

#### Scenario: 默认使用 `strong` 并支持覆盖为 `fast`
- **WHEN** 未指定 `--map-model-tier` 启动 `--audit-profile agent`
- **THEN** `MAP` 阶段路由至 `strong` 层；当显式传入 `--map-model-tier fast` 时，路由至 `fast` 层且缓存键随模型层变化而隔离

#### Scenario: `MAP` 失败优雅回退基础规则包与 `mixed` 原型
- **WHEN** `MAP` 调用超时或输出未通过 schema/锚点验真
- **THEN** `Caseboard` 写入 `repo_archetype="mixed"` 与 `map_fallback_reason`，YASA 继续使用基础规则包运行（`FALLBACK_BASE`）而不阻断后续阶段
