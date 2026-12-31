## ADDED Requirements

### Requirement: HypothesisInvestigator 磁盘缓存回放与写排除守卫
`HypothesisInvestigator` MUST 将 `build_hypothesis_cache_key()` 接线至 SQLite `GatewayCache`（`CachedHypothesisSession` / `hypothesis_cache_v1`，`agent_investigator_v2`，遥测复用 `stage="CRITIC"` 且不改 `runtime_diagnostics.json 1.0`）。键 MUST 透传 `max_output_tokens` 及启用时的 `include_entrypoints`；命中后 0-Token 复验且不盲目回放白板写入；仅对已提交验真、无降级/Fallback/混合模型且 `pivots_spawned == 0` 的会话落盘。

#### Scenario: 可缓存假设冷跑落盘与暖跑零请求复验命中
- **WHEN** 一个未派生子假设（`pivots_spawned == 0`）、无降级/Fallback/混合模型的 `depth=0` 假设完成调查并通过 `EvidenceVerifier` 验真，随后以完全相同输入、策略版本、`max_output_tokens` 与 `CaseboardDigest` 重跑
- **THEN** 冷跑发出 `MISS` 与 `STORED`（`stage="CRITIC"`）；暖跑发出 `HIT`、发起 0 次 HTTP 请求、0 Token 复验引用通过，返回 `cache_hit=True`、`steps_used=0`、`tokens_used=0`、`llm_calls_used=0`、`pivots_spawned=0`，`sessions` 诊断与 `AuditVerdict.cache_hit` 均为 `True`

#### Scenario: 缓存命中复验失败降级且禁止重写成功
- **WHEN** 缓存中某条 `CachedHypothesisSession` 被命中，但当前物理快照源码已变动或引用校验/防占位校验失败
- **THEN** 系统 MUST 调用 `cache.exclude("CRITIC")`，返回 `status="NEEDS_REVIEW"`、`verification_status="FAILED"`、`cache_hit=True`，零新增 HTTP 请求且不得以失败结果覆盖旧缓存

#### Scenario: 禁止缓存降级、Locator 回退、混合模型、DROPPED 与派生父会话
- **WHEN** 会话发生以下任一情形：`loc_res.degraded=True`、`loc_res.used_fallback_or_mixed=True`、`mixed_model=True`、`pinned_endpoint_index != 0`、`terminated_reason != "SUBMITTED"`、`status` 为 `DROPPED_SINGLE_CAP`/`DROPPED_GLOBAL_BUDGET` 或 `pivots_spawned > 0`
- **THEN** 系统 MUST 跳过 `persist_structured_cache()` 并仅发出 `EXCLUDED` 事件，不得污染 SQLite 缓存

#### Scenario: `max_output_tokens` 或 `include_entrypoints` 变更强制隔离缓存键
- **WHEN** 其他输入完全一致，仅将 `max_output_tokens` 从 `2048` 改为 `8192`，或仅将 `rule_overlay_include_entrypoints` 从 `False` 改为 `True`
- **THEN** `build_hypothesis_cache_key()` MUST 生成不同缓存键且不得误命中旧条目；`rule_overlay_include_entrypoints=False` 时省略该键项以保持默认行为兼容

#### Scenario: 命中缓存不盲目重放历史白板写入
- **WHEN** 前置假设冷跑期间调用过 `record_helper_note`（且 `pivots_spawned == 0`）并落盘缓存，暖跑命中该会话
- **THEN** 暖跑 MUST NOT 向实时 `CaseboardStore` 写入缓存中的旧 helper note（`store.reviewed_helpers` 保持暖跑初始状态），后续假设因 `caseboard_digest_hash` 变化自动安全重算
