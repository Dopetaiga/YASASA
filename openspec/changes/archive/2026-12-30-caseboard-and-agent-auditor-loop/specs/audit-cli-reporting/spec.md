# audit-cli-reporting Specification (Delta)

## ADDED Requirements

### Requirement: `agent` 模式独立 Sidecar `caseboard.json` 与 `review_queue.md` 发布
启用 `--audit-profile agent` 时，系统 MUST 在运行目录原子发布独立、经 `redaction_v4` 双端脱敏的 `caseboard.json`（`caseboard_v1`）与 `review_queue.md`（仅列出待人工复核的 `CONFIRMED`/`NEEDS_REVIEW` 条目与检查清单）。`caseboard.json` MUST 保留全部假设（含 `DROPPED_SINGLE_CAP`、`DROPPED_GLOBAL_BUDGET`、`DROPPED_DEDUP`）与 `unselected_signals`。

#### Scenario: Sidecar 原子落盘且不含未脱敏凭据
- **WHEN** `--audit-profile agent` 完成运行（含触发 `DROPPED_DEDUP` 与含测试哨兵凭据的源码片段）
- **THEN** `caseboard.json` 与 `review_queue.md` 均存在、经 `contains_unredacted_credential()` 复核通过，`caseboard.json` 包含 `DROPPED_DEDUP` 记录而 `review_queue.md` 仅列出活跃待复核项

### Requirement: `audit_report.json 1.2` 活跃假设映射与披露透明度声明
在 `agent` 模式下，系统 MUST 仅将活跃结果态假设（`CONFIRMED`/`NEEDS_REVIEW`/`DISPROVED`）映射进冻结 `audit_report.json 1.2`：`origin == "pivot"` 使用 `checker_id="agent_pivot"`，其余非原引擎/fallback 独立假设使用 `checker_id="agent_hypothesis"`，`hops` 允许为 `[]`；`DROPPED_*` 仅保留在 `caseboard.json`。`src/yasasa/report/_advisory.py` MUST 针对 `agent_hypothesis` 与 `agent_pivot` 输出明确的自主假设驱动通道透明度声明。

#### Scenario: 披露草稿准确标注通道来源
- **WHEN** 一条 `checker_id="agent_pivot"` 且 `verification_status="PASSED"` 的 `HIGH_CONFIDENCE` 发现通过 `render_advisory_markdown()` 渲染
- **THEN** 草稿顶部透明说明明确注明来自自主假设派生调查通道（不含 exploit/payload），且不误标为静态污点分析或 `deterministic_sink_fallback`

### Requirement: CLI `--audit-profile` 与可覆盖子开关
`yasasa audit` 与 `src/yasasa/config.py` MUST 支持 `--audit-profile default|agent`、`--map-model-tier fast|strong`、`--enable-falsifier` 与 `--no-early-stop`，所有开关均支持独立覆盖且严格保持 `doctor --config` 对 `_STRICT_BOOL_KEYS` 与混合 YAML 的一致校验。

#### Scenario: `doctor --config` 严格校验新增环境变量
- **WHEN** 设置非法环境变量 `YASASA_ENABLE_FALSIFIER=maybe` 后执行 `yasasa doctor --config`
- **THEN** 命令以配置校验错误失败且不泄露任何密钥值
