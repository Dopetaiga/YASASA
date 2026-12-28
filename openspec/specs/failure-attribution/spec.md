# failure-attribution Specification

## Purpose

只对锁定的 Train 样本生成可追溯的失败归因，将引擎覆盖缺口与有效真值结果分开记录，防止 Holdout 数据流入候选提议，并为实验报告提供去重的上游线索。

## Requirements

### Requirement: 归因与候选提议隔离 Holdout
归因器和补丁提议器 MUST 在处理前按锁定清单核对整批样本 ID 和切分，仅允许 Train。Holdout 可供独立评测和门禁比较，禁止其源码、诊断、样本明细或评测反馈进入归因和提议上下文。

#### Scenario: 混入 Holdout 或伪造分组
- **WHEN** 批次含 `split="holdout"`，或调用方把清单内 Holdout ID 改标为 Train
- **THEN** 两个入口均在任何模型调用前抛出 `HoldoutLeakageError`，中止运行并返回配置类错误，不产生候选或写原资产

### Requirement: 四类互斥归因及证据约束
系统 MUST 对有效 Train 失败 `FN` 或 `POST_PATCH_FP` 优先执行确定性诊断。每条已确认归因只能属于 `MISSING_SOURCE_SINK`、`MISSING_SANITIZER`、`PLAYBOOK_MISJUDGMENT` 或 `YASA_ENGINE_GAP` 之一，保留来源、摘要和置信度。

#### Scenario: 有效失败可被已有证据解释
- **WHEN** Train 漏报已有匹配 finding 但研判误判，或证据确认规则缺口
- **THEN** 前者记 `PLAYBOOK_MISJUDGMENT`，后者按缺口记 `MISSING_SOURCE_SINK` 或 `MISSING_SANITIZER`。每条记录含 `case_id`、`failure_type`、`category`、`confidence`、`summary`、`suggested_target_artifact`、`suggested_symbol_or_hint` 和 `deterministic`
- **AND** 无可建议目标或提示时相应字段为 `null`，确定性结果不消耗模型额度

#### Scenario: 模型证据失实或调用失败
- **WHEN** 确有必要使用共享网关的 strong 层，但返回不存在的文件、符号、越界引用、非法分类或超时
- **THEN** 拒绝未验真的结果，保留脱敏诊断，不据此生成补丁或伪造确定性结论。预算阻断按运行级熔断处理

### Requirement: 引擎诊断与上游线索
系统 MUST 将 Train 中有证据的 `YASA_ENGINE_GAP` 去重汇总为 `UpstreamEngineLead`，禁止据此生成规则或模板补丁。归因器仅提供结构化列表，由报告模块独占线索文档写出职责。

#### Scenario: 无效扫描单独记录
- **WHEN** Train 的目标文件在 `parse_failures` 中，或该阶段发生 `TIMED_OUT`、`ENGINE_ERROR`
- **THEN** 以 0 Token 生成引擎缺口诊断及线索，评分仍为 `EVAL_ERROR`，不合成 `FN`、`POST_PATCH_FP` 或相应失败归因。单纯 `BUDGET_SKIPPED` 不作为引擎缺口

#### Scenario: 重复线索跨轮汇总
- **WHEN** 多轮出现相同样本、CWE、引擎版本和问题类型的引擎线索
- **THEN** `EvolutionRunReport.upstream_leads` 按稳定 `lead_id` 去重，保留 `case_id`、`cwe_tag`、`yasa_version`（未知为 `null`）、`gap_type`、`summary` 与 `repro_notes`，可从列表取得数量
- **AND** `eval/reporting.py` 负责将同一列表脱敏后写入 `yasa_engine_leads.md`，不包含凭据、攻击载荷或 Holdout 明细
