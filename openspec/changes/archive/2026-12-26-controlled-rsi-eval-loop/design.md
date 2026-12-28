# Design

## Context

Change 1 在 Linux/WSL2 上验证了 `yasa 0.2.30-inner-dev` 的 Python 扫描、SARIF 归一化、`scan_summary.json` 计数与 `uast4py` 解析失败诊断，已冻结 `AuditReport 1.0`。Phase 0 的默认规则覆盖与资源压力观察说明需要可复核的历史样本对比，不能据此预判后续实验收益。

本变更约定切分、归因、候选副本、门禁和报告契约。真实 CVE 上的 F1 变化、缓存收益及供应商费用仍待可选实验验证。离线模拟结果与真实引擎集成结果分别记录。

## Goals / Non-Goals

- **目标**　在不改变单仓审计行为的前提下比较四条基线，区分未覆盖、错误和有效结果。固定 Train/Holdout 边界，只有通过门禁的单文件补丁才可能写回。
- **边界**　仅复核授权的静态历史样本。禁止执行样本、安装其依赖、生成利用载荷、引入未知线上告警或让进化流程修改源码、配置、测试和门禁。单写者模式不提供多写者事务。

## Decisions

### 1. 组合边界与独立配置

Immutable Core 保留 Change 1 的 `models/`、`config.py`、`runner/`、`slicer/`、`gateway/`、`pipeline/` 与 `report/`。实施时在 `cli.py` 注册命令，新增 `eval/` 负责配置、数据、评分、基线与输出，`rsi/` 负责归因、候选、门禁和状态机。Mutable Artifacts 仅包括 `artifacts/rules/` 和 `artifacts/playbooks/`。输出、缓存、临时副本均不得指向原资产或样本仓，包括解析后落入其中的路径。

`src/yasa_agent/eval/config.py` 与 `eval/models.py` 共享实验层的严格基类。独立组合避免向审计配置注入未知键，保持 `src/yasa_agent/config.py` 零改动。

```python
class _Record(BaseModel):
    model_config = ConfigDict(extra="forbid", allow_inf_nan=False, hide_input_in_errors=True)

class ExperimentSettings(_Record):
    audit: Settings
    eval_max_llm_calls: NonNegativeInt = 100
    eval_max_total_tokens: NonNegativeInt = 500_000
    evolve_max_llm_calls: NonNegativeInt = 150
    evolve_max_total_tokens: NonNegativeInt = 800_000
```

1. 加载器确定配置来源后仅安全读取一次 YAML 映射。同一层可同时出现 `yasa_timeout_seconds` 和 `eval_max_llm_calls` 等字段。按 `Settings` 的审计字段及四个实验字段的并集检查键，再拆分。拒绝未知字段、非法嵌套配置、负数与类型错误，不以过滤未知键掩盖拼写错误。
2. 逐字段按 `CLI > 环境变量 > YAML > 默认值` 合并。环境前缀 `YASA_AGENT_`，列表沿用 JSON 解析。未提供的 CLI 选项不覆盖低优先级，显式 0 有效，当前命令任一上限为 0 即禁止外部 LLM 调用。
3. `Settings` 会按 `yaml_path` 或 `YASA_AGENT_YAML_PATH` 重读文件。将路径作为加载器控制信息处理，使用实验层隔离的配置源，仅把合并后的审计映射交给 `Settings` 校验，不再次读取混合 YAML 或全局改写环境。单仓 `audit` 配置行为保持不变。
4. `config_fingerprint()` 对 `audit.redacted_dict()` 和四个有效预算值组成的规范 JSON 计算 SHA-256。排除认证头、密钥、私有参数与 URL 中的凭据，禁止散列原始 YAML。

### 2. 数据契约与可空矩阵

所有新增 Pydantic v2 模型直接或间接继承 `_Record`。下表 `N` 表示 `NonNegativeInt`，所有计数及映射计数均使用它。行号和轮次从 1 起算，区间有序。百分比和置信度为 [0, 1] 有限浮点数。列表和映射使用独立实例。短写 `T?` 表示 `T | None`，未知值必须在诊断中解释。

```python
SplitName = Literal["train", "holdout"]
BaselineKind = Literal["pure_yasa_default", "single_pass_llm",
                       "yasa_agent_round_0", "yasa_agent_round_n"]
FailureCategory = Literal["MISSING_SOURCE_SINK", "MISSING_SANITIZER",
                          "PLAYBOOK_MISJUDGMENT", "YASA_ENGINE_GAP"]
GateDecision = Literal["ACCEPTED", "ROLLED_BACK", "REJECTED_PRECHECK", "NO_CANDIDATE"]
ExperimentRunStatus = RunStatus | Literal["ABORTED_ERROR"]
EvolutionStopReason = Literal["MAX_ROUNDS_REACHED", "CONVERGED", "BUDGET_EXHAUSTED",
                              "DRY_RUN_COMPLETE", "CONFIG_ERROR", "ABORTED_ERROR"]
```

`RunStatus` 沿用审计契约的 `COMPLETED/PARTIAL/TIMED_OUT/ENGINE_ERROR/INVALID_OUTPUT/CONFIG_ERROR`。新增的 `ABORTED_ERROR` 只在实验层表达不可继续的内部或提交错误，不改变审计模型。

| 模型 | 字段与约束 |
| --- | --- |
| `CvePairCase` | `case_id: str`、`split: SplitName`、`cwe_tag: str`、`source_kind: Literal["local_dir", "git_commit"]`、`repo_url: str? = None`（Git 时必填本地仓定位）、`pre_patch_ref: str`、`post_patch_ref: str`、`target_file: str`、`target_lines: tuple[PositiveInt, PositiveInt]`、`include_subdirs: list[str] = []`、`description: str = ""` |
| `BenchmarkManifest` | `dataset_name: str`、`line_tolerance: N = 5`、`cases: list[CvePairCase]` |
| `CaseEvalOutcome` | `case_id: str`、`split: SplitName`、`cwe_tag: str`、`pre_patch_status` 取 `TP/FN/EVAL_ERROR/BUDGET_SKIPPED`、`post_patch_status` 取 `TN_PATCHED/POST_PATCH_FP/EVAL_ERROR/BUDGET_SKIPPED`、`pre_run_status: RunStatus?`、`post_run_status: RunStatus?`（无有效报告时为空）、`matched_pre_finding_ids: list[str]`、`matched_post_finding_ids: list[str]`、`tokens_used: N`、`cache_hits: N`、`notes: list[str]` |
| `SplitMetrics` | `total_cases, tp, fn, tn_patched, post_patch_fp, eval_error_count, budget_skipped_count: N`、`recall, precision, post_patch_fp_elimination_rate, f1: float`、`total_tokens, llm_calls_used: N` 及用量字段 |
| `BaselineResult` | `baseline: BaselineKind`、`rule_bundle_hash: str?`（无规则时为空）、`playbook_hashes: dict[str, str]`、`train, holdout, overall: SplitMetrics`、`case_outcomes: list[CaseEvalOutcome]`、`total_tokens, llm_calls_used: N` 及用量字段 |
| `FailureAttribution` | `case_id: str`（Train）、`failure_type: Literal["FN", "POST_PATCH_FP"]`、`category: FailureCategory`、`confidence: float`、`summary: str`、`suggested_target_artifact: str?`、`suggested_symbol_or_hint: str?`（无建议时为空）、`deterministic: bool` |
| `UpstreamEngineLead` | `lead_id, case_id, cwe_tag: str`、`yasa_version: str?`（未知时为空）、`gap_type, summary, repro_notes: str` |
| `ArtifactPatch` | `target_rel_path: str`、`patch_kind: Literal["rule_json", "playbook_md"]`、`rationale, new_content, unified_diff: str` |
| `RoundRecord` | `round_index: PositiveInt`、`attributions: list[FailureAttribution]`、`candidate_patch: ArtifactPatch?`、`decision: GateDecision?`、`decision_reason: str`、`committed: bool?`、`before_rule_hash: str`、`after_rule_hash: str?`、`before_playbook_hashes: dict[str, str]`、`after_playbook_hashes: dict[str, str]?`、`train_metrics: SplitMetrics?`、`holdout_metrics: SplitMetrics?`、`tokens_used, llm_calls_used: N` 及用量字段 |

**用量字段**　`SplitMetrics`、`BaselineResult`、`RoundRecord`、`EvalReport`、`EvolutionRunReport` 均直接包含 `tokens_by_tier: dict[str, int]`（模型以 `dict[str, NonNegativeInt]` 约束）、`usage_status: Literal["actual", "mixed", "estimated", "none"]`、`cache_hits: NonNegativeInt`、`cache_misses: NonNegativeInt`。

**两份独立根对象**　各自包含 `schema_version: Literal["1.0-draft", "1.0"] = "1.0-draft"`、`run_id: str`、`created_at: AwareDatetime`、`app_version: str`、`yasa_version: str?`、`dataset_name: str?`、`dataset_fingerprint: str?`、`config_fingerprint: str?`、`run_status: ExperimentRunStatus`、`total_tokens: N`、`total_llm_calls: N`、上述用量字段和 `warnings: list[str]`。版本未知或启动失败尚未取得的元信息可空。两者用 `field_validator("created_at")` 调用 `value.astimezone(UTC)`，拒绝无时区值。

- `EvalReport` 另含 `baselines: list[BaselineResult]`，尚未取得结果时为 `[]`。不接受进化字段。
- `EvolutionRunReport` 另含 `stop_reason: EvolutionStopReason`、`dry_run: bool`、`initial_baseline: BaselineResult | None = None`、`final_baseline: BaselineResult | None = None`、`rounds: list[RoundRecord]`、`upstream_leads: list[UpstreamEngineLead]`。

| 状态或判定 | 基线、指标及提交语义 |
| --- | --- |
| 启动期 `CONFIG_ERROR` 或早期 `ABORTED_ERROR` | 同名停止原因，初始与最终基线可同时为 `null`，无轮次或线索时用空列表。严重引擎失败或预算中止发生在基线完成前也仅保留真实可用结果 |
| 已得有效基线 | 初始基线固定。最终基线取最后确认生效的版本，无提交则为初始值。若提交后状态无法核实，最终基线为空并披露原因 |
| `REJECTED_PRECHECK` / `NO_CANDIDATE` | `RoundRecord.train_metrics: SplitMetrics | None = None`、`holdout_metrics: SplitMetrics | None = None`，两项均为空。无候选或无法构造合法补丁时 `candidate_patch=null`，`committed=false` |
| 完整门禁 `ACCEPTED` / `ROLLED_BACK` | 两组均为候选实测值。演练通过或丢弃时 `committed=false`，仅真实提交且复验通过才为 `true`。前后哈希指实际生效资产 |
| 门禁前中断 | `decision=null`，保留已取得的指标，其余为空，未提交。禁止填虚构零值 |
| 提交异常 | 保留门禁判定及异常详情，未替换为 `false`，替换后无法确认则 `committed=null`、未知后哈希为空。运行状态与停止原因均为 `ABORTED_ERROR` |

往返测试以 `type(report).model_validate_json(report.model_dump_json()) == report` 验证脱敏对象。例行输入 `2026-12-26T16:00:00+08:00` 对应 `2026-12-26T08:00:00Z`。覆盖正常评测、启动失败、预检拒绝、演练通过和提交后读回失败。

### 3. 清单、只读隔离与评分

- `eval/dataset.py` 在加载时验证唯一 ID、非空 Train/Holdout、目标文件及裁剪路径安全、行区间有效。按清单预先固定约 70/30 分组，小样本按整数取整，入库十对样例用 7/3。按 ID 排序并规范化含分组、定位、两侧引用、容差和默认值的清单，计算 SHA-256 `dataset_fingerprint`。运行中禁止变更切分，同一清单贯穿基线和所有轮次。
- `local_dir` 使用物理副本。`git_commit` 在本地只读解析两个提交，仅向系统临时目录执行 `git archive` 或临时只读检出，核验导出成员边界，拒绝链接越界。不在原仓注册 worktree，不更新索引、引用或任何 `.git` 元数据。离线禁用网络、`clone`、`fetch` 及按需隐式拉取。缺 Git 或本地缺对象返回 `CONFIG_ERROR`，不回退当前工作树。成功、异常和超时均在 `finally` 清理，失败时记录警示。
- 沿用既有 Runner 传入的 `--sourcePath`、`--language python`、`--checkerIds`、`--uastSDKPath`、`--ruleConfigFile`、`--report` 接口。每次独立临时 `cwd` 与 staging、报告目录分开。复用退出状态、`report.sarif` 的 results/codeFlows、`scan_summary.json` 一致性校验和解析诊断，不从日志猜测零结果。默认超时 120 秒，超时终止并回收进程组。`YASA_EP_MEM_LIMIT_DELTA_MB=512` 为引擎参数，不保证 OS 内存硬上限。
- `eval/scorer.py` 在原始输入上检查版本存在，再要求 `AuditReport.schema_version == "1.0"`。通用审计模型仍能读取草案，故必须显式拒绝 `"1.0-draft"`、缺失及其他版本。非法阶段记 `EVAL_ERROR`。超时、引擎异常、非法产物、目标解析失败或无法可信判定也记错误。预算阻断的未执行阶段记 `BUDGET_SKIPPED`。错误和跳过按阶段计数，均不进入有效分母。
- `eval/baselines.py` 比较默认规则零 LLM、无引擎轨迹与多阶段状态机的单轮受限模型、Change 1 初始资产及指定已验收版本。适配为相同的冻结输入。按 CWE 数字编号、同一 POSIX 相对文件、Sink 行或 TraceHop 区间与 `target_lines ± line_tolerance` 相交匹配。纯引擎看匹配 finding，模型基线只计验真通过、未被拒为幻觉的 `HIGH_CONFIDENCE`。同阶段多条匹配只计一次。
- 分组及总体均按有效计数计算 `R = tp/(tp+fn)`、`P = tp/(tp+post_patch_fp)`、`消除率 = tn_patched/(tn_patched+post_patch_fp)`、`F1 = 2PR/(P+R)`，分母为零时取 0.0。总体先合并计数，避免简单平均两个分组。报告同步展示错误与跳过数量。

### 4. 全运行预算和归因隔离

运行入口根据命令选取预算对，将数值映射到审计配置副本的 `max_llm_calls` 和 `max_total_tokens`，只构建一个 `TieredModelGateway` 并复用其唯一 `BudgetTracker`。通过 `AuditPipeline(gateway=...)` 注入同一实例，覆盖所有样本、前后阶段、基线、轮次、归因、提议、重试与回退。运行所有者负责关闭。离线模式禁止外网，测试用 mock 传输。

- 发送前检查次数及已结算量、在途预留与本次 `estimated_prompt_tokens + max_output_tokens` 之和。发送即计次，失败不退次数。结算释放预留，实报超出该笔预留时按实记账并立即阻断后续新请求。实验层在同一账本的结算处记录停发状态，覆盖重试与回退，不能只等整次总额超限才停发。缺失有效 usage 时用非零估算。已发出在途请求的供应商最终扣费没有硬封顶保证。熔断保留已有结果，运行记 `PARTIAL`，进化停止原因 `BUDGET_EXHAUSTED`。
- 按阶段记录计数差及逐笔结算来源，不能把共享网关累计遥测逐样本相加，也不能用累计 `mixed` 推断单个分组的来源。可在实验层观测同一 tracker 的结算事件，不重置账本。全实报为 `actual`、全估算为 `estimated`、混合为 `mixed`、无请求为 `none`。层级键为 `fast/strong`，实际模型另见 `resolved_model_id/model_used`。命中缓存不重复记历史成本。基线总数等于其 overall，根对象统计每笔一次，进化总量还覆盖归因、提议和被丢弃的候选。
- `rsi/attribution.py` 和 `rsi/patcher.py` 在任何处理前按锁定清单检查整批 ID 及 split。混入 Holdout 即抛 `HoldoutLeakageError`，按 `CONFIG_ERROR` 中止。Holdout 仅供独立评测与门禁，禁止将其样本和反馈传给归因或提议模型。
- Train 中有效 FN 或修复后 FP 优先采用零 Token 确定性归因，按证据归入四类之一。仅必要时调用共享 strong 层，拒绝虚构引用、无依据类别和非法响应。解析失败、超时或引擎异常保持 `EVAL_ERROR`，另行形成 `YASA_ENGINE_GAP` 诊断，不伪造真值失败。引擎线索不生成补丁，按样本、CWE、引擎版本和问题类型生成稳定 `lead_id` 去重，仅交付结构化列表。

### 5. 候选副本、门禁与单文件提交

1. **快照与复制**　每轮从当前生效资产开始，核验可信根和路径各级，记录两目录的成员、文件类型、身份、权限、mtime、原始字节及 SHA-256。把 `artifacts/rules/` 和 `artifacts/playbooks/` 物理复制到独立系统临时目录，核对副本哈希，不保留软硬链接。原始字节哈希用于冲突检测，规范化规则与模板指纹只用于版本追踪。
2. **预检**　每轮最多一个补丁。只允许 `rule_json` 对应 `artifacts/rules/<name>.json`、`playbook_md` 对应 `artifacts/playbooks/<name>.md`。先逐级检查未解析路径，再验证解析后的直接父目录等于对应可信子目录。拒绝绝对路径、`..`、嵌套、任一祖先或目标符号链接、非普通文件。新建需父目录受控且快照标明目标缺失。越界抛 `ImmutableCoreViolationError`。仅在副本应用并由 `load_rule_bundle()` 或 `load_playbooks()` 校验完整资产，核对非空 checkerIds、UTF-8、先证伪、引用验真和防御性约束。拒绝含凭据或违反边界的内容，预检失败记 `REJECTED_PRECHECK`，不跑候选回归。
3. **候选评测**　`rsi/gatekeeper.py` 只加载副本资产，执行同一清单的 Train 和 Holdout。相较当前生效基线，要求 Train F1 严格提升、Holdout F1 不降且 Post-Patch FP 不增、两组错误数各自未增、无预算跳过、熔断或严重异常。完整评测未达标记 `ROLLED_BACK`，仅丢弃副本。无可修复项记 `NO_CANDIDATE` 并以 `CONVERGED` 结束。
4. **演练和异常**　`--dry-run` 同样评测合法候选，记录模拟判定和 Diff，不推进真实基线。演练正常达轮次上限记 `DRY_RUN_COMPLETE`，非演练为 `MAX_ROUNDS_REACHED`。预算、错误、收敛优先记录具体原因。演练、拒绝、回退、无候选和评测崩溃时，本轮原始 `artifacts/` 从未写入，内容、目录成员、inode、mtime、权限均不变，无瞬时未确认内容暴露。正常和可捕获异常在 `finally` 清理副本。进程被强杀可能遗留系统临时副本，原资产无需还原。
5. **单写者提交**　仅 `not dry_run` 且判定 `ACCEPTED`，在单写者临界区内重新验证真实路径、祖先及目标身份与类型、原文件 SHA-256 或受控新建的缺失条件。以已核验目录句柄和不跟随链接方式操作，真实目标同目录独立暂存通过评测的字节，替换前再次核验，使用 `os.replace` 单文件替换。读回原始 SHA-256 与候选相符后才确认提交并推进基线。拒绝任何已检测到的检查后变更。
6. **不可继续的错误**　路径变化、并发哈希不一致、提交失败、提交后哈希不符均立即停止，`run_status=stop_reason=ABORTED_ERROR`。保留完整脱敏诊断，包括阶段、路径、预期与实测哈希、异常、替换是否已发生和清理结果。禁止标为 `ROLLED_BACK`、盲目覆盖外部修改或继续下一轮。历史已提交轮次保持有效。

### 6. 输出、安全与退出码

`rsi/engine.py` 编排轮次并交付结构化记录。`eval/reporting.py` 是报告、线索文档与账本的唯一写出方。默认输出根为 `eval_runs/`，实施时加入 Git 忽略。两个命令均把 `--output <dir>` 当作根目录，为每次运行创建独立子目录。

| 命令 | 输出 |
| --- | --- |
| `eval` | `<dir>/<run_id>/eval_report.{json,md,html}` |
| `evolve` | `<dir>/<run_id>/evolution_report.{json,md,html}`、`<dir>/<run_id>/yasa_engine_leads.md`、`<dir>/<run_id>/round_<k>/` |

- 独立递归脱敏器复用 `Redactor` 的文本规则，遍历模型导出的映射键值、序列与嵌套文本，不调用 `AuditReport.model_validate`。两个根对象按各自模型复验后渲染。覆盖候选正文、Unified Diff、线索、轮次账本、错误、日志与终端摘要，暂存前完成脱敏，失败时禁止回退原文。账本含当轮归因、可用补丁、基线与候选指标、前后哈希、判定、提交状态、原因和成本。
- `eval/svg_charts.py` 只计算有限数值坐标与结构化数据。Jinja2 使用 `autoescape=True`，模板直接写固定 `<svg>` 标签和转义文本，禁止拼接 SVG 字符串或使用 `|safe`。评测展示基线 Recall、误报消除率、F1 柱状图及成本，进化展示 Round 0..N 双组 F1、门禁标记和归因线索，不为缺失值画零点。Markdown 转义原始 HTML 并使用动态围栏。测试解析 HTML 断言实际 SVG 存在，拒绝 script、事件属性和外链资源。
- 输出按文件同目录暂存后 `os.replace`，此前完成的文件可能已经可见。任一目录、报告、Diff、线索或账本写出失败抛 `ReportWriteError`，优先退出 5，终端保留原运行状态与脱敏详情。输出失败不改变已确认的资产提交结果。
- 写出成功时，`COMPLETED` 退出 0，内部异常及提交中止 `ABORTED_ERROR` 退出 1，`CONFIG_ERROR` 退出 2，整次严重失败 `ENGINE_ERROR/TIMED_OUT/INVALID_OUTPUT` 退出 3，部分完成或预算熔断 `PARTIAL` 退出 4。局部错误保留逐样本诊断，仍有可用结果时披露部分完成。严重失败中止进化时保留具体运行状态，停止原因为 `ABORTED_ERROR`。

## Risks / Trade-offs

- 物理复制增加磁盘开销，换取未确认内容不出现在真实目录的保证。临时空间不足时中止，禁止退回原地试写。
- `os.replace` 的保证仅限同一文件系统的单文件替换。复检能发现已发生的冲突，无法保证对抗最后检查与替换之间不遵守单写者约定的外部写入。无多目录崩溃原子性，复验失败须依据诊断核实实际状态。
- Holdout 独立门禁能发现已观测退化，小样本结果无法证明普遍收益。真实 API 实报、估算和缓存复用分列披露。

## Migration Plan

1. 实施期间两个根对象默认 `"1.0-draft"`，单仓输入始终只接受 `"1.0"`。
2. 按任务 6.1 和 6.2 独立验收。`PASSED` 要求实际执行并全部通过，缺环境跳过为 `SKIPPED`，断言、收集或执行失败为 `FAILED`。两者均非通过。6.2 还须 WSL2 真 YASA、非空执行及 0 skipped，不能以普通 pytest 返回码代替。
3. 6.3 真实 CVE 与在线 API 实验可选。仅在 6.1 和 6.2 均为 `PASSED` 后执行必做的 6.4，将两份报告的默认版本冻结为 `"1.0"`，导出两份 JSON Schema 到 `artifacts/schemas/` 并复测。冻结和复测完成后方可归档。
