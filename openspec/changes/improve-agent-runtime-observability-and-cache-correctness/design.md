# Design

## Context

### 已核对的证据

基线为 `945b36e`。数据取自 `eval_runs/live_fastmcp_auth/98f575df4b884a89/audit_report.json` 和 `eval_runs/live_zcode_remote/e96fb0b8a5244754/audit_report.json`。两份均为 AuditReport 1.2，各 15 条，根状态均为 `PARTIAL`。

| 报告内可观察量 | FastMCP | ZCode |
| --- | ---: | ---: |
| 扫描状态 | COMPLETED | TIMED_OUT |
| 请求数、用量来源 | 91，mixed | 111，actual |
| 本地命中 / 未命中（含预筛） | 0 / 24 | 0 / 26 |
| 通过验真 / 其中出现定位降级 | 8 / 1 | 11 / 2 |
| 筛选后严格回读失败 | 7 / 7 | 9 / 9 |
| 轨迹总数 / 其中 OK 且截断 | 117 / 3 | 155 / 3 |
| 定位不可用次数 | 2 | 2 |
| 阶段和（ms） | 417105 | 585397 |
| 只读轨迹和（ms） | 41684 | 37165 |
| 其中定位（ms） | 41487 | 36394 |

本机用 Pydantic 2.14.4 将 `verification_status=PASSED` 且未见 `LOCATOR_UNAVAILABLE` 的轨迹与合成合法 Critic 结果组合，执行 `CachedAgentSession.model_validate_json(session.model_dump_json(), strict=True)`。16/16 只报 `line_range` 的 `tuple_type`。这一步复现了写前阻断，报告没有全部路由记录，不能断言 16 次都实际尝试过 SQLite 写入。FastMCP 两条历史引用拒绝分别以通过和 `LLM_ERROR` 结束。旧报告无法还原四次定位失败的具体原因、重试或供应商缓存量。

只读时间按非 `submit_verdict` 的轨迹求和，两次均无回放。它反映现有阶段漏计的量级，受逐步毫秒取整影响。旧报告无端到端时间，不能据此反推精确墙钟或预计优化收益。ZCode 的扫描超时单列，不能归因于模型。

### 现有接口

沿用 Phase 0 在 WSL2 验证的 YASA Python 接入，`yasa --language python --checkerIds taint_flow_python_input --uastSDKPath <uast4py>` 输出 `report.sarif`，已有归一化器从 `runs[].results[]`、`properties.checkerId` 和 `codeFlows` 生成 16 位 `finding_id`。入口、去重和超时语义不变。120 秒扫描默认超时和 `YASA_EP_MEM_LIMIT_DELTA_MB=512` 是项目配置，后者不保证 OS 内存上限。本次未重跑引擎或外部服务。

## Goals / Non-Goals

- **Immutable Core** 继续由确定性状态机、只读沙箱、网关、预算和验真器裁决。增加可选观察器，不得借诊断改变控制流、模型输入或账单。
- **Mutable Artifacts** 只读现有规则和 playbook。新附件仅随运行输出，不回流规则、进化、模型或披露包。实验内存仅活到当前审计结束。
- 保留 `INIT → SCAN → SLICE → PRE_FILTER → CRITIC → VERIFY_EVIDENCE → REPORT`。不改检测、评分、`sink_fallback.py`、冻结数据模型字段、默认报告版本或现有安全策略。不引入规划器、共享长期记忆或新服务。

## Decisions

### 1. 第一阶段先闭合严格缓存往返

`models/contracts.py:87–125` 的 `ToolTraceStep` 前置验证器仅在 `info.mode == "json"` 时把长度为 2 的数组转为 tuple，元素原样接受严格正整数与顺序校验。预解码 dict 属于 `info.mode == "python"`，严格模式仍要求 tuple，列表不自动转换。保留 null、内部文本适配及报告上下文禁用字符串。用六份原 Schema 的 SHA-256 锁及导出对照防止漂移。

`pipeline/schemas.py` 会话结构不变。在 `GatewayCache._lock` 下维护现有命中、未命中及新增 `read_invalid`、`write_invalid`、`excluded` 计数，关闭附件也记录。空查发 `MISS`。坏行只发一条 `READ_INVALID`，同时各增一次 `read_invalid` 和 `cache_misses`。按 Pydantic 错误类型优先映射 `json_invalid → invalid_json`、`tuple_type → tuple_type`，其余为 `schema`，不记录错误正文。策略禁写先记 `EXCLUDED` 并跳过写校验。`agent_critic.py:503–516` 与 `persist_structured_cache()` 的写前复验均捕获 `ValidationError`，记一次 `WRITE_INVALID`，保留旧行和本次有效结论。`RedactionError` 穿透。命中仍按当前快照复验，不恢复历史请求、耗时或账单。

保留 `gateway/cache.py:63–73` 八段键。先构造并脱敏完整初始消息，再将其与布局版本、工具、策略、路由公开身份、推理参数、步数和实际 `max_output_tokens` 纳入 `prompt_params_hash`。与发送共用限额解析，调用覆盖优先。`agent_critic.py:183` 以 strong 主端点同域的首选 `matching_fast[0]` 计算启用时的 fast 身份、推理参数及上限，无匹配保留 `NO_SAME_DOMAIN_FAST`。本会话后续观察、诊断开关与计时不入键。父子实际回退、混合模型、定位降级或验真失败均禁写，不试旧键。

### 2. 一次发送只结算一次

网关按运行内 `call_id` 关联实际发送，保留白名单结束原因与失败类别。每个端点首发 `retry_index=0`，重发才递增，切换端点单计回退。`call_structured` 每次 schema 修复分配新 `call_id`，重置 `retry_index=0`，保留当前 `fallback_index`。验真重提也属新逻辑调用。离线锁、外发授权、同域锁、脱敏和预留仍先执行，拒发不结算。

在 `gateway/budget.py` 的内部 `Usage` 增加 `is_retry: bool = False` 和 `cached_tokens: int | None = None`。发送端按 `retry_index > 0` 标记每笔结算，包括失败估算。`Usage.from_response` 在补算 prompt 前校验实报的 total、原始 `prompt_tokens` 和 `prompt_tokens_details.cached_tokens`，三者均须 `type(x) is int` 且 `0 <= cached_tokens <= prompt_tokens <= total_tokens`。缺失、无效或估算记 null，实报 0 保留，禁止用合成 prompt 验证。缓存量不扣减预留或结算。

保留 `SettlementListener(tier, reserved, usage)` 签名。`RunBudgetLedger` 的结算事件复制两个新字段，按基线区间统计 `retries`、非空的 `known_cache_requests` 和已知 `cached_tokens` 之和，无已知样本才为 null。定位同样按作用域统计，禁止只加成功返回的用量或父级再结算子级。

### 3. 以循环出口和交付内容为准

- `BoundedAgentLoop` 进入模型调用前计轮，保留六种终止值。`LoopProtocolError`、`VERIFIER_FAILED`、`MAX_STEPS_EXCEEDED` 出口均传 `trust_domain=active_domain`。历史通用拒绝取循环标志，引用拒绝与最终 verdict 分列。回放时 `had_hallucination_rejection=True` 可证 `verifier_rejected_once=True`，为 False 时后者为 None，无法排除历史 `STUB_SUMMARY_REJECTED`。
- `FastCodeLocator` 每次定位独立记录实际轮数、结算和耗时，含未启动和预算抛出前的部分结果。`_unavailable_result()` 始终 `degraded=True` 禁写，零 HTTP 请求时 `used_fallback_or_mixed=False`，有请求时只按实际路由判定。保持同域、深度 1、最多 6 轮及现切校验。
- `code_tools.py:628–642` 和 `fast_locator.py:376,402` 在 `json.dumps()` 前逐字段脱敏，禁止用 `Redactor.text()` 改写已序列化 JSON。`_exec_read_lines`、`_exec_read_symbol` 按脱敏后 JSON 转义长度预算。每次调整内容或状态都重新序列化并测量完整封套，含无片段的 `else` 分支，必要时退至最小合法封套。构造 `ToolTraceStep` 前统一成功裁剪的 `status_code="TRUNCATED"`、标志与原因，错误保留原码。
- 整轮超限替换时，封套与轨迹沿用原 `ok` 表示执行结果，交付状态改为 `TURN_OUTPUT_BUDGET_EXCEEDED`，保留耗时及已有原因，追加 `TURN_LIMIT` 并重测长度。不可用本身不算裁剪。

### 4. 用互斥时间核对端到端耗时

`cli.py:_elapsed_ms_since` 及其起点、`state_machine.py` 各阶段、Critic 与循环统一用 `time.monotonic_ns()`。在 `readonly_handler` 外层捕获预算异常之前，用内层 `try/finally` 累加执行纳秒，保证 `BudgetExceededError` 出口也带上本次时间。父级只读包含整个定位，模型和只读均为阶段内分项。以整次 `investigate` 纳秒减去本次验真纳秒计入 `CRITIC`，验真独占 `VERIFY_EVIDENCE`，不累计历史轨迹。

同阶段跨条目先累加整数纳秒，所有毫秒输出仅在边界执行 `ns // 1_000_000`，禁用浮点与 `round()`。各互斥阶段均在入口到附件采样区间内，故 `stage_sum_ms = sum(stage_timings_ms.values()) <= sampled_ms`。直接相减得 `unattributed_ms`，含取整余量、配置、清理、展示文件及 `SCAN` 与 `SLICE` 之间的 `scan_deterministic_sink_fallback()`。终端另覆盖附件和顶层 JSON 发布。eval 无对应阶段表，阶段和与差值为 null。

### 5. 独立诊断附件和比较来源

仅显式 `--runtime-diagnostics` 启用。1.0 严格 Pydantic 模型、`ComparisonProvenance` 和序列化器放在纯叶模块 `yasasa.runtime_diagnostics`，仅依赖标准库、`pydantic`、`yasasa.security`。执行层向 `write_reports()`、`write_eval_reports()` 传入可选构建回调，展示文件发布后调用并采样，原子写 `runtime_diagnostics.json`，最后发布顶层 JSON。报告读取和渲染不导入执行层，保持 `tests/test_report_imports.py` 隔离。按 `_sanitize.py:34` 跳过 `Literal` 字段，递归脱敏其余值，重新严格验证，对最终 JSON 执行 `contains_unredacted_credential()`。沿用目录、链接和写失败保护。

按最终 UTF-8 编码计量，所有数组共限 4,096 条且总长不超过 `2 * 1024 * 1024` 字节。先计空封套并为 `dropped_records`、`sampled_ms`、`stage_sum_ms`、`unattributed_ms` 位数增长固定预留 128 字节，追加时计入分隔符。超限整条舍弃并计数，最终复测，必要时从尾部整条移除、更新计数再编码。聚合独立于明细截断。读取拒绝超限、链接或未知版本，不影响主报告。

仅进入 Agent `investigate` 的条目生成 `sessions[]`，含命中及进入后预算中止。`single_shot`、预筛淘汰、离线或事前预算跳过均无会话。预筛与单次调用实际发送记 `session_id=null`，拒发无请求记录。

附件字段和往返样例见审计与评测增量规格。未知上游值映射到白名单兜底类别，旧报告无需附件，`report-outcomes` 仍只认顶层报告。

基线前后取账本和缓存计数差量，另向 `AuditPipeline` 传入基线作用域的可选计数回调，按沙箱实际读取（不推断文件系统页缓存命中）与复用事件取 `physical_reads`、`bytes_read`、`read_hits`、`observation_hits` 差量，关闭复用仍计物理读。冻结 `RunTelemetry` 及 eval 模型不变。载入 benchmark manifest 即计算有序样本、切分、快照与固定响应版本的 `workload_hash`，包括 `pure_yasa_default`。配置摘要覆盖规则、playbook、工具策略、预算及有效上限，路由摘要仅含公开身份与实际模型。

### 6. 第二阶段按单个变量验证

各实验用内部选项独立开启，生产默认关闭。下文的零请求仅指对应 Agent 会话，不约束预筛或整次运行。

1. 按部分组合一条 user 消息。先放静态 playbook、通用约束与同配置工具提示，再放条目专属提示、受限笔记、元数据和不可信切片。保持工具顺序、尾步、修复、出站脱敏、PRE_FILTER 与 single_shot 语义。只计公共前缀字节数。
2. 仅为 `read_file_lines` 复用完整读取及完整脱敏观察。每次调度传入实时 `loop.active_trust_domain` 和不可变作用域键 `(run_id, snapshot_id, repo_fingerprint, language, trust_domain)`，域未知旁路，禁止绑定 `routes[0]`。LRU 键另含白名单摘要、策略版本、沙箱限额、`normalized_rel_path` 及文件身份，观察另含工具与规范化参数。每次持固定目录描述符逐段 `O_NOFOLLOW`，检查授权、普通文件、大小、时限、配额与 `fstat` 的设备、inode、大小和纳秒时间。`st_ino`、`st_mtime_ns`、`st_ctime_ns` 任一为零或不确定即旁路，前后身份变化不入库。两类命中仍按逻辑 `st.st_size` 检查并扣减适用的 `max_remaining_scan_bytes`，复查脱敏及轮次限制。`truncated=True`、错误或部分结果不复用。合计最多 64 项、载荷 2 MiB，验真和定位现切始终现读，`AuditPipeline` 在 `finally` 清空。
3. 同一作用域内只从本次实际工具执行收集工具枚举、授权文件序号、行区间及计数。按首次出现去重，最多 32 条，先进先出。按当前条目重新核验权限、映射可见文件序号，最多 512 字符，整项追加，计入提示预算和摘要。禁用时为空。禁止源码、模型文本、结论或替代验真。
4. 每次暖跑笔记从空开始，命中不从 `cached.data.investigation_trace` 回填。对 `notes=False` 的 `legacy`、`stable`、`reuse` 组，同输入有效会话暖回放零请求。`notes=True`（含组合）逐条按当前完整输入查键。若冷态条目 1 生成条目 2 使用的笔记，暖态条目 1 命中后跳过工具，条目 2 的笔记部分为空，保留其余后缀，`prompt_params_hash` 必须变化。仅新键已有有效记录才零请求回放，否则正常 miss，按预算和离线锁执行并单列实际请求，拒发不计请求，禁止尝试旧键。此差异须纳入收益判断。
5. 固定合成负载，各组独立冷暖库，重复至少三次。模型用内存脚本响应，另测真实 `--offline` 硬锁。记录结果命中、请求和重试、读取次数与字节、公共前缀、供应商缓存实报及覆盖率、墙钟中位数。门禁见评测增量，未证实独立收益的选项保持关闭，离线数据不作费用承诺。

## Risks / Trade-offs

- 诊断采样可能超限 → 丢弃整条、显式计数，缺失样本不用于收益结论。
- 文件身份检查有开销，也无法证明任意可变目录永久不变 → 限定受控物理副本，异常旁路，验真始终现读。载荷上限不等于进程 RSS 上限，2 秒工具限时为协作式。
- 调整提示可能影响模型行为 → 单独开关和摘要隔离。模拟结果只能验证可重复性，收益与真实行为待同负载复验。

## Migration Plan

先发布严格往返和诊断，保留 SQLite 表及旧记录，不迁移历史报告。第二阶段仅运行对照实验，通过门禁后另行决定默认值。回退时关闭实验与附件，按版本隔离键，不删除用户缓存或改写历史报告。
