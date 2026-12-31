# tiered-model-gateway Specification

## Purpose

提供面向标准 OpenAI-Compatible HTTP API 的分层模型调用网关，统一封装快/强模型路由、结构化输出校验、失败重试与降级、磁盘幂等缓存及单任务预算硬熔断，实现低成本、可复现的 LLM 调度。

## Requirements

### Requirement: 标准 OpenAI-Compatible 协议解耦
系统 MUST 使用标准 OpenAI-Compatible Chat Completions 协议，向 `base_url` 下的 `POST /chat/completions` 发送非流式 JSON（`model`、`messages`、输出上限、可选标准 `tools` / `tool_choice` 及强类型生成参数白名单），读取 `choices[0].message.content`、`choices[0].message.tool_calls`、`finish_reason` 和可选 `usage`。仅在端点需要鉴权时提供 API Key；多供应商协议隔离由外部兼容网关（如 Magpie）承担，内核不依赖私有扩展，不接受任意非类型化 `extra_body` 字典。

#### Scenario: 指向本地兼容网关或标准云端 API
- **WHEN** 用户在配置中将 `base_url` 指向本地网关（如 `http://127.0.0.1:3425/v1`）或任意标准 OpenAI-Compatible 端点
- **THEN** 系统 MUST 使用统一的请求与响应解析逻辑完成结构化调用或标准工具调用，无需修改任何业务代码

#### Scenario: 标准 OpenAI 工具调用多轮往返
- **WHEN** 调用方传入标准 `tools` 定义，模型返回非空 `choices[0].message.tool_calls`（`content` 可为 `null` 或空串），随后调用方追加对应的 `role="tool"` 观察消息继续对话
- **THEN** 网关 MUST 合法解析并透传每轮 `tool_calls` 与 `role="tool"` 消息，按完整消息结构（含 `tools` Schema、工具调用参数与观察）估算 Token 并独立计入 `BudgetTracker`，不得将 `content` 为空但含有效 `tool_calls` 的响应误判为空响应

#### Scenario: 强类型推理深度白名单与非环回出站授权
- **WHEN** `Endpoint` 配置 `reasoning_effort`（`minimal`/`low`/`medium`/`high`），或配置未知额外字段，或实际发送目标端点（含 Fallback 目标）为非环回主机且 `Settings.allow_external_source_transfer=false`
- **THEN** 合法 `reasoning_effort` MUST 纳入请求体与 `prompt_params_hash`（为 `null` 时省略以兼容既有配置指纹）；未知字段与任意嵌套认证对象 MUST 被 `extra="forbid"` 拒绝且错误不回显输入
- **AND** 对含源码的出站请求（`contains_source=true`），网关 MUST 在 `_send()` 对每个实际目标端点校验 `scheme in {"http","https"}` 与小写规范化 `hostname in {"127.0.0.1","localhost","::1"}`，未授权的非环回端点 MUST 被阻断；仅 `doctor --check-api` 无源码探活（`contains_source=false`）豁免此源码外发锁

#### Scenario: 离线硬锁禁止一切出站请求
- **WHEN** 网关以 `offline=true` 初始化，即使配置了全部 `fast`/`strong` 端点且预算非零
- **THEN** 网关传输层 MUST 在发出任何 HTTP 请求前立即拒绝发送，确保离线模式（含审计、评测四基线与进化闭环）零网络出站

#### Scenario: 响应为空或被截断
- **WHEN** HTTP 成功但正文、候选缺失，或消息同时无有效 `content` 且无有效 `tool_calls`，或 `finish_reason="length"`
- **THEN** 系统 MUST 分别报告空响应或截断类 `ModelGatewayError`，不得把部分内容当作成功 JSON 或写入缓存，须结算本次用量

### Requirement: 分层模型路由与失败降级
系统 MUST 支持至少两个模型层级（`fast` 与 `strong`），在预算与信任域策略允许下执行指数退避重试与同信任域 Fallback。多轮工具取证会话默认禁止跨信任域（规范化 `(scheme.lower(), hostname.lower(), port or default_port)` 不同）转发源码历史；跨档位子循环（如 `FastCodeLocator`）MUST 支持通过 `required_trust_domain` 继承父级实际端点的规范化信任域约束子级首次请求及全部回退，并独立维护档位内下标。

#### Scenario: 主力 fast 端点触发 429 限流
- **WHEN** 单轮 `fast` 层级主端点连续返回 HTTP 429 达到重试上限，且备用端点满足出站授权与信任域策略
- **THEN** 系统 MUST 自动切换至该层级配置的下一个备用端点/模型并记录实际生效的 `resolved_model_id`，成功结果用它填充 `model_used`

#### Scenario: 多轮工具会话禁止跨信任域 Fallback
- **WHEN** `strong` 层多轮工具取证中途主端点不可用，且备用端点与主端点规范化 `(scheme, hostname, port)` 不一致
- **THEN** 网关 MUST 停止跨信任域转发已有源码对话历史，抛出脱敏 `ModelGatewayError` 交由调用方记 `LLM_ERROR`，不缓存混合模型会话

#### Scenario: 跨档位子循环强制继承父级规范化信任域
- **WHEN** 父级 `strong` 端点运行于 `http://127.0.0.1:3425/v1` 并传入 `required_trust_domain=("http", "127.0.0.1", 3425)`，而子级 `fast` 列表含异域与同域混合端点或全为异域端点
- **THEN** 网关 MUST 仅在匹配该信任域的 `fast` 端点间路由与回退（不复用父级数组下标）；若无任何同信任域 `fast` 端点，MUST 在发出 HTTP 请求前立即阻断

#### Scenario: 所有候选模型均不可用
- **WHEN** 主模型与全部允许的备用模型均因网络或服务端错误失败
- **THEN** 系统 MUST 抛出结构化 `ModelGatewayError`，区分 HTTP 429、5xx 与超时，携带脱敏失败原因且不破坏已有缓存数据

### Requirement: 严格结构化输出解析与自修复重试
系统 MUST 要求模型调用返回符合预定义 Pydantic Schema 的 JSON 对象，对完整非空消息中的非法 JSON 或字段错误，在预算允许时携带脱敏校验信息最多触发 2 次格式修复重试。

#### Scenario: 模型返回包裹在 Markdown 代码块中的 JSON
- **WHEN** 上游模型输出包含 ````json ... ```` 包裹的有效 JSON 对象
- **THEN** 系统 MUST 自动剥离代码块围栏并完成 Schema 校验，不消耗额外重试次数

#### Scenario: 模型连续返回缺失必填字段的 JSON
- **WHEN** 首次及 2 次格式修复重试后输出仍无法通过 Schema 校验
- **THEN** 系统 MUST 拒绝该结果并标记该次调用为 `SCHEMA_VALIDATION_FAILED`，交由调用方记为 `LLM_ERROR`，此前若被预算拒绝则为 `BUDGET_SKIPPED`

### Requirement: 确定性磁盘幂等缓存
系统 MUST 以 `sha256(repo_fingerprint | finding_rule_hash | finding_id | stage | playbook_hash | endpoint_model_identity | prompt_params_hash | schema_version)` 为唯一规范缓存键。`prompt_params_hash` MUST 纳入工具/访问/脱敏/验真策略版本、完整脱敏初始消息（含实际笔记后缀）、提示布局版本、生效的父级及启用时子级 `max_output_tokens`、生效只读工具集合、`max_readonly_calls_per_turn`、`enable_fast_locator`、`locator_max_steps` 与（开启 Locator 时）同域首选 `matching_fast[0]` 的公开身份及推理参数。仅在主/子均无备用端点 Fallback、无混合模型、无 `LOCATOR_UNAVAILABLE` 降级且验真通过时写入缓存。

#### Scenario: 相同输入重跑
- **WHEN** 八项规范键完全相同、策略版本与定位配置一致且缓存有效
- **THEN** 系统 MUST 返回缓存结果（Agent 会话恢复完整结论、元数据轨迹与历史幻觉标记），记录命中，不发 HTTP 请求，不重复计入历史 Token 用量

#### Scenario: 笔记改变暖跑的输入
- **WHEN** `notes=True`（含组合）时冷跑条目 1 的工具执行为条目 2 提供了笔记，暖跑条目 1 命中
- **THEN** 暖跑从空笔记开始，不从 `cached.data.investigation_trace` 回填。条目 2 仅缺少该笔记，必须重算 `prompt_params_hash`，禁止回查旧键。新键有效则零请求复验，否则计一次 miss 并按预算和离线锁执行，记录实际请求。`notes=False` 的 `legacy`、`stable`、`reuse` 组以同输入且缓存有效的 Agent 会话全部零请求回放为门禁，预筛独立计数

#### Scenario: 修改无关规则减少缓存失效
- **WHEN** 规则文件新增一条针对 `shell_exec_tool` 的独立 Sink，且既有 `os.system` 告警通过 `sink_rule="os.system"` 唯一映射到未变规则项，同时源码、切片、策略版本、端点与模型配置均未变化
- **THEN** `os.system` 告警的规范缓存键 MUST 保持不变并命中缓存；若 `sink_rule` 缺失或多条规则存在归属歧义，MUST 安全回退整包 `rule_bundle_hash` 而非碰撞复用

#### Scenario: 脏工作树或非 Git 目录
- **WHEN** 对过滤后的物理 staging 副本计算 `repo_fingerprint`
- **THEN** 系统 MUST 对按相对路径排序的 `(relative_path, sha256(file_bytes))` 清单取 SHA-256，反映未提交的内容变化，不依赖 Git 元数据。排除目录、`.git/`、`.yasa-cache/` 和报告输出不得影响指纹

#### Scenario: 同层切换模型或修改输入
- **WHEN** 切换端点或模型，或切换 `enable_fast_locator`、`locator_max_steps`、`max_readonly_calls_per_turn`、子级 `fast` 端点/推理参数，或工具/访问/脱敏策略版本变化；或子循环发生备用端点 Fallback 或 `LOCATOR_UNAVAILABLE` 降级
- **THEN** 任一参数变化 MUST 重新计算规范缓存键不串缓存。子循环发生降级或 Fallback 的会话 MUST 不写入磁盘缓存

#### Scenario: 非空行区间严格往返与复验
- **WHEN** 已验真会话含 `read_file_lines` 的 `"line_range":[3,7]`，脱敏后严格校验写入，重开缓存并以相同输入读取
- **THEN** 区间恢复为整数对 `(3,7)`，轨迹、结论和历史拒绝标记保持一致，重新执行当前引用和防占位校验，新增 HTTP 与 Token 均为 0。复验失败按既有规则降级，不重写为成功。`ToolTraceStep` 仅在 `info.mode == "json"` 适配数组，预解码 dict 的 `info.mode == "python"` 严格校验拒绝列表，接受合法 tuple

#### Scenario: 损坏条目或写前校验失败
- **WHEN** 缓存读出损坏 JSON、字符串区间、`[true,7]`、`[0,7]`、`[7,3]`、`[3]` 或未知字段，或写前严格校验失败
- **THEN** 损坏读取仅发一条 `READ_INVALID`，不另发 `MISS`，`cache_misses` 与 `read_invalid` 各加一。空查只发 `MISS`，策略禁写只发 `EXCLUDED`。Agent 会话与 `persist_structured_cache()` 写前 `ValidationError` 均记一次 `WRITE_INVALID`，保留旧行与已验真结果
- **AND** `GatewayCache._lock` 保护 `read_invalid`、`write_invalid`、`excluded` 等计数，关闭附件也计。错误优先映射 `json_invalid → invalid_json`、`tuple_type → tuple_type`，其余为 `schema`。禁止输出原值、异常文本或键，脱敏失败立即上抛

#### Scenario: 解析有效输出上限
- **WHEN** 默认值与显式覆盖均解析为 1024，随后只将实际发送上限改为 2048
- **THEN** 前两次使用相同摘要，第三次必须失效。只开关诊断不改变键。父子任一备用路由、混合模型或定位不可用，即使最终提交成功也不得写会话

### Requirement: 请求预算与 Token 结算
系统 MUST 由 `BudgetTracker` 唯一原子执行每次真实 HTTP 请求的 `max_llm_calls` 与 `max_total_tokens` 门禁，涵盖首发、传输重试、Fallback、Schema 修复重试、工具轮次及重审。发出即计一次，失败不退次数。每笔按层级结算并汇总到 `tokens_by_tier`。

#### Scenario: 在途请求或重试即将超限
- **WHEN** 调用次数已达上限，或已结算量 + 在途预留量 + `estimated_prompt_tokens + max_output_tokens` 将超过 Token 上限
- **THEN** 系统 MUST 拒绝发送并置 `budget_tripped=true`，需要新请求的未完成条目标为 `BUDGET_SKIPPED`，保留已有结果，运行状态为 `PARTIAL`

#### Scenario: 正常结算或实际用量超过估算
- **WHEN** 门禁通过并原子预留 `estimated_prompt_tokens + max_output_tokens` 后发出请求且收到有效 `usage`
- **THEN** 系统 MUST 释放该笔预留并按实际用量足额结算（不得重复计费或截低实报数）；若单次实报大于预留但累计 `settled_tokens <= max_total_tokens`，记录脱敏警示且允许剩余预算内继续（恰好用尽预算且无新请求时不误标 `PARTIAL`）；仅当累计严格超限 `settled_tokens > max_total_tokens` 时立即置 `budget_tripped=true` 熔断后续请求

#### Scenario: 缺失用量或无响应
- **WHEN** 请求已发出但无可用 `usage`，包括超时
- **THEN** 系统 MUST 释放该笔预留，按完整消息与工具结构做非零估算结算并标注单笔 `usage_status="estimated"`。运行级全估算为 `estimated`，全实报为 `actual`，混合为 `mixed`，无请求为 `none`

### Requirement: 统一模型出站与持久化脱敏边界
系统 MUST 将脱敏正则、凭据提取、`contains_unredacted_credential()` 与 `RedactionError` 收敛至 `src/yasasa/security/redaction.py`（`REDACTION_POLICY_VERSION = "redaction_v4"`）。`Redactor.text()` 与 `contains_unredacted_credential()` MUST 共用回调式 `sub(fn)` 判定，覆盖无引号 YAML/TOML 值与复合键名，仅脱敏字面量并保留表达式/布尔/数字/`[REDACTED]` 与精确小写豁免键名；任何豁免不得绕过 `extra_secrets` 与 `_KNOWN_TOKEN_PREFIX`。`Redactor` MUST 提供 `redacted_lines_count` 与 `redacted_files_count`。`RedactionError` 全链路终止性中止。

#### Scenario: 源码内嵌私钥或模拟令牌触发统一脱敏
- **WHEN** 授权源码、工具观察、报告字段或披露包出现 `sk-first`、`Authorization: Token 'quoted credential'`、PEM 私钥块或 `password = "secret123"`，以及正常英文说明 `"Ensure authorization checks are enforced"`
- **THEN** 脱敏后所有输出均无原始敏感值，且对脱敏结果（如 `password = "[REDACTED]"` / `password = '[REDACTED]'`）与普通英文 `"authorization"` 调用 `contains_unredacted_credential()` MUST 返回 `false`（零自误杀），而对未脱敏真凭据 MUST 返回 `true`

#### Scenario: 无引号 YAML/TOML 与复合键名仅脱敏字面量值
- **WHEN** 文本包含 `secret: abc123`、`db_password = xyz`、`client_secret: superval`、`aws_access_key_id = mykey123`、`key_id: k999`、`password = os.environ['DB_PW']`、`token: process.env.API_TOKEN`、`secret: getenv('S')`、`db_password: ${DB_PW}`、`token: true`、`max_tokens: 4096`
- **THEN** 前 5 条字面量凭据 MUST 被脱敏为 `[REDACTED]`（保留原始键名与格式），`contains_unredacted_credential()` 对原文返回 `true`、对脱敏后文本返回 `false`
- **AND** 后 6 条表达式引用、布尔值或豁免键名 MUST 保持原样不变且 `contains_unredacted_credential()` 返回 `false`

#### Scenario: 精确小写键名豁免不得放过前缀/后缀变体或硬凭据规则
- **WHEN** 文本包含 `primary_key: user_id`、`foreign_key: org_id`、`cache_key: k1`、`sort_key: ts`、`public_key: pk1`、`max_tokens: 100`、`token_count: 5`、`token_type: bearer`、`access_token_ttl: 3600`，以及 `primary_key_secret: abc`、`my_primary_key: abc`、`public_key: sk-abcde12345`、`cache_key: secret_sentinel_99`（传入 `extra_secrets=["secret_sentinel_99"]`）、`key_id: mykey`、`access_key_id: myid123`
- **THEN** 仅精确小写豁免集合（9 个键名，不含 `key_id`）且未命中 `extra_secrets`/`_KNOWN_TOKEN_PREFIX` 的条目保持原样；其余变体与硬凭据规则命中项 MUST 全部脱敏且脱敏前 `contains_unredacted_credential()` 返回 `true`

#### Scenario: 脱敏计数与版本隔离缓存
- **WHEN** `Redactor.text(content, file_path="app/token.py")` 改写了 2 行敏感字面量
- **THEN** `redacted_lines_count` 递增 2、`redacted_files_count` 为 1；重复处理未变更文本时计数不虚增；且因 `REDACTION_POLICY_VERSION = "redaction_v4"` 与 `ACCESS_POLICY_VERSION = "model_access_v3"` 变更，旧版 SQLite 缓存键自动失效不串用

#### Scenario: 脱敏异常作为终止性 Fail-Closed 阻断跨端点重试与落盘
- **WHEN** `Redactor` 在网关出站、子循环、审计 Critic、缓存写入或报告/披露包写出前抛出 `RedactionError`
- **THEN** 网关与审计流水线 MUST 立即向上抛出终止性 `RedactionError`（零新增 HTTP 请求、零缓存写入、零报告发布），严禁将其转为单条 `LLM_ERROR` 继续执行或尝试 Fallback；写出期脱敏失败退出 5

### Requirement: 按实际请求记录重试与供应商缓存信息
系统 MUST 按已发送请求关联同一逻辑调用内的传输重试、端点切换、最终生成上限、结束原因、失败类别和结算来源。仅采信供应商明确返回的合法 `usage.prompt_tokens_details.cached_tokens`。它是提示用量的子集，不影响预算和本地命中。

#### Scenario: 超时后重试并回退
- **WHEN** 一轮在主端点超时，重试一次得到 429，随后在同域备用端点成功返回 `finish_reason="tool_calls"`
- **THEN** 记录 1 轮、3 次实际请求、1 次传输重试和 1 次回退，各笔按实际 `max_tokens` 预留且各结算一次，超时无用量按估算结算。预算门禁拒发时不虚增请求、重试或用量

#### Scenario: 回退后的结构修复
- **WHEN** `call_structured` 在备用端点 `fallback_index=1` 因 schema 错误发起修复
- **THEN** 修复使用新 `call_id`、`retry_index=0`、`fallback_index=1`。仅实际传输重试的 `is_retry` 为 true，包含失败重试。每次结算经 `SettlementListener` 传递含 `is_retry: bool` 与 `cached_tokens: int | None` 的 `Usage`

#### Scenario: 区分未知和明确零
- **WHEN** 实报总量为 120、提示为 100，缓存字段依次缺失、为 null、负数、布尔、101、0、40
- **THEN** 前五次记录 null，后两次记录 0 和 40，已知样本 2/7。未知不补零，不从本地命中或用时推算。仅当原始三值均满足 `type(x) is int` 且 `0 <= cached_tokens <= prompt_tokens <= total_tokens` 时采信，缺失、估算或补算的提示数均不能作依据

#### Scenario: 截断与异常响应
- **WHEN** 返回 `finish_reason="length"`、未知字符串或无响应
- **THEN** 分别记录 `length`、`other`、null，保留既有错误处理。截断不得写入缓存，无响应不得伪造结束原因，诊断不得触发额外重试

### Requirement: 运行期 rule_overlay 缓存隔离与 RULE_RECON 复验
当非空 Stage 0 `rule_overlay_v1` 生效时，系统 MUST 将 `rule_overlay_hash` 额外纳入规范缓存键的 `prompt_params_hash` 并基于合并后规则计算 `finding_rule_hash`；`rule_overlay_mode="off"` 或回退至基础规则包时 MUST 省略 `rule_overlay_hash` 以保持既有缓存键逐字节兼容。可选 `stage="RULE_RECON"` 缓存仅在通过 `RuleOverlayVerifier`、无 Fallback、无混合模型且无 `RedactionError` 时落盘，命中后 MUST 重新执行锚点复验。

#### Scenario: 非空 rule_overlay 隔离 SQLite 缓存键
- **WHEN** 两次运行的基础规则包、源码与模型配置完全一致，但一次为 `--rule-overlay off`（或回退基础包）而另一次启用 `--rule-overlay auto` 并生效非空 `rule_overlay_v1`（或两次生效了不同的 overlay，哪怕仅增删一条 sanitizer/source）
- **THEN** `prompt_params_hash` MUST 因纳入 `rule_overlay_hash` 而产生不同规范缓存键，严禁串用缓存；且回退至基础规则包时省略 `rule_overlay_hash`，键与 `rule_overlay_mode="off"` 保持逐字节一致

#### Scenario: Stage 0 RULE_RECON 缓存仅在验真通过且无回退时写入并在命中后复验
- **WHEN** `stage="RULE_RECON"` 的侦察结果通过 `RuleOverlayVerifier`、无 Fallback、无混合模型且无 `RedactionError` 时落盘，随后以相同输入重跑
- **THEN** 命中缓存后系统 MUST 对当前快照重新执行 `RuleOverlayVerifier` 锚点复验；复验通过零请求复用，复验失败视为无效不得交付过期规则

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
