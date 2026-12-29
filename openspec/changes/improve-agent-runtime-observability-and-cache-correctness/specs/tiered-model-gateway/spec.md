## MODIFIED Requirements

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

## ADDED Requirements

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
