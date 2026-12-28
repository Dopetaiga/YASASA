# Spec Delta

## MODIFIED Requirements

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
系统 MUST 支持至少两个模型层级（`fast` 用于初筛/信息提取，`strong` 用于深度逆向反证），并在配置了备用模型列表（fallback chain）时，在预算与信任域策略允许下，于上游返回 429 限流、5xx 服务端错误或超时后执行指数退避重试并切换至备用模型。多轮工具取证会话默认禁止将已含源码历史的消息跨信任域（规范化 `(scheme.lower(), hostname.lower(), port or default_port)` 不同）自动 Fallback 转发。

#### Scenario: 主力 fast 端点触发 429 限流
- **WHEN** 单轮 `fast` 层级主端点连续返回 HTTP 429 达到重试上限，且备用端点满足出站授权与信任域策略
- **THEN** 系统 MUST 自动切换至该层级配置的下一个备用端点/模型并记录实际生效的 `resolved_model_id`，成功结果用它填充 `model_used`

#### Scenario: 多轮工具会话禁止跨信任域 Fallback
- **WHEN** `strong` 层多轮工具取证中途主端点不可用，且备用端点与主端点规范化 `(scheme, hostname, port)` 不一致
- **THEN** 网关 MUST 停止跨信任域转发已有源码对话历史，抛出脱敏 `ModelGatewayError` 交由调用方记 `LLM_ERROR`，不缓存混合模型会话

#### Scenario: 所有候选模型均不可用
- **WHEN** 主模型与全部允许的备用模型均因网络或服务端错误失败
- **THEN** 系统 MUST 抛出结构化 `ModelGatewayError`，区分 HTTP 429、5xx 与超时，携带脱敏失败原因且不破坏已有缓存数据

### Requirement: 确定性磁盘幂等缓存
系统 MUST 以 `sha256(repo_fingerprint | finding_rule_hash | finding_id | stage | playbook_hash | endpoint_model_identity | prompt_params_hash | schema_version)` 为唯一规范缓存键（紧凑 UTF-8 JSON 数组、对象键排序）。其中 `finding_rule_hash` 优先按 `(checker_id, sink_rule == fsig)` 唯一匹配否则回退整包指纹；`prompt_params_hash` 纳入工具/访问/脱敏/验真策略版本与生成参数。仅持久化脱敏且校验通过的结果（Agent 会话含结论、轨迹与历史幻觉标记），命中后须复验授权、脱敏与验真。禁止保存任何凭据。

#### Scenario: 相同输入重跑
- **WHEN** 八项规范键完全相同、策略版本一致且缓存有效
- **THEN** 系统 MUST 返回缓存结果（Agent 会话恢复完整结论、元数据轨迹与历史幻觉标记），记录命中，不发 HTTP 请求，不重复计入历史 Token 用量

#### Scenario: 修改无关规则减少缓存失效
- **WHEN** 规则文件新增一条针对 `shell_exec_tool` 的独立 Sink，且既有 `os.system` 告警通过 `sink_rule="os.system"` 唯一映射到未变规则项，同时源码、切片、策略版本、端点与模型配置均未变化
- **THEN** `os.system` 告警的规范缓存键 MUST 保持不变并命中缓存；若 `sink_rule` 缺失或多条规则存在归属歧义，MUST 安全回退整包 `rule_bundle_hash` 而非碰撞复用

#### Scenario: 脏工作树或非 Git 目录
- **WHEN** 对过滤后的物理 staging 副本计算 `repo_fingerprint`
- **THEN** 系统 MUST 对按相对路径排序的 `(relative_path, sha256(file_bytes))` 清单取 SHA-256，反映未提交的内容变化，不依赖 Git 元数据。排除目录、`.git/`、`.yasa-cache/` 和报告输出不得影响指纹

#### Scenario: 同层切换模型或修改输入
- **WHEN** 同一层级切换端点或模型，或规则指纹、阶段、模板、工具/访问/脱敏/验真策略版本、推理参数、修复反馈或 Schema 版本变化
- **THEN** 系统 MUST 重新计算规范缓存键并重新查键，不得复用不同端点、模型或旧安全策略下的历史缓存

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

## ADDED Requirements

### Requirement: 统一模型出站与持久化脱敏边界
系统 MUST 在任何源码片段、路径、跳点、工具参数、工具观察、对话历史、修复反馈发往模型前，以及任何数据写入 SQLite 缓存、临时文件、日志、审计报告、评测/进化报告、`candidate.diff` 与披露草稿前，执行统一的确定性脱敏器（同时覆盖已配置端点凭据与常见源码私钥块、Bearer/API Key、口令字面量模式）。脱敏失败 MUST 立即中止出站发送或落盘写入（Fail-Closed）。

#### Scenario: 源码内嵌私钥或模拟令牌触发统一脱敏
- **WHEN** 目标仓授权 `.py` 文件、工具观察、模型输出或进化补丁中出现模拟 API Key、认证头、PEM 私钥块或 `password = "..."` 字面量
- **THEN** 实际发出的 HTTP 请求体、SQLite 缓存、终端摘要、日志、审计与评测/进化全部报告、`candidate.diff` 及社区草稿中均不得出现原始敏感值；若脱敏器抛出异常则必须阻断请求与落盘
