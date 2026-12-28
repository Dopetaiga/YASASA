# Spec Delta

## Purpose

提供面向标准 OpenAI-Compatible HTTP API 的分层模型调用网关，统一封装快/强模型路由、结构化输出校验、失败重试与降级、磁盘幂等缓存及单任务预算硬熔断，实现低成本、可复现的 LLM 调度。

## ADDED Requirements

### Requirement: 标准 OpenAI-Compatible 协议解耦
系统 MUST 使用最小 OpenAI-Compatible 子集，向 `base_url` 下的 `POST /chat/completions` 发送非流式 JSON（`model`、`messages`、输出上限），读取 `choices[0].message.content`、`finish_reason` 和可选 `usage`。仅在端点需要鉴权时提供 API Key，不依赖私有扩展。

#### Scenario: 指向本地兼容网关或标准云端 API
- **WHEN** 用户在配置中将 `base_url` 指向本地网关（如 `http://127.0.0.1:3425/v1`）或任意标准 OpenAI-Compatible 端点
- **THEN** 系统 MUST 使用统一的请求与响应解析逻辑完成调用，无需修改任何业务代码

#### Scenario: 响应为空或被截断
- **WHEN** HTTP 成功但正文、候选或消息内容为空，或 `finish_reason="length"`
- **THEN** 系统 MUST 分别报告空响应或截断类 `ModelGatewayError`，不得把部分内容当作成功 JSON 或写入缓存，须结算本次用量

### Requirement: 分层模型路由与失败降级
系统 MUST 支持至少两个模型层级（`fast` 用于初筛/信息提取，`strong` 用于深度逆向反证），并在配置了备用模型列表（fallback chain）时，在预算允许时，于上游返回 429 限流、5xx 服务端错误或超时后执行指数退避重试并自动切换至备用模型。

#### Scenario: 主力 fast 端点触发 429 限流
- **WHEN** `fast` 层级主端点连续返回 HTTP 429 达到重试上限
- **THEN** 系统 MUST 自动切换至该层级配置的下一个备用端点/模型并记录实际生效的 `resolved_model_id`，成功结果用它填充 `model_used`

#### Scenario: 所有候选模型均不可用
- **WHEN** 主模型与全部备用模型均因网络或服务端错误失败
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
系统 MUST 以 `sha256(repo_fingerprint | rule_bundle_hash | finding_id | stage | playbook_hash | resolved_model_id | prompt_params_hash | schema_version)` 为唯一规范缓存键，按顺序编码为紧凑 UTF-8 JSON 数组，对象键排序。仅持久化脱敏且通过 Schema 校验的成功结果和用量。禁止在缓存、日志、错误详情或哈希输入中保存 API Key 与认证头。

#### Scenario: 相同输入重跑
- **WHEN** 八项完全相同且缓存有效
- **THEN** 系统 MUST 返回缓存结果，记录命中，不发 HTTP 请求，不重复计入历史 Token 用量

#### Scenario: 脏工作树或非 Git 目录
- **WHEN** 对过滤后的物理 staging 副本计算 `repo_fingerprint`
- **THEN** 系统 MUST 对按相对路径排序的 `(relative_path, sha256(file_bytes))` 清单取 SHA-256，反映未提交的内容变化，不依赖 Git 元数据。排除目录、`.git/`、`.yasa-cache/` 和报告输出不得影响指纹

#### Scenario: 同层切换模型或修改输入
- **WHEN** 同一层级切换底层模型（包括 Fallback），或规则包、阶段、模板、提示输入、修复反馈、生成参数或 Schema 版本变化
- **THEN** 系统 MUST 按实际端点与模型解析 `resolved_model_id`，将脱敏提示输入、反馈及生成参数纳入 `prompt_params_hash`，重新查键。不得以层级名复用其他模型的结果

### Requirement: 请求预算与 Token 结算
系统 MUST 对每次真实 HTTP 请求统一执行 `max_llm_calls` 与 `max_total_tokens` 门禁，涵盖首发、传输重试、Fallback、Schema 修复重试及重审。发出即计一次，失败不退次数。每笔按层级结算并汇总到 `tokens_by_tier`。

#### Scenario: 在途请求或重试即将超限
- **WHEN** 调用次数已达上限，或已结算量 + 在途预留量 + `estimated_prompt_tokens + max_output_tokens` 将超过 Token 上限
- **THEN** 系统 MUST 拒绝发送并置 `budget_tripped=true`，需要新请求的未完成条目标为 `BUDGET_SKIPPED`，保留已有结果，运行状态为 `PARTIAL`

#### Scenario: 正常结算或实际用量超过估算
- **WHEN** 门禁通过并原子预留 `estimated_prompt_tokens + max_output_tokens` 后发出请求且收到有效 `usage`
- **THEN** 系统 MUST 释放该笔预留并按实际用量结算，不得重复计费或截低实报数，若实际超限则熔断后续请求

#### Scenario: 缺失用量或无响应
- **WHEN** 请求已发出但无可用 `usage`，包括超时
- **THEN** 系统 MUST 释放该笔预留，按非零估算结算并标注单笔 `usage_status="estimated"`。运行级全估算为 `estimated`，全实报为 `actual`，混合为 `mixed`，无请求为 `none`
