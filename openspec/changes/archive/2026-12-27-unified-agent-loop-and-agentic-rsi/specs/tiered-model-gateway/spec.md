# Spec Delta

## MODIFIED Requirements

### Requirement: 统一模型出站与持久化脱敏边界
系统 MUST 将全部脱敏正则并集、凭据提取入口与 `RedactionError` 收敛至单一权威模块 `src/yasa_agent/security/redaction.py`（`REDACTION_POLICY_VERSION = "redaction_v3"`），由 `gateway/redaction.py`、`runner/executor.py`、`report/_sanitize.py`、`eval/reporting.py` 与 `cli.py` 统一复用（保留原公开导入与各报告类型化适配器）。全部已配置端点凭据与默认 `extra_secrets` MUST 不分长度全域严格脱敏，覆盖带空格引号赋值、`sk-[A-Za-z0-9_-]{5,}`、PEM 私钥与口令字面量。`RedactionError` 为终止性错误，MUST 立即中止调用或落盘且禁止继续路由或重试。

#### Scenario: 源码内嵌私钥或模拟令牌触发统一脱敏
- **WHEN** 端点配置短凭据（如 5 字符）或长凭据、URL 凭据与认证头，或授权源码、工具观察、模型输出、报告字段中出现 `sk-first`、`Authorization: Token 'quoted credential'`、PEM 私钥块或 `password = "..."` 字面量
- **THEN** HTTP 请求体、SQLite 缓存、终端摘要、日志、审计/评测/进化全部报告、`candidate.diff` 及社区草稿均不得出现原始敏感值，且报告枚举、`finding_id` 关联与数值字段保持结构有效

#### Scenario: 脱敏异常作为终止性 Fail-Closed 阻断跨端点重试与落盘
- **WHEN** `Redactor` 在构造出站请求或持久化写出前抛出 `RedactionError`
- **THEN** 网关 MUST 立即向上抛出终止性 `RedactionError`，严禁将其吞为端点错误并尝试 Fallback 备用端点或重试；报告与缓存写出器 MUST 立即中止且不落盘未脱敏正文
