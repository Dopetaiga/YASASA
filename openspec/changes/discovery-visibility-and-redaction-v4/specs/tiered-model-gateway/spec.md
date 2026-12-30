# tiered-model-gateway Specification (Delta)

## MODIFIED Requirements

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
