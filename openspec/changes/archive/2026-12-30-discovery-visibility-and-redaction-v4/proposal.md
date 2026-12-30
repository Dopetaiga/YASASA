# Proposal: 视野解锁与脱敏策略升级（Change 10a: `discovery-visibility-and-redaction-v4`）

## Why

对照 Change 10 RFC v1.1 与 `main @ a924fe9` 源码核实，当前 `yasasa` 在进入自主审计 Agent 循环（Change 10b）前存在三类基础“视野盲区”与耦合风险：

1. **`model_access_v2` 误杀普通业务源码与非敏感配置**：`src/yasasa/runner/staging.py` 按 `*token*`、`*secret*`、`*credential*`、`*password*` 拦截文件名，将 `token.py`、`credentials.py`、`secret_store.py`、`password_utils.py` 等高价值鉴权源码排除在 `model_accessible_files` 之外；同时 `hidden_path` 检查拦截 `.github/workflows/*.{yml,yaml}`，且 `package.json`、`tsconfig.json`、`pyproject.toml`、`setup.cfg`、`next.config.*`、`vite.config.*`、`docker-compose*.yml` 不可供只读调查工具读取。此外，`src/yasasa/recon/manifest.py` 维护着第二份独立的 `_SENSITIVE_BASENAME_PATTERNS`，存在漂移风险。
2. **`redaction_v3` 对无引号配置/复合键名覆盖不足且易误伤非敏感键/表达式**：当前仅覆盖少数引号赋值模式，未覆盖无引号 YAML/TOML 值（如 `secret: abc123`、`db_password = xyz`）与复合键名（`*_secret`、`*_password`、`*_passwd`、`*_token`、`*_key`、`key_id` / `*_key_id`），同时缺少对环境变量/表达式引用（`os.environ[...]`、`process.env.*`、`getenv(...)`、`${...}`、布尔/整数、`[REDACTED]`）与精确小写非敏感键名的区分。
3. **`EvidenceVerifier` 直接匹配原始未脱敏 staging 文件**：当工具输出经 `redaction_v4` 脱敏后，模型引用脱敏视图中的代码行（如含 `[REDACTED]` 的多行片段）可能无法在原始 staging 文本中命中；同时若不加限定地启用“有效字符 `< 8`”防空洞阈值，会误杀 `return`、`x = y`、`auth()` 等合法短代码行。

## What Changes

- **脱敏策略升级至 `redaction_v4`（`src/yasasa/security/redaction.py`）**：
  - 将 `REDACTION_POLICY_VERSION` 升至 `"redaction_v4"`（使旧 SQLite `GatewayCache` 自动失效）。
  - 提取 `Redactor.text()` 与 `contains_unredacted_credential()` 共用的回调式 `sub(fn)` 匹配逻辑，覆盖无引号 YAML/TOML 值、复合键名（`*_secret`、`*_password`、`*_passwd`、`*_token`、`*_key`、`*_key_id` 及 `key_id`）。
  - 仅脱敏字面量值，放行 `os.environ[...]`、`process.env.*`、`getenv(...)`、`${...}`、裸布尔/null/数字与 `[REDACTED]`。
  - 引入精确小写键名豁免集合（`primary_key`、`foreign_key`、`cache_key`、`sort_key`、`public_key`、`max_tokens`、`token_count`、`token_type`、`access_token_ttl`），**严禁豁免 `key_id`（含 `access_key_id`、`aws_access_key_id`）**，且任何豁免不得绕过 `extra_secrets` 与 `_KNOWN_TOKEN_PREFIX`（`sk-`、`ghp_`、`AIza`、`AKIA`）。
  - 在 `Redactor` 增加轻量计数 `redacted_lines_count` / `redacted_files_count`（向后兼容既有调用点）。
- **访问策略升级至 `model_access_v3`（`src/yasasa/runner/staging.py` + `src/yasasa/recon/manifest.py`）**：
  - 将 `ACCESS_POLICY_VERSION` 升至 `"model_access_v3"`。
  - 抽取共享敏感文件名模式与辅助函数（私钥/证书/凭据库与配置文件敏感模式），消除 `staging.py` 与 `recon/manifest.py` 的双份清单漂移。
  - 放行普通 `.py`/`.js`/`.ts`/`.jsx`/`.tsx`/`.mjs`/`.cjs` 业务源码（含 `token.py`、`credentials.py`、`secret_store.py`、`password_utils.py`），依靠 `redaction_v4` 内容脱敏兜底；继续拦截私钥/证书/凭据文件（`*.key`、`*.pem`、`*.p12`、`*.pfx`、`*.jks`、`*.keystore`、`id_rsa*`、`id_ed25519*`、`id_ecdsa*`、`id_dsa*`、`.netrc`、`.npmrc`、`.pypirc`、`.htpasswd`、`.env`、`.env.*`）。
  - 新增只读非敏感配置白名单：`package.json`、`tsconfig.json`、`pyproject.toml`、`setup.cfg`、`next.config.*`、`vite.config.*`、`docker-compose*.yml`、`.github/workflows/*.{yml,yaml}`，显式排除 `.env*`、`*secret*`、`*credential*`、`*prod*`、`*local*`。
  - 在 `staging.py` 的 `hidden_path` 检查前为 `.github/workflows/*.{yml,yaml}` 开精确例外（仍强制无软链、非敏感、`< 262_144` B）；`manifest.py` 保持 Stage 0 独立清单发现职责。
  - 保持 `DEFAULT_EXCLUDED_DIRS` 不排除 `scripts/`、`bin/`、`cli/`。
- **`EvidenceVerifier` 脱敏视图兼容（`src/yasasa/pipeline/verifier.py`）**：
  - 优先匹配原始 staging 文本；若不命中且该窗口经当前 `Redactor.text()` 发生变更，则在脱敏窗口视图上重试匹配（确保多行引文与工具输出一致）。
  - **防空洞证据降级仅对引文实际包含 `[REDACTED]` 时触发**：剥离 `[REDACTED]` 后若有效非空白/非标点字符 `< 8`，标记 `passed=False`、`hollow_redacted=True` 并附明确脱敏原因（`NEEDS_REVIEW_UNVERIFIED`），绝不误拒 `return`、`x = y`、`auth()` 等合法未脱敏短代码行。
  - 对失败信息中的引用文本执行脱敏，严禁持久化原始未脱敏源码。
- **零破坏观测计数（内存 / CLI 摘要）**：
  - 保持 `runtime_diagnostics.json 1.0` 冻结契约与严格 `extra="forbid"` 零改动。
  - 以内存 dataclass `VisibilityMetrics` 统计 `staging_excluded_source_files`、`tool_empty_result_counts`、`redacted_lines_count`、`redacted_files_count`，并在 `AuditPipeline.last_visibility_metrics` 暴露。

## Out of Scope

- **不实现 Change 10b**：不新增 `Caseboard`、`HypothesisPlanner`、`Investigator`、`--audit-profile agent`、`ScopedBudgetView`、`caseboard.json` 或 `review_queue.md`。
- **不改动 6 份冻结 Schema 与基础规则包**：`artifacts/schemas/*.json` 与 `artifacts/rules/{python,js_ts}_mvp_cwe.json` 保持字节 SHA-256 零改动。
- **不改动 `runtime_diagnostics.json 1.0` Schema**：新增观测计数仅在内存 dataclass 中维护。
- **严格防御性静态分析边界**：不生成 Exploit/Payload、不动态执行目标仓、不修改目标仓、不自动向外部仓库提交任何 PR/Issue/公告。
