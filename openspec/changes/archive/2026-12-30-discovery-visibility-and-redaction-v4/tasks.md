# Tasks

## 1. `redaction_v4` 与轻量脱敏计数

- [x] 1.1 更新 `src/yasasa/security/redaction.py`：升级 `REDACTION_POLICY_VERSION = "redaction_v4"`；抽出 `EXEMPT_KEY_NAMES`（精确小写集合，不含 `key_id`）及 `Redactor.text()` 与 `contains_unredacted_credential()` 共用的回调匹配函数，覆盖无引号 YAML/TOML 值、复合键名（`*_secret`/`*_password`/`*_passwd`/`*_token`/`*_key`/`*_key_id`/`key_id`），仅脱敏字面量并放行 `os.environ[...]`、`process.env.*`、`getenv(...)`、`${...}`、布尔/null/数字、`[REDACTED]`，确保豁免不绕过 `extra_secrets` 与 `_KNOWN_TOKEN_PREFIX`；增加 `redacted_lines_count` / `redacted_files_count` 与可选 `file_path` 统计参数。
- [x] 1.2 更新并扩充 `tests/test_security_redaction.py`：覆盖 `redaction_v4` 版本断言、`key_id` / `access_key_id` / `aws_access_key_id` 必脱敏、精确豁免不放过前缀/后缀变体、`extra_secrets` 与 `_KNOWN_TOKEN_PREFIX` 覆盖豁免、无引号 YAML/TOML、表达式/布尔/数字放行、部分遮罩拦截以及 `redacted_lines_count` / `redacted_files_count`。运行 `.venv/bin/pytest -q tests/test_security_redaction.py tests/test_gateway_cache.py tests/test_real_cve_benchmark_dataset.py` 验证。

## 2. `model_access_v3` 与共享敏感文件名判定

- [x] 2.1 更新 `src/yasasa/runner/staging.py`：升级 `ACCESS_POLICY_VERSION = "model_access_v3"`；导出共享敏感文件名常量（`SENSITIVE_BASENAME_PATTERNS`、`CONFIG_SENSITIVE_BASENAME_PATTERNS`）与 `is_sensitive_basename()`；在 `hidden_path` 检查前加入精确 `.github/workflows/*.{yml,yaml}` 例外（仍拦截软链、敏感名与超限文件）；新增非敏感配置白名单（`package.json`、`tsconfig.json`、`pyproject.toml`、`setup.cfg`、`next.config.*`、`vite.config.*`、`docker-compose*.yml`、`.github/workflows/*.{yml,yaml}`，显式排除 `.env*`/`*secret*`/`*credential*`/`*passwd*`/`*password*`/`*token*`/`*prod*`/`*local*`）；放行普通业务源码文件（如 `token.py`/`credentials.py`/`secret_store.py`/`password_utils.py`）。
- [x] 2.2 更新 `src/yasasa/recon/manifest.py`：移除第二份 `_SENSITIVE_BASENAME_PATTERNS`，复用 `runner/staging.py` 的 `is_sensitive_basename(..., include_config_patterns=True)`，保持 Stage 0 独立 `ALLOWED_MANIFEST_BASENAMES` 不变。
- [x] 2.3 更新 `tests/test_runner_staging.py` 与 `tests/test_recon_manifest.py`：断言 `model_access_v3`、共享常量、普通业务源码放行、私钥/证书/env 拒绝、配置白名单放行与 `*prod*`/`*local*`/`*secret*` 拒绝、`.github/workflows/ci.yml` 放行而 `.github/workflows/deploy-prod.yml`/`.github/workflows/.env.yml`/软链拒绝，以及 `DEFAULT_EXCLUDED_DIRS` 未排除 `scripts/`/`bin/`/`cli/`。运行 `.venv/bin/pytest -q tests/test_runner_staging.py tests/test_recon_manifest.py` 验证。

## 3. `EvidenceVerifier` 脱敏视图兼容与观测指标

- [x] 3.1 更新 `src/yasasa/pipeline/verifier.py`：支持可选 `redact_text`，优先原始窗口匹配、未命中且发生脱敏变化时在脱敏窗口视图重试（支持多行引文）；仅在引文实际含 `[REDACTED]` 时应用 `< 8` 有效字符防空洞降级（新增 `hollow_redacted: bool = False`，不误拒 `return`/`x = y`/`auth()`，不将纯空洞引用误计为 `hallucination_rejected`）；对失败信息中的引用文本执行脱敏。
- [x] 3.2 在 `src/yasasa/tools/code_tools.py`、`src/yasasa/gateway/client.py`、`src/yasasa/pipeline/agent_critic.py`、`src/yasasa/pipeline/state_machine.py` 接入：空结果计数 `empty_result_counts`、`_find_defs_in_text` 跳过非 `.py` 配置、向 `verifier.verify()` 传入 `redact_text=gateway.redact_text`、跳过纯空洞引用的 `hallucination_rejected` 计数、暴露内存 `VisibilityMetrics`（`staging_excluded_source_files`、`tool_empty_result_counts`、`redacted_lines_count`、`redacted_files_count`），不改动 `runtime_diagnostics.json 1.0`。
- [x] 3.3 扩充 `tests/test_evidence_verifier.py` 与相关测试：覆盖单行/多行脱敏视图匹配、含 `[REDACTED]` 且 `< 8` 有效字符降级、`return`/`x = y`/`auth()` 放行、失败反馈脱敏、`RedactionError` 穿透、`VisibilityMetrics` 统计与 `runtime_diagnostics.json 1.0` 兼容性。运行 `.venv/bin/pytest -q tests/test_evidence_verifier.py tests/test_runtime_diagnostics.py tests/test_report_imports.py tests/test_agent_critic.py` 验证。

## 4. 全量门禁与本地提交

- [x] 4.1 运行全部必过门禁：
  - `.venv/bin/ruff check src tests`
  - `.venv/bin/ruff format --check src tests`
  - `.venv/bin/pytest -q --ignore-glob='tests/*_wsl_integration.py'`
  - `.venv/bin/pytest -q tests/test_change6_wsl_integration.py`（检查 `pgrep -a yasa` 为空）
  - `/home/dopetaiga/.bun/bin/bun /home/dopetaiga/.bun/bin/openspec validate "discovery-visibility-and-redaction-v4" --strict --json`
- [x] 4.2 校验 `artifacts/schemas/*.json` 与 `artifacts/rules/*.json` SHA-256 与基线逐字节一致，更新本文件勾选状态并在 `feat/change10a-visibility-and-redaction-v4` 创建本地提交（不推送、不建 PR）。
