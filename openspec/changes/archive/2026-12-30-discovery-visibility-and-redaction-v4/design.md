# Design: `discovery-visibility-and-redaction-v4`

## 1. Immutable Core 与受控边界分层

本变更严格维持既有 **Immutable Core + Versioned/Ephemeral Artifacts** 架构：

- **不变层（零改动）**：
  - 6 份冻结 Schema（`artifacts/schemas/*.json`）与 2 份基础规则包（`artifacts/rules/{python,js_ts}_mvp_cwe.json`）。
  - `runtime_diagnostics.json 1.0`（`src/yasasa/runtime_diagnostics.py`）：严格 `extra="forbid"` 契约不变。
  - `StagingFileSandbox`（`dir_fd + O_NOFOLLOW`、`262_144` B 单文件上限、无软链源头排除）。
  - `test_report_imports.py` 叶模块隔离边界（`yasasa.security` 仅依赖标准库与可选 `TYPE_CHECKING` 导入）。
- **演进层（Change 10a 最小增量）**：
  - `src/yasasa/security/redaction.py`：`redaction_v4` 与回调判定函数 `sub(fn)` + 轻量计数。
  - `src/yasasa/runner/staging.py` + `src/yasasa/recon/manifest.py`：`model_access_v3` 与共享敏感文件名常量/辅助函数。
  - `src/yasasa/pipeline/verifier.py`：`verifier_v2` 脱敏视图重试匹配 + 仅针对 `[REDACTED]` 的 `< 8` 有效字符防空洞拦截。
  - `src/yasasa/tools/code_tools.py`、`src/yasasa/gateway/client.py`、`src/yasasa/pipeline/agent_critic.py`、`src/yasasa/pipeline/state_machine.py`：接线 `redact_text` 与内存 `VisibilityMetrics`。

## 2. `redaction_v4` 共享回调匹配设计

```python
REDACTION_POLICY_VERSION = "redaction_v4"

EXEMPT_KEY_NAMES: frozenset[str] = frozenset({
    "primary_key",
    "foreign_key",
    "cache_key",
    "sort_key",
    "public_key",
    "max_tokens",
    "token_count",
    "token_type",
    "access_token_ttl",
})
```

### 2.1 执行顺序（保证豁免绝不绕过硬凭据规则）

1. **配置密钥与 `extra_secrets` 全局替换**（按长度降序，`self._secrets`）。
2. **`_PEM_BLOCK` 与 `_PEM_HEADER`**。
3. **`_ASSIGNMENT`**（`authorization` / `api_key` / `api-key` / `x-api-key`）。
4. **`_KNOWN_TOKEN_PREFIX`**（`sk-`、`ghp_`、`AIza`、`AKIA`）。
5. **共享回调 `_SECRET_ASSIGN`**（覆盖引号与无引号 YAML/TOML 值、复合键名 `*_secret` / `*_password` / `*_passwd` / `*_token` / `*_key` / `*_key_id` 及独立键 `password` / `passwd` / `secret` / `token` / `db_pass` / `key_id`）：
   - 仅匹配单赋值符 `(?<![!<>=])=(?!=)` 或单冒号 `(?<!:):(?!:)`，避免误伤 `==`、`!=`、`<=`、`>=`、`=>`、`::`。
   - 值捕获顺序优先保护 `os.environ[...]` 与 `(?:os\.)?getenv(...)`，其次为双引号/单引号字符串与无引号值。
   - 判定函数 `_should_redact_secret_assignment(key: str, raw_value: str) -> bool`：
     - `key.strip("'\"").lower() in EXEMPT_KEY_NAMES` -> `False`（精确小写全等匹配，绝不用子串/前后缀）。**`key_id`、`access_key_id`、`aws_access_key_id` 均不在豁免集合中**。
     - 剥离外层引号后若为空、`== REDACTED_TOKEN`、仅含 `${...}` 插值模板 -> `False`。
     - 若未加引号且匹配布尔/空值（`true`/`false`/`null`/`none`/`nil`）、数字（`-?\d+(?:\.\d+)?`）、环境变量/函数引用（`os.environ...`、`os.getenv...`、`process.env...`、`import.meta.env...`、`getenv(...)`、`${...}`、`$VAR`）-> `False`。
     - 其余字面量（含 `"[REDACTED]suffix"` 部分遮罩与无引号 `abc123`/`xyz`）-> `True`。
   - `Redactor.text()` 使用同一判定函数执行 `sub(fn)`：引号值保留引号形式替换为 `{quote}[REDACTED]{quote}`，无引号值替换为 `[REDACTED]`。
   - `contains_unredacted_credential()` 复用同一判定函数扫描 `_SECRET_ASSIGN` 与 `_ASSIGNMENT`，且在先执行 `extra_secrets`、`_PEM_HEADER`、`_KNOWN_TOKEN_PREFIX`、`_BEARER` 检测。
6. **`_AUTH` 与 `self._labels`**（沿用既有语义）。

### 2.2 轻量脱敏统计

- `Redactor` 新增只读属性 `redacted_lines_count: int`、`redacted_files_count: int` 与可选关键字参数 `text(value, *, file_path: str | None = None) -> str`；
- 仅在 `out != value` 时按行差异累加 `redacted_lines_count`（至少 +1），且当 `file_path is not None` 时将 `file_path` 计入去重集合 `_redacted_files`。
- `TieredModelGateway` 暴露 `redaction_stats() -> tuple[int, int]` 供 `AuditPipeline` 汇总，不破坏任何既有调用点。

## 3. `model_access_v3` 与共享敏感文件名常量

在 `src/yasasa/runner/staging.py` 导出共享常量与辅助函数，并由 `src/yasasa/recon/manifest.py` 直接导入：

- `ACCESS_POLICY_VERSION = "model_access_v3"`
- `SENSITIVE_BASENAME_PATTERNS`: `.env`、`.env.*`、`*.pem`、`*.key`、`*.p12`、`*.pfx`、`*.jks`、`*.keystore`、`id_rsa*`、`id_ed25519*`、`id_ecdsa*`、`id_dsa*`、`.netrc`、`.npmrc`、`.pypirc`、`.htpasswd`
- `CONFIG_SENSITIVE_BASENAME_PATTERNS`: `*secret*`、`*credential*`、`*passwd*`、`*password*`、`*token*`、`*prod*`、`*local*`
- `is_sensitive_basename(name: str, *, include_config_patterns: bool = False) -> bool`
- 窄例外 `is_github_workflow_path(parts: tuple[str, ...] | list[str], lower_name: str) -> bool`：
  - 仅允许精确 3 层路径 `.github/workflows/<name>.{yml,yaml}`，且 `<name>` 不以 `.` 开头。
  - **在 `hidden_path` 检查前判定**，仍继续接受 `via_symlink`、敏感文件名（含 `*secret*`/`*credential*`/`*prod*`/`*local*`/`.env*`）和 `262_144` B 大小检查。
- 只读非敏感配置白名单（语言无关）：
  - 精确名：`package.json`、`tsconfig.json`、`pyproject.toml`、`setup.cfg`
  - 通配符：`next.config.*`、`vite.config.*`、`docker-compose*.yml`
  - 路径例外：`.github/workflows/*.{yml,yaml}`
  - 命中配置白名单时强制执行 `is_sensitive_basename(lower_name, include_config_patterns=True)`（防止 `next.config.prod.js`、`vite.config.local.ts`、`docker-compose.prod.yml`、`docker-compose.secrets.yml` 等漏放）。
- 普通业务源码（`.py`/`.js`/`.ts`/`.jsx`/`.tsx`/`.mjs`/`.cjs`，未命中配置白名单与私钥/证书/env 模式）直接放行，依赖 `redaction_v4` 内容脱敏。
- `manifest.py` 继续独立维护 Stage 0 `ALLOWED_MANIFEST_BASENAMES`（如 `go.mod`、`pom.xml`、`requirements-*.txt`），并导入 `staging.py` 的 `is_sensitive_basename(..., include_config_patterns=True)` 确保不漂移。
- `DEFAULT_EXCLUDED_DIRS` 维持不包含 `scripts/`、`bin/`、`cli/`。

## 4. `EvidenceVerifier` 脱敏视图与防空洞阈值

- 保持 `VERIFIER_VERSION = "verifier_v2"`。
- `EvidenceVerifier.__init__` 增加可选 `redact_text: Callable[[str], str] | None = None`，`verify()` 增加可选 `redact_text` 参数（默认回落至构造注入或 `Redactor(()).text`）。
- 窗口匹配流程：
  1. 先对原始 staging 窗口 `raw_window = "\n".join(lines[lo - 1 : hi])` 做子串与空白归一化匹配。
  2. 若未命中且 `redacted_window = redact_text(raw_window)` 满足 `redacted_window != raw_window`，再对 `redacted_window` 重试匹配（覆盖多行跨界脱敏如 PEM 块与无引号 YAML/TOML）。
  3. **仅当 `REDACTED_TOKEN in citation.symbol_or_quote.strip()`** 时，计算 `len(_SEMANTIC_CHAR_RE.findall(target.replace(REDACTED_TOKEN, "")))`；若 `< 8`，返回 `passed=False`、`hollow_redacted=True` 与脱敏失败原因（不污染非空洞引文的 `hallucination_rejected`）。
  4. 所有失败消息中的引用文本均经过 `redact_text()`，`RedactionError` 穿透中止不吞异常。
- `AuditPipeline` 与 `BoundedCriticAgent` 均向 `verifier.verify()` 传入 `redact_text=gateway.redact_text` 以对齐会话级端点密钥。

## 5. 可观测性计数设计（零改动 `runtime_diagnostics.json 1.0`）

为严格避免破坏 `runtime_diagnostics.json 1.0` 的 `extra="forbid"` 校验与既有测试，本变更**不修改** `src/yasasa/runtime_diagnostics.py` 或其 schema 版本，改为在 `src/yasasa/pipeline/state_machine.py` 定义内存只读 dataclass `VisibilityMetrics`：

```python
@dataclass(frozen=True, slots=True)
class VisibilityMetrics:
    staging_excluded_source_files: int = 0
    tool_empty_result_counts: dict[str, int] = field(default_factory=dict)
    redacted_lines_count: int = 0
    redacted_files_count: int = 0
```

- `AuditPipeline.last_visibility_metrics` 在每次 `run()` 结束后更新：
  - `staging_excluded_source_files`：统计 `staging.model_excluded_reasons` 中扩展名属于 `profile.source_extensions` 的文件数。
  - `tool_empty_result_counts`：`ToolDispatcher.execute_readonly()` 维护空结果计数（`item_count == 0` 且 `status_code in {"OK", "TRUNCATED", "NOT_FOUND"}`），由 `BoundedCriticAgent` 汇总回传。
  - `redacted_lines_count` / `redacted_files_count`：读取自 `gateway.redaction_stats()`。
- 限制说明：该计数为进程内与终端/调用方可见指标，不落入 `runtime_diagnostics.json 1.0`；待 Change 10b/11 评估 `tree-sitter` 排期时可根据实测需要决定是否独立升级 sidecar 版本。
