# readonly-code-tools Specification (Delta)

## MODIFIED Requirements

### Requirement: 扫描清单与模型访问白名单分离
系统 MUST 将 `StagingView.file_manifest`（供 YASA 引擎扫描）与 `model_accessible_files` 严格分离（`ACCESS_POLICY_VERSION = "model_access_v3"`）。白名单放行当前语言普通业务源码与语言无关非敏感配置白名单（含精确 3 层路径例外 `.github/workflows/*.{yml,yaml}`，于 `hidden_path` 前判定），继续拒绝符号链接源头、超 `262_144` B 文件、其他隐藏路径、私钥/证书/凭据/`.env` 与敏感配置模式。`staging.py` 与 `recon/manifest.py` MUST 共用同一份敏感文件名常量与判定函数。`DEFAULT_EXCLUDED_DIRS` MUST 保持不包含 `scripts/`、`bin/`、`cli/`。

#### Scenario: 目标仓含敏感文本与仓内文件或目录符号链接
- **WHEN** 目标仓（Python 或 JS/TS）包含 `.env`、`config/secrets.yaml`、`keys/private.pem`、`.hidden/app.ts`、仓内文件符号链接 `src/link.ts` 或仓内目录符号链接 `src/linked_pkg/`（其下含普通 `.ts` 文件）
- **THEN** 复制阶段 MUST 向下透传 `via_symlink` 标记，将 `.env`、`keys/private.pem`、`.hidden/app.ts`、`src/link.ts` 及整棵符号链接子树排除出 `model_accessible_files`；切片器、只读工具与验真器均共用同一安全读策略且不得读取或暴露其内容
- **AND** 若 SARIF 污点链 `finding.hops` 经过非白名单文件，进入 LLM Prompt、报告与草稿前 MUST 将对应 `hop.snippet` 替换为 `"[EXCLUDED_BY_MODEL_ACCESS_POLICY]"`

#### Scenario: 放行业务鉴权源码与非敏感配置并继续拦截密钥与生产配置
- **WHEN** 目标仓同时包含 `app/token.py`、`app/credentials.py`、`app/secret_store.py`、`app/password_utils.py`、`package.json`、`pyproject.toml`、`tsconfig.json`、`setup.cfg`、`next.config.mjs`、`vite.config.ts`、`docker-compose.yml`、`.github/workflows/ci.yml`，以及 `.env`、`.env.local`、`app/private.pem`、`app/server.key`、`app/id_rsa`、`docker-compose.prod.yml`、`next.config.prod.js`、`vite.config.local.ts`、`.github/workflows/deploy-prod.yml`、`.github/workflows/.env.yml`、仓内软链 `.github/workflows/link.yml` 和 `src/linked_pkg/mod.py`
- **THEN** 前 12 类普通非敏感文件 MUST 进入 `model_accessible_files`（依靠 `redaction_v4` 内容脱敏保护）；后 12 类敏感/生产/本地/隐藏/软链文件 MUST 被排除并记录准确排除原因（`symlink_origin`、`hidden_path` 或 `sensitive_filename`）

#### Scenario: staging 与 manifest 共用敏感文件名判定无漂移
- **WHEN** `recon/manifest.py` 校验 Stage 0 候选清单文件名
- **THEN** MUST 调用 `runner/staging.py` 导出的共享敏感文件名判定函数（含 `*secret*`、`*credential*`、`*passwd*`、`*password*`、`*token*`、`*prod*`、`*local*` 配置敏感模式），并继续保持 Stage 0 独立 `ALLOWED_MANIFEST_BASENAMES`（如 `go.mod` 不因 `model_access_v3` 被误改）

#### Scenario: 固定目录描述符防竞态读取
- **WHEN** 切片器、只读工具或验真器读取授权白名单内的源码或配置白名单文件
- **THEN** 沙箱 MUST 通过固定 staging 根目录文件描述符（`dir_fd`）、逐路径组件 `O_NOFOLLOW`、`fstat` 核验普通文件与 `262_144` 字节上限及有界读取完成访问，拒绝 `..`、绝对路径、目录、FIFO/设备与二进制文件，对原仓和 staging 目录零写入

### Requirement: 确定性只读代码取证工具与资源上限
系统 MUST 提供 5 项确定性只读工具（`read_file_lines`、`read_symbol_definition`、`find_references`、`list_repo_files`、`search_code`），以标准 OpenAI `tools` Schema 导出（`TOOL_IMPL_VERSION = "tools_v3"`），共用 `StagingFileSandbox`、`redaction_v4` 与既有字符/行数/扫描/AST/超时上限；`search_code` 仅支持字面量子串检索。`ToolDispatcher` MUST 记录按工具名聚合的 `empty_result_counts` 供上层观测使用。

#### Scenario: 跨文件解析自定义 Sink 或模块级白名单定义
- **WHEN** 模型在已授权的 `app/helper.py` 中看到 `from custom_runtime import shell_exec_tool`，或在已授权的 `src/route.ts` 中看到 `import { runShell } from './execHelper'`，并调用 `read_symbol_definition`
- **THEN** 工具 MUST 仅通过静态分析（Python AST 或 JS/TS 静态声明与相对路径 `./`/`../` 导入解析）返回同仓授权白名单内对应函数/类/顶层常量的定义片段（附带相对路径与 1-based `L0001:` 行号），且不对 `.json`/`.toml`/`.yml` 配置文件做无意义 Python AST 解析；绝不 `import`、加载或执行目标代码

#### Scenario: 使用 search_code 检索路由字符串与装饰器且防 ReDoS 与越界
- **WHEN** 模型调用 `search_code(query="@app.route('/api/", path_glob="**/*.py", case_sensitive=True)`，而目标仓同时包含敏感文件 `.env` 与仓内符号链接 `src/linked.py`（均含匹配字符串）
- **THEN** `search_code` MUST 仅在 `model_accessible_files` 白名单普通文件中按读取前累计 `2 MiB` 预算以线性字面量检索（`2 <= len(query) <= 128`，拒绝 `\x00`/换行）返回最多 20 条匹配相对路径、1-based `L0001:` 行号与脱敏摘要，绝不暴露 `.env` 或软链内容，且对 `.*(a+)+$` 按纯字面量处理零 ReDoS

#### Scenario: 非法标识符、超限文件或超长输出
- **WHEN** 模型传入含正则元字符/超长符号、对 `search_code` 传入长度 `< 2` / `> 128` / 含换行或 `..` 的参数、请求超出 120 行、命中超 `262_144` 字节文件、触发深度/节点上限或最终序列化 JSON 超过 4,000 字符
- **THEN** 工具 MUST 拒绝非法参数返回结构化错误，或截断输出并明确标注 `truncated=true` 且保持合法 JSON，绝不发生 ReDoS、递归栈溢出、内存膨胀或未捕获异常

#### Scenario: 空结果计数记录且不改变工具封套
- **WHEN** 调用 `search_code`、`find_references`、`read_symbol_definition` 或 `list_repo_files` 返回 `0` 项命中或 `NOT_FOUND`
- **THEN** `ToolDispatcher.empty_result_counts` MUST 按工具名递增 1，且返回给模型的 JSON 观察封套与 `status_code` 保持原契约不变
