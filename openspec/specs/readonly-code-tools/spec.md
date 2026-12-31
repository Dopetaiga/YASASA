# readonly-code-tools Specification

## Purpose

建立扫描清单与模型访问白名单分离的只读代码取证沙箱，在固定目录描述符与硬资源上限下提供 4 项纯 Python 确定性代码调查工具及标准 OpenAI `tools` Schema，防止目标仓敏感文件泄漏、路径逃逸、符号链接竞态与提示词注入越权。

## Requirements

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
系统 MUST 提供 5 项确定性只读工具（`TOOL_IMPL_VERSION = "tools_v4"`），沿用既有沙箱、脱敏与字符/行数/扫描/AST/超时上限；`search_code` 仅支持字面量检索。`read_symbol_definition` MUST 支持可选 `mode: "auto" | "outline" | "body"`（默认 `"auto"`），优先匹配 `Class.method`，对超大 Python 类返回方法行号大纲并附跨度与续读提示。`ToolDispatcher` MUST 记录 `empty_result_counts`。

#### Scenario: 跨文件解析自定义 Sink 或模块级白名单定义
- **WHEN** 模型在已授权的 `app/helper.py` 中看到 `from custom_runtime import shell_exec_tool`，或在已授权的 `src/route.ts` 中看到 `import { runShell } from './execHelper'`，并调用 `read_symbol_definition`
- **THEN** 工具 MUST 仅通过静态分析（Python AST 或 JS/TS 静态声明与相对路径 `./`/`../` 导入解析）返回同仓授权白名单内对应函数/类/顶层常量的定义片段（附带相对路径与 1-based `L0001:` 行号），且不对 `.json`/`.toml`/`.yml` 配置文件做无意义 Python AST 解析；绝不 `import`、加载或执行目标代码

#### Scenario: 超大 Python 类默认返回方法大纲且避免无意义截断
- **WHEN** 模型对一个超过 120 行的 Python 类 `Repo` 调用 `read_symbol_definition(symbol="Repo", file_path="git/repo/base.py")`（默认 `mode="auto"`）
- **THEN** 工具 MUST 返回 `view_mode="outline"`、`original_end_line`、`total_lines` 与按行号升序的最多 25 项方法大纲（含每方法起止行号与签名），整体 JSON 长度 `<= 4_000` 字符且不将整类前 120 行强行标为 `LINE_LIMIT` 截断；显式传 `mode="body"` 时返回受 `120` 行与 `4_000` 字符限制的正文及 `next_start_line` 与 `truncation_hint`

#### Scenario: 限定名 `Class.method` 优先匹配且不混入无关同名方法
- **WHEN** 同一 Python 文件含顶层函数 `def clone()`、`class Other: def clone()` 与 `class Repo: def clone()`，模型调用 `read_symbol_definition(symbol="Repo.clone", file_path=...)`
- **THEN** 工具 MUST 优先精确返回 `Repo.clone` 的定义，不得将无关 `Other.clone` 或模块级 `clone` 一并塞入返回列表挤占 `4_000` 字符封套

#### Scenario: 已命中结果达到上限时不伪造 `RESOURCE_LIMIT`
- **WHEN** 跨文件查找已收集满 3 个匹配定义且尚未触及扫描预算终止分支
- **THEN** 返回结果仅按实际截断情况标注 `ITEM_LIMIT` / `LINE_LIMIT` / `CHAR_LIMIT` / `ENVELOPE_LIMIT`，不得附带无关 `RESOURCE_LIMIT`

#### Scenario: 使用 search_code 检索路由字符串与装饰器且防 ReDoS 与越界
- **WHEN** 模型调用 `search_code(query="@app.route('/api/", path_glob="**/*.py", case_sensitive=True)`，而目标仓同时包含敏感文件 `.env` 与仓内符号链接 `src/linked.py`（均含匹配字符串）
- **THEN** `search_code` MUST 仅在 `model_accessible_files` 白名单普通文件中按读取前累计 `2 MiB` 预算以线性字面量检索（`2 <= len(query) <= 128`，拒绝 `\x00`/换行）返回最多 20 条匹配相对路径、1-based `L0001:` 行号与脱敏摘要，绝不暴露 `.env` 或软链内容，且对 `.*(a+)+$` 按纯字面量处理零 ReDoS

#### Scenario: 非法标识符、超限文件或超长输出
- **WHEN** 模型传入含正则元字符/超长符号、非法 `mode` 值、对 `search_code` 传入长度 `< 2` / `> 128` / 含换行或 `..` 的参数、请求超出 120 行、命中超 `262_144` 字节文件、触发深度/节点上限或最终序列化 JSON 超过 4,000 字符
- **THEN** 工具 MUST 拒绝非法参数返回结构化错误，或截断输出并明确标注 `truncated=true` 且保持合法 JSON，绝不发生 ReDoS、递归栈溢出、内存膨胀或未捕获异常

#### Scenario: 空结果计数记录且不改变工具封套
- **WHEN** 调用 `search_code`、`find_references`、`read_symbol_definition` 或 `list_repo_files` 返回 `0` 项命中或 `NOT_FOUND`
- **THEN** `ToolDispatcher.empty_result_counts` MUST 按工具名递增 1，且返回给模型的 JSON 观察封套与 `status_code` 保持原契约不变

### Requirement: 终止工具协议闭环与重复调用抑制
系统 MUST 将结论提交建模为标准工具 `submit_verdict`（参数 Schema 与 `CriticResponse` 一致），由统一 `BoundedAgentLoop` 唯一执行协议校验、重复抑制与软拦截。单轮只读并行上限由 `max_readonly_calls_per_turn` 控制（默认 `8`，范围 `1..16`，原始调用硬上限 `32`），超限只读批量 MUST 软拦截回填 `BATCH_LIMIT_SKIPPED` 保持 1:1 `tool_call_id` 闭合；结构性违规整轮拒绝。

#### Scenario: 重复调用拦截与非法单轮拒绝
- **WHEN** 模型重复传入相同参数调用 `read_file_lines` 或 `search_code`，或在同一响应中返回超 32 条原始调用、重复 `tool_call_id` 或混杂 `submit_verdict` 与 `read_file_lines`
- **THEN** 重复调用 MUST 由 `BoundedAgentLoop` 统一返回简短复用提示而不重复倾倒源码；非法整轮 MUST 被拒绝并按协议错误/收敛规则处理，禁止遗留悬空 `tool_call_id`

#### Scenario: 单轮合法只读批量超限软拦截
- **WHEN** 模型在单轮返回超过 `max_readonly_calls_per_turn`（且不超过 `32`）条合法只读工具调用
- **THEN** 内核 MUST 执行前 `N` 条并对剩余条目回填 `BATCH_LIMIT_SKIPPED` 合法 JSON 观察（不写入去重集合），保持 `tool_call_id` 1:1 闭合而不误中止审计

### Requirement: 观察封套、交付量与轨迹一致
系统 MUST 在内容裁剪、脱敏、JSON 转义与封套限长后统一确定状态。诊断以实际交付的 JSON 字符数（Unicode 码点）计量，保留所有生效的裁剪原因。每条工具观察最多 4,000 字符，始终可解析，成功裁剪不得记录为 `OK`。

#### Scenario: 脱敏和转义改变长度
- **WHEN** `_exec_read_lines` 或 `_exec_read_symbol` 返回含控制字符、引号或需脱敏的内容
- **THEN** 先脱敏字段，按 JSON 转义后长度预算，禁止对已序列化 JSON 调用 `Redactor.text()`。每次缩短均重测完整封套，构造 `ToolTraceStep` 前将成功裁剪的 `status_code` 统一为 `TRUNCATED`，错误保留原码

#### Scenario: 仅封套超限
- **WHEN** 读取不足 120 行，正文在限内，但含引号、反斜杠和多字节字符，序列化后长 4,001 字符
- **THEN** 重新封装并复测转义后的长度，观察与轨迹均为 `TRUNCATED`、`truncated=true`，原因含 `ENVELOPE_LIMIT`，`delivered_chars` 等于最终字符串长度且不超过 4,000。恰好 4,000 且无裁剪时为 `OK`、false、空原因

#### Scenario: 行数、正文和资源限制
- **WHEN** 请求现存 121 行、单行正文过长、结果数量超限，或触发协作式超时
- **THEN** 前三者分别记 `LINE_LIMIT`、`CHAR_LIMIT`、`ITEM_LIMIT`，多重裁剪保留各原因。超时保留原错误或部分结果语义，未裁剪时不得伪造字符裁剪，禁止扩大读取范围或吞掉脱敏错误

### Requirement: 同次运行内的受限读取与观察复用
系统 MUST 默认关闭跨条目复用。实验只允许当前运行、当前物理 staging 快照、同一访问策略与信任域下复用已授权的确定性读取及完整脱敏观察。每次命中仍执行安全访问检查和逻辑资源计量。不得缓存模型生成结果、拒绝、部分结果和错误。定位现切与验真始终安全现读。

#### Scenario: 两个条目读取同一区间
- **WHEN** 开启复用，两个条目分别读取同一已授权文件的 3 至 7 行，期间文件身份与策略不变
- **THEN** 第二次允许复用，交付内容与冷读一致，使用本轮调用标识、耗时和配额。分别统计实际读次数与字节、读取命中和观察命中，禁止计为模型结果命中。同轮或同会话重复请求仍先按既有规则抑制

#### Scenario: 实际路由与文件身份
- **WHEN** 当前 `loop.active_trust_domain` 不同于 `routes[0]` 所在域，或相对路径有等价写法
- **THEN** 仅对 `read_file_lines` 使用实时域和不可变作用域键 `(run_id, snapshot_id, repo_fingerprint, language, trust_domain)`，另含 `normalized_rel_path`、白名单、策略版本、沙箱限额及设备、inode、大小、mtime_ns、ctime_ns。观察键另含工具与规范化参数，`truncated=True` 禁止复用
- **AND** 每次按原沙箱安全打开并复查。域未知或 `fstat` 的 `st_ino`、`st_mtime_ns`、`st_ctime_ns` 任一为零或不确定即旁路，读前后身份不同不入库。两类命中均按 `st.st_size` 检查并扣减适用的 `max_remaining_scan_bytes`，余额不足不得命中

#### Scenario: 权限变化、资源耗尽和生命周期
- **WHEN** 快照、文件身份、白名单、信任域、语言、工具版本或脱敏策略变化，文件被换成链接，或达到 2 MiB、500 文件、单文件 256 KiB、协作式 2 秒限制
- **THEN** 不得交付过期内容，按原沙箱拒绝或重新安全读取。内存条目合计最多 64 项、有效载荷最多 2 MiB，超限淘汰或旁路。`AuditPipeline` 在 `finally` 清空，不跨基线、样本、修复前后快照或运行，不写磁盘
