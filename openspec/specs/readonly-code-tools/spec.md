# readonly-code-tools Specification

## Purpose

建立扫描清单与模型访问白名单分离的只读代码取证沙箱，在固定目录描述符与硬资源上限下提供 4 项纯 Python 确定性代码调查工具及标准 OpenAI `tools` Schema，防止目标仓敏感文件泄漏、路径逃逸、符号链接竞态与提示词注入越权。

## Requirements

### Requirement: 扫描清单与模型访问白名单分离
系统 MUST 将 `StagingView.file_manifest`（供 YASA 引擎扫描）与 `model_accessible_files`（供切片器、Prompt 跳点片段、只读工具与验真反馈访问）严格分离。模型访问白名单按当前生效语言仅允许受控源码普通文件（`python` 仅 `.py`；`javascript` 仅 `.js/.ts/.jsx/.tsx/.mjs/.cjs`），拒绝隐藏路径分量、常见敏感文件名（如 `.env*`、`*.pem`、`*.key`、`*secret*`、`*credential*`、`id_rsa*`）、任何源头或祖先目录为符号链接的复制文件（即使源链接指向仓内）以及超过单文件 256 KiB（`262_144` 字节）上限的文件。

#### Scenario: 目标仓含敏感文本与仓内文件或目录符号链接
- **WHEN** 目标仓（Python 或 JS/TS）包含 `.env`、`config/secrets.yaml`、`keys/private.pem`、`.hidden/app.ts`、`src/secrets.ts`、仓内文件符号链接 `src/link.ts` 或仓内目录符号链接 `src/linked_pkg/`（其下含普通 `.ts` 文件）
- **THEN** 复制阶段 MUST 向下透传 `via_symlink` 标记，将上述全部路径及其整棵符号链接子树排除出 `model_accessible_files`；切片器、只读工具与验真器均共用同一安全读策略且不得读取或暴露其内容
- **AND** 若 SARIF 污点链 `finding.hops` 经过非白名单文件，进入 LLM Prompt、报告与草稿前 MUST 将对应 `hop.snippet` 替换为 `"[EXCLUDED_BY_MODEL_ACCESS_POLICY]"`

#### Scenario: 固定目录描述符防竞态读取
- **WHEN** 切片器、只读工具或验真器读取授权白名单内的源码文件
- **THEN** 沙箱 MUST 通过固定 staging 根目录文件描述符（`dir_fd`）、逐路径组件 `O_NOFOLLOW`、`fstat` 核验普通文件与 `262_144` 字节上限及有界读取完成访问，拒绝 `..`、绝对路径、目录、FIFO/设备与二进制文件，对原仓和 staging 目录零写入

### Requirement: 确定性只读代码取证工具与资源上限
系统 MUST 提供纯 Python 实现的 5 项确定性只读工具（`read_file_lines`、`read_symbol_definition`、`find_references`、`list_repo_files` 与新增 `search_code`），支持 Python 与 JS/TS 授权源码，以标准 OpenAI `tools` Schema 导出（`TOOL_IMPL_VERSION = "tools_v3"`）。工具共用 `StagingFileSandbox`、`redaction_v3` 及单次 4,000 字符、120 行、读取前累计 2 MiB、500 文件、AST 深度 64/节点 10,000 与协作式 2.0s 上限；`search_code` 仅支持字面量子串检索，禁用任意正则。

#### Scenario: 跨文件解析自定义 Sink 或模块级白名单定义
- **WHEN** 模型在已授权的 `app/helper.py` 中看到 `from custom_runtime import shell_exec_tool`，或在已授权的 `src/route.ts` 中看到 `import { runShell } from './execHelper'`，并调用 `read_symbol_definition`
- **THEN** 工具 MUST 仅通过静态分析（Python AST 或 JS/TS 静态声明与相对路径 `./`/`../` 导入解析）返回同仓授权白名单内对应函数/类/顶层常量的定义片段（附带相对路径与 1-based `L0001:` 行号），绝不 `import`、加载或执行目标代码

#### Scenario: 使用 search_code 检索路由字符串与装饰器且防 ReDoS 与越界
- **WHEN** 模型调用 `search_code(query="@app.route('/api/", path_glob="**/*.py", case_sensitive=True)`，而目标仓同时包含敏感文件 `.env` 与仓内符号链接 `src/linked.py`（均含匹配字符串）
- **THEN** `search_code` MUST 仅在 `model_accessible_files` 白名单普通文件中按读取前累计 `2 MiB` 预算以线性字面量检索（`2 <= len(query) <= 128`，拒绝 `\x00`/换行）返回最多 20 条匹配相对路径、1-based `L0001:` 行号与脱敏摘要，绝不暴露 `.env` 或软链内容，且对 `.*(a+)+$` 按纯字面量处理零 ReDoS

#### Scenario: 非法标识符、超限文件或超长输出
- **WHEN** 模型传入含正则元字符/超长符号、对 `search_code` 传入长度 `< 2` / `> 128` / 含换行或 `..` 的参数、请求超出 120 行、命中超 `262_144` 字节文件、触发深度/节点上限或最终序列化 JSON 超过 4,000 字符
- **THEN** 工具 MUST 拒绝非法参数返回结构化错误，或截断输出并明确标注 `truncated=true` 且保持合法 JSON，绝不发生 ReDoS、递归栈溢出、内存膨胀或未捕获异常

### Requirement: 终止工具协议闭环与重复调用抑制
系统 MUST 将结论提交建模为标准工具 `submit_verdict`（参数 Schema 与 `CriticResponse` 一致），由统一 `BoundedAgentLoop` 唯一执行协议校验、重复抑制与软拦截。单轮只读并行上限由 `max_readonly_calls_per_turn` 控制（默认 `8`，范围 `1..16`，原始调用硬上限 `32`），超限只读批量 MUST 软拦截回填 `BATCH_LIMIT_SKIPPED` 保持 1:1 `tool_call_id` 闭合；结构性违规整轮拒绝。

#### Scenario: 重复调用拦截与非法单轮拒绝
- **WHEN** 模型重复传入相同参数调用 `read_file_lines` 或 `search_code`，或在同一响应中返回超 32 条原始调用、重复 `tool_call_id` 或混杂 `submit_verdict` 与 `read_file_lines`
- **THEN** 重复调用 MUST 由 `BoundedAgentLoop` 统一返回简短复用提示而不重复倾倒源码；非法整轮 MUST 被拒绝并按协议错误/收敛规则处理，禁止遗留悬空 `tool_call_id`

#### Scenario: 单轮合法只读批量超限软拦截
- **WHEN** 模型在单轮返回超过 `max_readonly_calls_per_turn`（且不超过 `32`）条合法只读工具调用
- **THEN** 内核 MUST 执行前 `N` 条并对剩余条目回填 `BATCH_LIMIT_SKIPPED` 合法 JSON 观察（不写入去重集合），保持 `tool_call_id` 1:1 闭合而不误中止审计
