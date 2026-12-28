# Spec Delta

## Purpose

建立扫描清单与模型访问白名单分离的只读代码取证沙箱，在固定目录描述符与硬资源上限下提供 4 项纯 Python 确定性代码调查工具及标准 OpenAI `tools` Schema，防止目标仓敏感文件泄漏、路径逃逸、符号链接竞态与提示词注入越权。

## ADDED Requirements

### Requirement: 扫描清单与模型访问白名单分离
系统 MUST 将 `StagingView.file_manifest`（供 YASA 引擎扫描）与 `model_accessible_files`（供切片器、Prompt 跳点片段、只读工具与验真反馈访问）严格分离。模型访问白名单默认仅允许受控 `.py` 普通文件，拒绝隐藏路径分量、常见敏感文件名（如 `.env*`、`*.pem`、`*.key`、`*secret*`、`*credential*`、`id_rsa*`）、任何源头或祖先目录为符号链接的复制文件（即使源链接指向仓内）以及超过单文件 256 KiB（`262_144` 字节）上限的文件。

#### Scenario: 目标仓含敏感文本与仓内文件或目录符号链接
- **WHEN** 目标仓包含 `.env`、`config/secrets.yaml`、`keys/private.pem`、`.hidden/app.py`、仓内文件符号链接 `app/link.py` 或仓内目录符号链接 `app/linked_pkg/`（其下含普通 `.py` 文件）
- **THEN** 复制阶段 MUST 向下透传 `via_symlink` 标记，将上述全部路径及其整棵符号链接子树排除出 `model_accessible_files`；切片器、只读工具与验真器均共用同一安全读策略且不得读取或暴露其内容
- **AND** 若 SARIF 污点链 `finding.hops` 经过非白名单文件，进入 LLM Prompt、报告与草稿前 MUST 将对应 `hop.snippet` 替换为 `"[EXCLUDED_BY_MODEL_ACCESS_POLICY]"`

#### Scenario: 固定目录描述符防竞态读取
- **WHEN** 切片器、只读工具或验真器读取授权白名单内的 `.py` 文件
- **THEN** 沙箱 MUST 通过固定 staging 根目录文件描述符（`dir_fd`）、逐路径组件 `O_NOFOLLOW`、`fstat` 核验普通文件与 `262_144` 字节上限及有界读取完成访问，拒绝 `..`、绝对路径、目录、FIFO/设备与二进制文件，对原仓和 staging 目录零写入

### Requirement: 确定性只读代码取证工具与资源上限
系统 MUST 提供纯 Python 实现的 4 项只读工具（`read_file_lines`、`read_symbol_definition`、`find_references`、`list_repo_files`），以标准 OpenAI `tools` JSON Schema 导出，严格执行单次返回 4,000 字符上限、单次读取最多 120 行、累计扫描 2 MiB、最多遍历 500 文件、迭代式 AST 遍历深度 64 / 节点数 10,000、合法标识符参数校验（禁止任意正则与动态导入执行）及协作式单次 2.0 秒超时上限（不使用 `SIGALRM`）。

#### Scenario: 跨文件解析自定义 Sink 或模块级白名单定义
- **WHEN** 模型在已授权的 `app/helper.py` 中看到 `from custom_runtime import shell_exec_tool`，并调用 `read_symbol_definition(symbol="shell_exec_tool", file_path="app/helper.py")`
- **THEN** 工具 MUST 仅使用 Python AST 迭代静态解析同仓授权白名单内 `custom_runtime.py` 的函数/类/顶层常量定义（附带相对路径与 1-based `L0001:` 行号），绝不 `import` 或执行目标代码

#### Scenario: 非法标识符、超限文件或超长输出
- **WHEN** 模型传入含正则元字符/超长符号、请求超出 120 行、命中超 `262_144` 字节文件、触发深度/节点上限或输出超过 4,000 字符
- **THEN** 工具 MUST 拒绝非法参数返回结构化错误，或截断输出并明确标注 `truncated=true`，绝不发生 ReDoS、递归栈溢出、内存膨胀或未捕获异常

### Requirement: 终止工具协议闭环与重复调用抑制
系统 MUST 将结论提交建模为标准工具 `submit_verdict`（参数 Schema 与 `CriticResponse` 一致），由内核强校验。单轮最多接受 3 个只读工具调用，拒绝同轮超额调用、重复 `tool_call_id`、非法参数或混杂 `submit_verdict` 与调查工具；每个已接受 `tool_call_id` 必须对应且仅对应一条 `role="tool"` 脱敏观察，同时拦截同会话内完全相同的 `(tool_name, canonical_args)` 重复调用。

#### Scenario: 重复调用拦截与非法单轮拒绝
- **WHEN** 模型重复传入相同参数调用 `read_file_lines`，或在同一响应中返回 4 个工具调用或混杂 `submit_verdict` 与 `read_file_lines`
- **THEN** 重复调用 MUST 返回简短复用提示而不重复倾倒源码；非法整轮 MUST 被拒绝并按协议错误/收敛规则处理，禁止遗留悬空 `tool_call_id`
