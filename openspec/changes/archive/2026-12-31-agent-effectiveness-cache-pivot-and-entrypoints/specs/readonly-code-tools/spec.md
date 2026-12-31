## MODIFIED Requirements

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
