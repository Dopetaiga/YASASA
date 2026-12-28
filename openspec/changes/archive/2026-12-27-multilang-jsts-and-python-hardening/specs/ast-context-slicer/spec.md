# Spec Delta

## MODIFIED Requirements

### Requirement: 按污点跳点抽取最小函数级切片
系统 MUST 根据每条 `NormalizedFinding.hops`（源自 `codeFlows`）中的跳点（文件相对路径与起止行号）按文件语言解析对应授权源码：对 Python（`.py`）解析 AST，对 JS/TS（`.js/.ts/.jsx/.tsx/.mjs/.cjs`）执行确定性词法大括号块边界解析，定位覆盖每个跳点的最小外层函数或方法定义，并保留精确原始行号映射。

#### Scenario: 跨文件多跳污点链路切片
- **WHEN** 一条污点链跨越路由文件（Source 与 Call）和辅助模块（Arg Pass 与 Sink）共 2 个文件、5 个跳点（Python 或 TypeScript）
- **THEN** 系统 MUST 仅抽取涉事的路由函数与辅助函数源码及所在文件的相关 `import`/`require` 语句，不将同文件中无关函数纳入切片

#### Scenario: 带装饰器的异步定义与类方法的显示
- **WHEN** 现有片段含装饰器、`async def` / `async function` 或类方法
- **THEN** 输出 MUST 保持装饰器与签名的原始行号和相对顺序，省略区标注起止行号

#### Scenario: 跳点位于模块顶层脚本而非函数内部
- **WHEN** 某跳点不在任何函数或类方法定义体内
- **THEN** 系统 MUST 抽取以该跳点为中心的上下文窗口（默认前后各 15 行）并附带准确行号

### Requirement: 保留分支守卫与同函数净化线索
系统 MUST 在抽取函数体或对超长函数做裁剪时，在字符预算内保留覆盖污点跳点的外层控制流守卫条件（Python 的 `if`/`elif`/`try`/`except`/`with` 或 JS/TS 的 `if`/`else if`/`switch`/`try`/`catch` 条件头）以及涉及污点变量的赋值与调用语句，防止裁剪掉实际生效的 Sanitizer 或权限校验。

#### Scenario: 超长函数触发窗口裁剪
- **WHEN** 涉事函数超过单函数行数阈值（默认 120 行）
- **THEN** 系统 MUST 在预算内保留函数签名、装饰器、覆盖污点跳点的外层控制流条件头、以及每个跳点前后窗口内的代码行，并在省略区显式标注省略的起止行号范围

### Requirement: 语法解析失败时的确定性文本兜底
系统 MUST 在目标 Python 源文件触发 `SyntaxError`/`UnicodeDecodeError`，或目标 JS/TS 源文件存在无法配平大括号块或编码异常时，自动降级为基于行号的纯文本窗口切片，不得中断整条审计流水线。

#### Scenario: 源文件存在语法不兼容或编码异常
- **WHEN** 切片器读取某跳点文件触发 `SyntaxError`、`UnicodeDecodeError` 或 JS/TS 词法大括号不配平
- **THEN** 系统 MUST 使用容错解码并按跳点前后固定行窗口抽取源码，同时在 `ContextSlice` 中记录 `fallback_mode="line_window"` 和原因，仍遵守字符硬上限
