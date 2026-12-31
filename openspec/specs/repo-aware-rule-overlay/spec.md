# repo-aware-rule-overlay Specification

## Purpose

在单仓静态审计的 `SCAN` 阶段前提供可选、有界、只读且严格验真的 Stage 0 仓库侦察能力，生成仅本次运行有效的 `rule_overlay.json`（`rule_overlay_v1`），动态补齐目标仓真实使用的框架入口、自定义包装 Sink、Source 与净化函数，同时严格遵循不可变核心与源码锚点防幻觉护栏。

## Requirements

### Requirement: 默认关闭的 Stage 0 有界只读仓库侦察
系统 MUST 提供默认关闭的 `rule_overlay_mode`（`off | auto`，默认 `off`）与 `recon_max_steps`（严格整数 `1..12`，默认 `6`）。仅当 `rule_overlay_mode="auto"` 且非 `--offline` 时启动 Stage 0 侦察；侦察 MUST 委托不可变 `BoundedAgentLoop`（`loop_v3`），复用共享 `BudgetTracker`、`StagingFileSandbox`、`model_accessible_files`、`redaction_v3` 与信任域锁定，不修改 `artifacts/rules/` 或任何已提交资产。

#### Scenario: 默认 off 或 offline 模式零额外调用
- **WHEN** 用户未传 `--rule-overlay`（默认 `off`），或显式传入 `--rule-overlay auto --offline`
- **THEN** 系统 MUST 完全跳过 Stage 0 侦察，不发起任何 Recon LLM 请求，不创建 `rule_overlay.json`，基础规则哈希与既有 `SCAN` 流程保持零变化

#### Scenario: 侦察检查受限清单与授权源码且拒绝越界与敏感文件
- **WHEN** 启用 `--rule-overlay auto` 扫描同时包含 `pyproject.toml`、`package.json`、`.env`、`config/secrets.yaml`、仓内符号链接 `linked.py` 及含 `httpx.AsyncClient.get` 的 `mcp_bridge.py` 的仓库
- **THEN** Stage 0 的 `read_project_manifest` MUST 仅允许读取严格 basename 白名单且非隐藏、非符号链接、非敏感、不超过 `65_536` 字节（累计扫描不超过 `262_144` 字节）的清单文件（如 `pyproject.toml`、`package.json`、`go.mod`），源码工具仅访问 `model_accessible_files`；对 `.env`、`config/secrets.yaml` 与 `linked.py` MUST 返回 `DENIED_POLICY`，不改动 `model_accessible_files` 或 `ACCESS_POLICY_VERSION`

#### Scenario: 缺少可用 strong 端点时优雅回退
- **WHEN** 启用 `--rule-overlay auto` 但未配置任何 `strong` 端点（或全被出站授权策略拦截）
- **THEN** 系统 MUST 记录 overlay 状态为 `FALLBACK_BASE`（含脱敏 `fallback_reason`），使用基础规则包继续进入 `SCAN` 而不阻断审计

### Requirement: 严格校验的运行期 rule_overlay_v1 契约与硬上限
系统 MUST 在仅依赖标准库、`pydantic` 与 `yasasa.security` 的叶模块中定义 `rule_overlay_v1` 模型（`extra="forbid"`、`strict=True`、`hide_input_in_errors=True`）。契约涵盖版本、语言、`checker_ids`、指纹、`model_used`（可空）及 `sources`/`sinks`/`sanitizers`/`entrypoints`（上限 `20/30/20/20`，合计 `<= 60`，序列化 `<= 65_536` 字节），强制 CWE/签名格式、非占位 `rationale` 与源码锚点。

#### Scenario: rule_overlay_v1 完整合法往返
- **WHEN** 序列化并严格反序列化以下 `rule_overlay_v1` 样例（`model_used` 允许为 `null`）
- **THEN** 解析后的模型字段 MUST 与原对象完全一致，`sinks[0].cwe_tag` 为 `"CWE-918:SSRF"`，且支持 `"python"`、`"javascript"` 及预留扩展语言枚举 `"go"`、`"java"`、`"php"`

```json
{
  "schema_version": "rule_overlay_v1",
  "language": "python",
  "checker_ids": ["taint_flow_python_input"],
  "repo_fingerprint": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
  "base_rule_bundle_hash": "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210",
  "model_used": "strong-demo",
  "sources": [],
  "sinks": [
    {
      "yasa_kind": "FuncCallTaintSink",
      "fsig": "httpx.AsyncClient.get",
      "args": [0],
      "cwe_tag": "CWE-918:SSRF",
      "rationale": "Async HTTP client fetches dynamic URL in MCP bridge",
      "anchor_file": "deploy/docker/mcp_bridge.py",
      "anchor_line": 75,
      "anchor_symbol_or_quote": "client.get"
    }
  ],
  "sanitizers": [],
  "entrypoints": []
}
```

#### Scenario: 拒绝超限、未知字段、非法签名、缺少 CWE 或占位说明
- **WHEN** 模型提交的 overlay 含额外未知字段、`sinks` 超过 `30` 条或总项超 `60`、`args` 含负数/`true`/空列表、`fsig` 含空格或通配符、`sinks[].cwe_tag` 缺失/非法、`rationale` 为 `"TBD"`/`"placeholder"`，或序列化超过 `65_536` 字节
- **THEN** 校验 MUST 拒绝该载荷并返回脱敏字段错误（不回显敏感输入），在非尾步允许 `BoundedAgentLoop` 纠正，尾步或重试仍失败则回退基础规则包

### Requirement: 源码锚点防幻觉验真与优雅回退
系统 MUST 使用 `RuleOverlayVerifier`（复用 `safe_read_file_bytes`，`dir_fd + O_NOFOLLOW + 262_144`，±2 行容差）逐条核验 `rule_overlay_v1` 中每条规则的 `anchor_file`、`anchor_line` 与 `anchor_symbol_or_quote`。任意非 `RedactionError` 故障（超步、锚点二次验真失败、预算熔断、协议/网关错误、超时）MUST 优雅回退至基础规则包并继续 `SCAN`；`RedactionError` MUST Fail-Closed 穿透中止。

#### Scenario: 幻觉锚点触发修复重审并在二次失败时回退基础包
- **WHEN** Stage 0 提交的 Sink 引用不存在的文件、非 `model_accessible_files` 文件、越界行号，或 `anchor_symbol_or_quote` 不在 `anchor_line ± 2` 行窗口内
- **THEN** `RuleOverlayVerifier` MUST 拒绝该提交并在剩余步数与预算允许时触发最多 1 次带脱敏原因的修复重审；若二次仍失败，Stage 0 MUST 将状态记为 `FALLBACK_BASE`、不写入缓存、丢弃未验真 overlay 并使用基础规则包继续 `SCAN`

#### Scenario: 脱敏异常全链路 Fail-Closed
- **WHEN** Stage 0 读取清单、调用工具、接收模型响应、脱敏 overlay 或写出临时文件时抛出 `RedactionError`
- **THEN** `RedactionError` MUST 立即穿透中止，零新增 LLM 请求、零缓存写入、零报告或 overlay 落盘（CLI 退出 1）

#### Scenario: 预算熔断或超步时仅回退侦察阶段
- **WHEN** Stage 0 耗尽 `recon_max_steps` 或触发 `BudgetExceededError`
- **THEN** Stage 0 MUST 记录 `FALLBACK_BASE` 与对应终止原因并继续以基础规则包执行本地 0-Token `SCAN`；若全局 `budget_tripped=true`，后续 LLM 阶段按既有契约标为 `BUDGET_SKIPPED` 并将报告总状态标为 `PARTIAL`

### Requirement: 运行期隔离存储与确定性规范合并
系统 MUST 仅将通过验真的 `rule_overlay.json` 写入目标仓外的运行隔离临时目录（并在 `finally` 清理），严禁写入 `artifacts/rules/` 或提前创建 `<output_dir>/<run_id>/`。合并器 `merge_rule_overlay()` MUST 将 overlay 与基础规则包去重并按规范键升序排序生成确定性 `RuleBundle`，计算覆盖全部合并规则的 `effective_rule_bundle_hash` 与不含非语义字段的 `rule_overlay_hash`。

#### Scenario: 相同规则不同生成顺序产出一致哈希
- **WHEN** 两次 Stage 0 产出的 `sinks` 集合相同但顺序相反
- **THEN** `merge_rule_overlay()` MUST 产出逐字节一致的 `merged_rules.json` 与完全相同的 `effective_rule_bundle_hash` 与 `rule_overlay_hash`，且 `artifacts/rules/` 目录前后文件哈希不变

### Requirement: Stage 2 `MAP` 扩展原 Stage 0 `RECON` 与 `map_model_tier` 配置
在 `--audit-profile agent` 模式下，系统 MUST 将原 Stage 0 `RECON` 扩展为 Stage 2 `MAP`（最多 6 步），复用既有 `RuleBundle` / `rule_overlay_v1` 校验合并链路（失败回退 `FALLBACK_BASE`），并额外产出 `repo_archetype`、`entry_surfaces`（上限 50）与 `trust_boundaries`（上限 20）写入 `Caseboard`。`src/yasasa/config.py` MUST 新增 `map_model_tier: Literal["fast", "strong"] = "strong"`，支持环境变量与 CLI 覆盖。

#### Scenario: 默认使用 `strong` 并支持覆盖为 `fast`
- **WHEN** 未指定 `--map-model-tier` 启动 `--audit-profile agent`
- **THEN** `MAP` 阶段路由至 `strong` 层；当显式传入 `--map-model-tier fast` 时，路由至 `fast` 层且缓存键随模型层变化而隔离

#### Scenario: `MAP` 失败优雅回退基础规则包与 `mixed` 原型
- **WHEN** `MAP` 调用超时或输出未通过 schema/锚点验真
- **THEN** `Caseboard` 写入 `repo_archetype="mixed"` 与 `map_fallback_reason`，YASA 继续使用基础规则包运行（`FALLBACK_BASE`）而不阻断后续阶段

### Requirement: 受控 opt-in 的 `rule_overlay_include_entrypoints` 入口合并
系统 MUST 在 `src/yasasa/config.py` 新增严格布尔配置 `rule_overlay_include_entrypoints: StrictBool = False`（纳入 `_STRICT_BOOL_KEYS`），并在 `state_machine.py` 的 `MAP` 与 `RECON` 合并处透传至 `merge_rule_overlay(..., include_entrypoints=...)`。默认 `False` 逐字节兼容既有行为；开启 `True` 时保留 YASA 入口结构、锚点校验、数量上限与缓存隔离。

#### Scenario: 默认关闭保持逐字节兼容
- **WHEN** 未设置 `rule_overlay_include_entrypoints`（默认 `False`），`MAP` 或 `RECON` 产出含 `entrypoints` 的 `rule_overlay_v1`
- **THEN** 合并后的 `RuleBundle` 中 `entrypoints` 列表 MUST 不包含新增自定义入口，所有入口计入 `skipped_entrypoints`，`effective_rule_bundle_hash` 与既有实现逐字节一致，且 `MAP`/`RECON` 缓存键省略 `include_entrypoints`

#### Scenario: 显式开启输出受校验的 YASA 入口对象并隔离缓存
- **WHEN** 设置 `rule_overlay_include_entrypoints=True`（YAML/环境变量/`--overlay-entrypoints`），且 `MAP` 或 `RECON` 产出通过 `RuleOverlayVerifier` 校验的 `entrypoints`（如 `file_path="deploy/docker/mcp_bridge.py"`, `func_name="handle_request"`, `kind="MCP"`）
- **THEN** 合并产物 MUST 包含 `{"attribute": "MCP", "filePath": "/deploy/docker/mcp_bridge.py", "functionName": "handle_request"}`，`skipped_entrypoints` 不含该项，若存在未授权路径或越界锚点仍被 `RuleOverlayVerifier` 拒绝，且 `MAP`/`RECON` 缓存键因纳入 `include_entrypoints=True` 而与关闭态隔离

#### Scenario: 环境变量与混合 YAML 严格布尔校验
- **WHEN** 通过 `YASASA_RULE_OVERLAY_INCLUDE_ENTRYPOINTS=true` 启用，或传入非法值 `yes`/`2`/非布尔值
- **THEN** 合法布尔字符串（`true`/`false`/`1`/`0`）正常生效；非法值在 `load_config` 与 `doctor --config` 中 MUST 以退出码 2 拒绝且不回显敏感信息
