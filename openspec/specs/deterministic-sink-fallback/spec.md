# deterministic-sink-fallback Specification

## Purpose

提供基于 `model_accessible_files` 白名单的 0-Token 确定性高危 Sink 兜底发现通道（Channel B），依据结构化超时分片信息或策略模式使用纯 Python AST 与 JS/TS 词法扫描定位高危调用点，经别名解析、去噪排序与数量硬上限截断后归一化为标准候选供反向取证。

## Requirements

### Requirement: 0-Token 确定性高危 Sink 兜底扫描与精准降噪
系统 MUST 在 `src/yasa_agent/runner/sink_fallback.py` 提供基于 `StagingFileSandbox`（`dir_fd + O_NOFOLLOW`、`262_144` 字节单文件、读取前累计 `2 MiB` 硬预算透传、500 文件、协作式 `2.0s` 超时、AST 深度 64 与 10,000 节点上限）的纯 Python 0-Token 确定性 Sink 扫描器，支持别名解析、常量/正则/HTTP 字典接收者黑名单降噪、4 档软风险子分级、分层攻击面热度排序与单文件多样性配额（生产池优先完成每文件 `<= 2` 与回填），输出标准 `NormalizedFinding`。

#### Scenario: Python 与 JS/TS 非常量危险调用精准提取且常量与重名调用被过滤
- **WHEN** 授权 Python 文件含 `import subprocess as sp; sp.run(cmd, shell=True)`、常量 `sp.run(["git", "status"], shell=False)`、`from pathlib import Path; config_path.open("w")`、`import aiohttp` 同时调用字典 `handlers.get(key)` 与客户端 `s.get(url)`，授权 TypeScript 文件含 `import { exec as runCmd } from "node:child_process"; runCmd(\`git \${arg}\`)`、静态模板 `runCmd(\`git status\`)` 与正则 `/foo/.exec(s)`
- **THEN** 扫描器 MUST 提取 `sp.run(cmd, shell=True)`、`config_path.open("w")`、`s.get(url)` 与 `runCmd(\`git \${arg}\`)` 为标准 `NormalizedFinding`（`checker_id="deterministic_sink_fallback"`、`entrypoint_attr="SinkFallback"`、16 位十六进制 `finding_id`），忽略常量容器、静态模板、正则 `.exec()` 与 HTTP 规则下明确命中的字典接收者 `handlers.get(key)` 且不误杀 `pathlib.Path.*` 或非常规命名的 HTTP 客户端变量，全程 0 Token

#### Scenario: 生产池优先、软风险子分级与分层单文件多样性配额防止截断偏斜
- **WHEN** 目标仓同时包含字母靠前且非网络入口、含 4 处 `subprocess.run(["git", arg], shell=False)` 的 `filters.py`，含 3 处高危调用（`subprocess.run(["/bin/sh", "-c", cmd])`、`fetch(url)`、`Path.open("w")`）的 `web.py` 与 `client.py`，以及含 2 处命中的低优脚本 `scripts/dev_tool.py`，并配置 `max_fallback_candidates=5`
- **THEN** 扫描器 MUST 先按跨平台分词化攻击面热度与 4 档软风险分级排序（`scripts/dev_tool.py` 固定归 `surface_rank=2` 低优池），在生产池（`surface_rank < 2`）内先独立完成 Pass 1（每文件最多 2 条）与 Pass 2（生产池余量回填），仅当生产池整体不足 `max_fallback_candidates` 时才补充低优池，保证 `web.py`/`client.py` 高危 Sink 优先进入且低优脚本绝不挤占生产高危候选

#### Scenario: 敏感文件隔离、先去重再截断与低优先级路径降权
- **WHEN** 目标仓含 `.env`、`src/secrets.ts`、`scripts/dev_tool.ts`、`openspec/harness/check.ts`、Channel A 已命中的同位置告警、超 `2 MiB` 累计字节或触发协作式 `2.0s` 超时
- **THEN** 扫描器 MUST 严禁读取非 `model_accessible_files` 敏感文件，读取文件时透传 `max_remaining_scan_bytes` 严守累计 `2 MiB` 与 500 文件上限并保留协作式 `2.0s` 超时标记 `scan_limit_hit`；先保留 Channel A 完整五元组去重结果并按规范 `(sink_file, sink_line, canonical_sink_rule)` 抑制重复 B 候选，再对 `scripts/`/`openspec/`/`*.test.*`/`*.spec.*` 降权并在完整扫描时确定性排序截断至 `max_fallback_candidates`（默认 10，合法范围 `1..50`）

### Requirement: 结构化分片映射与双通道触发策略
系统 MUST 在内部 `RunResult` 中保留结构化超时分片列表 `timed_out_shards`（严禁解析 `warnings` 文本恢复路径范围），并支持 `sink_fallback_mode: Literal["timeout_only", "auto", "always", "off"] = "timeout_only"`；`eval` 四基线与 RSI 评测默认固定 `"off"`。对 `<root>` 分片精确匹配其文件集合，对子目录分片按路径分量边界匹配并与 `model_accessible_files` 取交集。

#### Scenario: 默认 timeout_only 模式在分片超时时精准补盲且不影响正常零告警短路
- **WHEN** 默认 `sink_fallback_mode="timeout_only"` 扫描 Monorepo，`packages/host` 分片超时而 `packages/cli` 与 `packages/host-utils` 正常完成；另有一正常仓库 YASA 产出 0 告警
- **THEN** 对 Monorepo MUST 仅对 `packages/host/` 路径分量边界内的授权文件运行 Channel B 补盲（不误匹配 `packages/host-utils/`），合并去重后进入反向取证并保持 `PARTIAL`；对正常 0 告警仓库 MUST 跳过 Channel B 并保持 0 LLM 调用

#### Scenario: auto 与 always 模式覆盖纯库零告警与全量互补
- **WHEN** 对纯 Python 工具库运行 `sink_fallback_mode="auto"` 且 YASA 正常产出 0 告警，或运行 `sink_fallback_mode="always"`，或全量超时时运行 `timeout_only`/`auto`
- **THEN** `auto` 零告警与 `always` MUST 对全仓白名单运行 Channel B 并在发现候选时进入反向取证（健康零告警补盲不写误导性超时警示）；全量超时且 B 产出非空候选时 `scan_diagnostics.run_status` 保持 `"TIMED_OUT"`、根 `run_status` 置为 `"PARTIAL"`（exit 4），B 为空则保持 `"TIMED_OUT"`（exit 3）且 0 LLM 调用
