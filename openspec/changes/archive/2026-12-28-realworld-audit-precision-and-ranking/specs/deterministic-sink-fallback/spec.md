## MODIFIED Requirements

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
