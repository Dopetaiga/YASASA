# YASA-Agent

面向授权开源 **Python 与 JS/TS** 仓库的防御性静态代码安全审计工具，基于蚂蚁开源静态分析引擎 `YASA-Engine` 与手写确定性状态机（Immutable Core + Versioned Mutable Artifacts）。

- **严格防御性边界**：仅输出静态污点证据链、先证伪误报研判、面向普通开发者的 2 分钟是非核对清单与最小防御性修复建议；不生成攻击载荷（Exploit / Payload），不执行自动利用或单元测试生成。
- **运行基线**：仅支持 Linux / WSL2（Ubuntu 24.04 原生 ext4 文件系统），Python 3.12 + `uv`。

## 快速开始（Linux / WSL2）

### 1. 安装依赖与验证 CLI

```bash
uv sync --locked
uv run yasa-agent --help
```

### 2. 准备预编译 Linux 版 YASA 工具链

默认工具路径为：

- `~/.yasa-agent/tools/linux-x86-64/yasa/yasa`
- `~/.yasa-agent/tools/linux-x86-64/yasa/deps/uast4py`

也可通过 YAML 或环境变量 `YASA_AGENT_YASA_PATH` / `YASA_AGENT_UAST4PY_PATH` 覆盖。

### 3. 配置模型网关（标准 OpenAI-Compatible HTTP API）

配置逐项合并优先级为：**`CLI 参数 > 环境变量 (YASA_AGENT_*) > YAML 配置文件 > 默认值`**。

支持任意标准 OpenAI-Compatible 端点，也支持免鉴权的本地兼容网关（例如 Magpie）：

```yaml
# config.yaml 示例（本地免 Key 兼容网关，如 Magpie）
yasa_mem_limit_delta_mb: 512
yasa_timeout_seconds: 120
max_llm_calls: 20
max_total_tokens: 100000
cache_path: ~/.yasa-cache/gateway_cache.db

fast:
  - base_url: http://127.0.0.1:3425/v1
    model: gemini-2.5-flash

strong:
  - base_url: http://127.0.0.1:3425/v1
    model: gpt-5
```

若对接云端 API，可在端点中配置 `api_key`（不会写入缓存、日志、配置指纹或任何报告文件）。

### 4. 环境自检（默认离线）

```bash
# 默认离线自检：检查平台、yasa/uast4py（独立临时 cwd，不产生 logs/ 污染）、规则与模板
uv run yasa-agent doctor --config config.yaml

# JS/TS 项目离线自检（无需 uast4py，自动校验 artifacts/rules/js_ts_mvp_cwe.json）
uv run yasa-agent doctor --config config.yaml --language typescript

# 显式发起模型 API 连通性探测
uv run yasa-agent doctor --config config.yaml --check-api
```

### 5. 执行单仓静态审计

```bash
# 完整审计（默认 --language auto 自动识别 Python 或 JS/TS；输出目录与缓存路径须在目标仓外）
uv run yasa-agent audit /path/to/repo --config config.yaml --output /tmp/yasa-report

# 大型仓库或 Monorepo 按子目录/子包分片隔离扫描（单分片超时记 PARTIAL 并自动启用 Channel B 0-Token Sink 兜底）
uv run yasa-agent audit /path/to/ts-monorepo --language typescript --shard-by-subdir --sink-fallback timeout_only --config config.yaml --output /tmp/yasa-ts-report --emit-advisories

# 纯库项目启用 auto 双通道（YASA 0 告警时自动用 0-Token Sink 扫描器补盲并反向取证）
uv run yasa-agent audit /path/to/python-lib --language python --sink-fallback auto --max-fallback-candidates 10 --config config.yaml --output /tmp/yasa-lib-report

# 仅跑本地静态扫描与离线诊断（不调用外部模型）
uv run yasa-agent audit /path/to/python-repo --offline --output /tmp/yasa-report-offline
```

输出目录将生成三份离线可读报告：
- `audit_report.json`（结构化版本化契约，供下游评测与回归脚本读取）
- `audit_report.md`（自包含 Markdown，动态围栏与 HTML 转义）
- `audit_report.html`（零外链、Jinja2 自动转义的静态 HTML）

## CLI 退出码契约

| 退出码 | 语义 |
| ---: | --- |
| `0` | 自检通过或完整执行成功（`COMPLETED`，告警数不决定退出码） |
| `1` | 未归类内部错误 |
| `2` | 参数冲突、配置/依赖校验失败或 `doctor` 失败（`CONFIG_ERROR`） |
| `3` | 外部引擎失败、超时或输出非法（`ENGINE_ERROR` / `TIMED_OUT` / `INVALID_OUTPUT`） |
| `4` | 部分完成，含解析失败、预算熔断或部分模型调用失败（`PARTIAL`） |
| `5` | 报告写入失败（优先于原运行退出码，终端保留原运行状态） |

## 数据发送与复核说明

- 启用外部模型时，仅发送经 AST 切片器裁剪后的最小源码片段（单告警上限 12,000 字符），不上传整仓代码，也不在日志/缓存/报告中持久化 API Key 或认证头。
- 确定性源码证据验真仅证明引用路径、行号与标识符真实存在于目标快照中，不替代人工对漏洞业务可达性的最终复核；请务必结合报告中的 2 分钟是非核对清单确认后再提交上游协同披露。

## 离线 CVE-Pair 基准评测与受控进化（Change 2）

在不改动不可变内核（`src/yasa_agent/`）的前提下，支持基于 70% Train / 30% Holdout 锁定切分的离线基准评测与受控资产进化（仅作用于 `artifacts/rules/*.json` 与 `artifacts/playbooks/*.md`，且候选评测全程在独立临时副本中完成，原始 `artifacts/` 仅在门禁 `ACCEPTED` 且非 `--dry-run` 时通过单写者原子替换提交）：

```bash
# 1. 多基线离线评测（产物写入 eval_runs/<run_id>/eval_report.{json,md,html}）
uv run yasa-agent eval \
  --dataset benchmarks/offline_mvp_pairs/manifest.yaml \
  --config config.yaml \
  --output eval_runs

# 2. 受控进化演练（--dry-run 对原始 artifacts/ 全程零写入）
uv run yasa-agent evolve \
  --dataset benchmarks/offline_mvp_pairs/manifest.yaml \
  --config config.yaml \
  --max-rounds 2 \
  --dry-run \
  --output eval_runs
```

`evolve` 会在 `<output>/<run_id>/` 输出：
- `evolution_report.json` / `evolution_report.md` / `evolution_report.html`（含零外链 Jinja2 内联 SVG 进化折线图）
- `yasa_engine_leads.md`（从 `YASA_ENGINE_GAP` 自动沉淀的脱敏上游社区 PR 线索）
- `round_<k>/round.json` 与 `candidate.diff`（每轮完整脱敏账本）

## 有界只读取证 Agent 与社区披露草稿（Change 3）

`yasa-agent audit` 默认启用 `audit_mode=agent`（`--audit-mode agent | single_shot`），在 YASA + AST 初始切片基础上提供受步数硬上限（`--critic-max-steps 8`）和只读 staging 白名单（默认仅受控 `.py`、隔离 `.env`/私钥/隐藏文件/符号链接来源）约束的纯 Python 只读取证工具：

```bash
# 有界取证模式 + 显式导出社区防御性安全披露草稿（默认关闭）
uv run yasa-agent audit /path/to/python-repo \
  --config config.yaml \
  --audit-mode agent \
  --critic-max-steps 8 \
  --emit-advisories \
  --output /tmp/yasa-report

# 对照实验：切换为单次静态切片模式
uv run yasa-agent audit /path/to/python-repo \
  --config config.yaml \
  --audit-mode single_shot \
  --output /tmp/yasa-report-single-shot
```

- **权限隔离保障**：
  - `yasa` 子进程仅传入最小环境变量白名单，不透传宿主机模型 API Key；
  - 切片器、只读工具与验真器共用 `model_accessible_files`（固定 `dir_fd` + `O_NOFOLLOW` + `fstat` 256 KiB 上限），非白名单 `hop.snippet` 自动遮罩；
  - 非环回外部端点默认禁止发送源码（须显式配置 `allow_external_source_transfer: true`），本机 Magpie（`127.0.0.1`）默认受控放行；`Endpoint` 仅支持强类型 `reasoning_effort` 白名单；
  - `--emit-advisories` 默认关闭，仅对验真通过且无历史幻觉拒绝的高置信条目在 `<output>/advisories/<finding_id>.md` 生成零载荷防御性草稿，严禁自动提交。

## 文档与架构导航

- [docs/README.md](docs/README.md)：文档中心索引
- [docs/architecture.md](docs/architecture.md)：系统架构与 4 层权限隔离规范（V2.0，含 Change 1–4 现状与 Change 5 目标架构）
- [docs/roadmap.md](docs/roadmap.md)：长期演进路线图（V3.0）
- [docs/upstream-leads/](docs/upstream-leads/)：脱敏后的 YASA `0.2.30-inner-dev` 上游社区 Bug 最小复现草稿

## 开发与离线测试

```bash
# 离线确定性回归门禁（无本地 YASA / 无外网）
uv run pytest --ignore=tests/test_yasa_wsl_integration.py --ignore=tests/test_change2_wsl_integration.py --ignore=tests/test_change3_wsl_integration.py --ignore=tests/test_change4_wsl_integration.py
uv run ruff check .
uv run ruff format --check src tests

# 本地 Linux / WSL2 真实 YASA 集成验收（需已安装 ~/.yasa-agent/tools/linux-x86-64/yasa/）
uv run pytest -v -ra tests/test_yasa_wsl_integration.py tests/test_change2_wsl_integration.py tests/test_change3_wsl_integration.py tests/test_change4_wsl_integration.py
```
