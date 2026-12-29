# yasasa

面向授权开源 **Python 与 JS/TS** 仓库的防御性静态代码安全审计工具，基于蚂蚁开源静态分析引擎 `YASA-Engine` 与手写确定性状态机（Immutable Core + Versioned Mutable Artifacts）。

- **严格防御性边界**：仅输出静态污点证据链、先证伪误报研判、面向普通开发者的 2 分钟是非核对清单与最小防御性修复建议；不生成攻击载荷（Exploit / Payload），不执行自动利用或单元测试生成。
- **运行基线**：仅支持 Linux / WSL2（Ubuntu 24.04 原生 ext4 文件系统），Python 3.12 + `uv`。

## 本地人工反馈与分享说明

每次运行可以为整份报告保留一份评价。生成、阅读、汇总报告时都不会提问或自动创建 `feedback.json`。

将下方的 `reports` 换成生成报告时的输出根目录，将 `0123456789abcdef` 换成终端显示的运行子目录名。省略 `--root` 时默认查找 `./eval_runs`。首次填写时，交互和脚本两种方式选一种即可。

```bash
# 方式一，在终端回答问题
uv run yasasa feedback 0123456789abcdef --root reports

# 方式二，使用脚本首次提交。已有反馈时退出 2，保留原文件
uv run yasasa feedback 0123456789abcdef --root reports \
  --helpful yes --decision no_action --reason duplicate --review-seconds 75

# 已提交后，用脚本补录。未改字段保留，离开 no_action 时自动清空 reason
uv run yasasa feedback 0123456789abcdef --root reports \
  --update --decision acted --external-feedback yes
```

再次运行交互命令可以查看和修改现有评价，确认后才会保存。脚本修改需要显式传入 `--update`。上面的首次脚本提交会在该运行目录保存如下记录。

```json
{
  "schema_version": "1.0",
  "run_id": "0123456789abcdef",
  "helpful": true,
  "decision": "no_action",
  "review_seconds": 75,
  "external_feedback": null,
  "reason": "duplicate"
}
```

只删除 `feedback.json` 可撤回评价，原报告保留。删除整个运行目录会同时删除报告与评价，下一次统计将不再计入该次运行。仓库已忽略 `feedback.json`，自动导出包也不包含它。手工分享整个运行目录时，请先排除该文件。

### 本地只读统计汇总（`yasasa stats`）

```bash
uv run yasasa stats reports
```

统计只读根目录下名称为 16 位小写十六进制的直接子目录，不写索引，不跟随符号链接或读取特殊文件。每次运行只读取一份启用版本的顶层报告（上限 16 MiB）和可选的 `feedback.json`（上限 16 KiB）。调用数、Token 用量按 `usage_status` 分组，不折算为费用。

- 只有普通附件的目录会被忽略。出现孤立反馈、损坏、超限或冲突时，保留其余有效统计，列出异常计数并退出 2。
- 根目录无法完整遍历或候选数超过 10,000 时，命令向标准错误输出 `STATS_INCOMPLETE`，退出 2，不展示部分汇总。

三个比率分别计算，分母为零时显示 `N/A`。缺少反馈不代表未读、无帮助或未行动。

  - **反馈覆盖率** = `有效反馈数 / 有效报告总数`（`helpful=null` 暂不确定与 `decision=pending` 待定均计入分子；未反馈与无效反馈仅保留在分母中）
  - **有用率** = `有帮助数 / (有帮助数 + 无帮助数)`（仅统计明确回答 `helpful=true|false` 的有效反馈）
  - **行动率** = `已行动数 / (已行动数 + 未行动数)`（仅统计明确选择 `decision=acted|no_action` 的有效反馈）

## 快速开始（Linux / WSL2）

### 1. 安装依赖与验证 CLI

```bash
uv sync --locked
uv run yasasa --help
```

### 2. 准备预编译 Linux 版 YASA 工具链

默认工具路径为：

- `~/.yasa-agent/tools/linux-x86-64/yasa/yasa`
- `~/.yasa-agent/tools/linux-x86-64/yasa/deps/uast4py`

也可通过 YAML 或环境变量 `YASASA_YASA_PATH` / `YASASA_UAST4PY_PATH` 覆盖。

### 3. 配置模型网关（标准 OpenAI-Compatible HTTP API）

配置逐项合并优先级为：**`CLI 参数 > 环境变量 (YASASA_*) > YAML 配置文件 > 默认值`**。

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
uv run yasasa doctor --config config.yaml

# JS/TS 项目离线自检（无需 uast4py，自动校验 artifacts/rules/js_ts_mvp_cwe.json）
uv run yasasa doctor --config config.yaml --language typescript

# 显式发起模型 API 连通性探测
uv run yasasa doctor --config config.yaml --check-api
```

### 5. 执行单仓静态审计

```bash
# 完整审计（默认 --language auto 自动识别 Python 或 JS/TS；输出目录与缓存路径须在目标仓外）
uv run yasasa audit /path/to/repo --config config.yaml --output /tmp/yasa-report

# 大型仓库或 Monorepo 按子目录/子包分片隔离扫描（单分片超时记 PARTIAL 并自动启用 Channel B 0-Token Sink 兜底）
uv run yasasa audit /path/to/ts-monorepo --language typescript --shard-by-subdir --sink-fallback timeout_only --config config.yaml --output /tmp/yasa-ts-report --emit-advisories

# 纯库项目启用 auto 双通道（YASA 0 告警时自动用 0-Token Sink 扫描器补盲并反向取证）
uv run yasasa audit /path/to/python-lib --language python --sink-fallback auto --max-fallback-candidates 10 --config config.yaml --output /tmp/yasa-lib-report

# 仅跑本地静态扫描与离线诊断（不调用外部模型）
uv run yasasa audit /path/to/python-repo --offline --output /tmp/yasa-report-offline
```

输出目录将按 `<output>/<run_id>/` 新建独立运行子目录（连续运行不会覆盖前次结果，并在终端返回实际路径），包含三份离线可读报告：
- `audit_report.json`（结构化版本化契约，供下游评测与回归脚本读取；前序展示文件与附件写完后最后原子发布）
- `audit_report.md`（自包含 Markdown，动态围栏与 HTML 转义）
- `audit_report.html`（零外链、Jinja2 自动转义的静态 HTML）
- 若单份顶层报告超过 `16 MiB`，仍完整发布并维持原退出码，同时在终端提示不参与本地 `feedback` 与 `stats`。

## 可选运行诊断（1.0）

在 `yasasa audit` 或 `yasasa eval` 命令中加上 `--runtime-diagnostics`，运行目录会在展示文件之后、顶层报告 JSON 之前原子发布 `runtime_diagnostics.json`。默认关闭。附件只含脱敏后的编号、枚举、计数、耗时和摘要，不含提示、代码、路径、凭据或错误原文。删除附件不影响报告读取、渲染、评分、反馈、统计和披露包。附件写出失败时退出 5，本次顶层 JSON 不发布。

- 审计的 `sampled_ms` 从执行入口计至附件采样，`stage_sum_ms` 为同份报告的阶段毫秒数之和。`unattributed_ms` 为两者之差，包含扫描与切片间的开销、清理、展示文件发布和向下取整余量。只读工具耗时包含子定位，已计入 CRITIC；验真单独计时。评测无阶段表，后两项为 `null`。终端 `ElapsedMs` 还包含附件和顶层 JSON 发布。
- `sessions` 只记录进入 Agent 调查的条目。回放使用本次复验结果，历史通用拒绝无法确定时为 `null`。预筛和单次调用的实际请求没有会话号。传输重试单计，预算拒发没有请求。每次运行至多保留 4,096 条记录和 2 MiB，`dropped_records` 非零时明细不完整。
- 评测按基线区分本地结果缓存、快照内读取与观察复用、供应商提示缓存。仅合法实报计入 `known_cache_requests` 和 `cached_tokens`，无样本时缓存量为 `null`，实报 0 保留。用量仍取共享预算账本。新会话摘要可能造成一次冷启动。
- 稳定提示前缀、只读复用和元数据笔记都是内部实验，默认关闭。开启诊断不会开启实验。笔记不会从历史轨迹回填，暖运行的后续输入可能发生变化并产生新请求。

## 离线纯读取与渲染报告

每个运行目录只有一份顶层报告。将示例末尾的路径替换为终端返回的 JSON 路径。读取文件后，解析和渲染都在内存中完成，无需本地引擎、运行配置或网络。渲染函数会先做脱敏，不会改写原文件。

```python
from pathlib import Path
from yasasa.models import parse_audit_report_json
from yasasa.report import render_html, render_markdown
from yasasa.eval import parse_eval_report_json, parse_evolution_report_json
from yasasa.eval.reporting import (
    render_eval_html,
    render_eval_markdown,
    render_evolution_html,
    render_evolution_markdown,
)

def render_report(path: Path) -> tuple[str, str]:
    raw = path.read_bytes()
    if path.name == "audit_report.json":
        report = parse_audit_report_json(raw)
        return render_markdown(report), render_html(report)
    if path.name == "eval_report.json":
        report = parse_eval_report_json(raw)
        return render_eval_markdown(report), render_eval_html(report)
    if path.name == "evolution_report.json":
        report = parse_evolution_report_json(raw)
        return render_evolution_markdown(report), render_evolution_html(report)
    raise ValueError("请选择顶层报告 JSON")

markdown, html = render_report(Path("reports/0123456789abcdef/eval_report.json"))
```

### 报告版本与正式切换条件

| 命令 | 顶层文件 | 现行默认版本（不含 `elapsed_ms`） | 目标版本（仅顶层新增必填 `elapsed_ms`） |
| --- | --- | --- | --- |
| `audit` | `audit_report.json` | `AuditReport 1.2` | `AuditReport 1.3` |
| `eval` | `eval_report.json` | `EvalReport 1.1` | `EvalReport 1.2` |
| `evolve` | `evolution_report.json` | `EvolutionRunReport 1.0` | `EvolutionRunReport 1.1` |

- 终端的 `ElapsedMs` 包括最终 JSON 的写出时间。仅目标版本含 `elapsed_ms`，取值在最终 JSON 序列化之前。计时尚未结束时生成的展示文件省略耗时，从目标版本 JSON 重新渲染可以看到该值。
- 当前 `feedback` 和 `stats` 只接受表中对应的现行版本。离线验收通过不改变默认输出，草案版本不参与统计。
- 三类报告各自独立切换。目标版本须完成正式冻结，保持既有六份 Schema 字节不变，并通过读取、展示、反馈、汇总及既有消费者的验收，才能切换为默认输出。

## CLI 退出码契约

| 退出码 | 语义 |
| ---: | --- |
| `0` | 自检通过或完整执行成功（`COMPLETED`，告警数不决定退出码） |
| `1` | 未归类内部错误 |
| `2` | 参数、配置或依赖校验失败，反馈冲突，统计出现异常或无法完整执行 |
| `3` | 外部引擎失败、超时或输出非法（`ENGINE_ERROR` / `TIMED_OUT` / `INVALID_OUTPUT`） |
| `4` | 部分完成，含解析失败、预算熔断或部分模型调用失败（`PARTIAL`） |
| `5` | 反馈写入失败，或报告写入失败（优先于原运行退出码，终端保留原运行状态） |

## 数据发送与复核说明

- 启用外部模型时，仅发送经 AST 切片器裁剪后的最小源码片段（单告警上限 12,000 字符），不上传整仓代码，也不在日志/缓存/报告中持久化 API Key 或认证头。
- 确定性源码证据验真仅证明引用路径、行号与标识符真实存在于目标快照中，不替代人工对漏洞业务可达性的最终复核；请务必结合报告中的 2 分钟是非核对清单确认后再提交上游协同披露。

## 离线 CVE-Pair 基准评测与受控进化（Change 2）

在不改动不可变内核（`src/yasasa/`）的前提下，支持基于 70% Train / 30% Holdout 锁定切分的离线基准评测与受控资产进化（仅作用于 `artifacts/rules/*.json` 与 `artifacts/playbooks/*.md`，且候选评测全程在独立临时副本中完成，原始 `artifacts/` 仅在门禁 `ACCEPTED` 且非 `--dry-run` 时通过单写者原子替换提交）：

```bash
# 1. 多基线离线评测（产物写入 eval_runs/<run_id>/eval_report.{json,md,html}）
uv run yasasa eval \
  --dataset benchmarks/offline_mvp_pairs/manifest.yaml \
  --config config.yaml \
  --output eval_runs

# 2. 受控进化演练（--dry-run 对原始 artifacts/ 全程零写入）
uv run yasasa evolve \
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

`yasasa audit` 默认启用 `audit_mode=agent`（`--audit-mode agent | single_shot`），在 YASA + AST 初始切片基础上提供受步数硬上限（`--critic-max-steps 8`）和只读 staging 白名单（默认仅受控 `.py`、隔离 `.env`/私钥/隐藏文件/符号链接来源）约束的纯 Python 只读取证工具：

```bash
# 有界取证模式 + 显式导出社区防御性安全披露草稿（默认关闭）
uv run yasasa audit /path/to/python-repo \
  --config config.yaml \
  --audit-mode agent \
  --critic-max-steps 8 \
  --emit-advisories \
  --output /tmp/yasa-report

# 对照实验：切换为单次静态切片模式
uv run yasasa audit /path/to/python-repo \
  --config config.yaml \
  --audit-mode single_shot \
  --output /tmp/yasa-report-single-shot
```

- **权限隔离保障**：
  - `yasa` 子进程仅传入最小环境变量白名单，不透传宿主机模型 API Key；
  - 切片器、只读工具与验真器共用 `model_accessible_files`（固定 `dir_fd` + `O_NOFOLLOW` + `fstat` 256 KiB 上限），非白名单 `hop.snippet` 自动遮罩；
  - 非环回外部端点默认禁止发送源码（须显式配置 `allow_external_source_transfer: true`），本机 Magpie（`127.0.0.1`）默认受控放行；`Endpoint` 仅支持强类型 `reasoning_effort` 白名单；
  - `--emit-advisories` 默认关闭，仅对验真通过且无历史幻觉拒绝的高置信条目在 `<output>/<run_id>/advisories/<finding_id>.md` 生成零载荷防御性草稿，严禁自动提交。

## 文档与架构导航

- [docs/README.md](docs/README.md)：文档中心索引（仅导航；现行日常使用与验证以本 README 为准）
- [docs/architecture.md](docs/architecture.md)：系统架构（V3.0，截至 Change 9：含 Stage 0 `RECON` / `rule_overlay_v1`、双通道扫描、`loop_v3`、`verifier_v2`、`redaction_v3` 与 4 层权限隔离）
- [docs/roadmap.md](docs/roadmap.md)：历史演进路线图（Change 1–7 已归档里程碑）
- [docs/disclosure/README.md](docs/disclosure/README.md)：离线防御性披露审阅包指南（`package-disclosure`）
- [docs/upstream-leads/yasa_issue_01_aiohttp_hang.md](docs/upstream-leads/yasa_issue_01_aiohttp_hang.md) / [docs/upstream-leads/yasa_issue_02_taintsource_hang.md](docs/upstream-leads/yasa_issue_02_taintsource_hang.md)：脱敏后的 YASA `0.2.30-inner-dev` 上游缺陷最小复现草稿

## 开发与离线测试

```bash
# 离线确定性回归门禁（无本地 YASA / 无外网）
uv run pytest -q --ignore-glob='*/test_*_wsl_integration.py'
uv run ruff check src tests
uv run ruff format --check src tests

# 本地 Linux / WSL2 真实 YASA 集成验收（需已安装 ~/.yasa-agent/tools/linux-x86-64/yasa/）
uv run pytest -v -ra tests/test_*_wsl_integration.py
```
