# Proposal

## Why

Phase 0 在 WSL2 上观察到 YASA 默认 Python 规则覆盖有限、部分嵌套入口漏采及复杂入口资源压力。Change 1 已冻结单仓 `AuditReport 1.0`，现在需要用公开历史修复前后的成对样本复核规则和研判模板变化，量化指标与成本，并隔离未经确认的候选资产。

## What Changes

- 在 Change 1 外组合独立的 `ExperimentSettings`，保留严格的审计配置。按命令为所有样本、基线、轮次和重试共享网关与预算，披露分层用量、估算成分和缓存统计。
- 锁定 Python CVE-Pair 清单的 Train/Holdout 切分，使用只读本地快照或 Git 提交对。仅接受 `AuditReport.schema_version == "1.0"`，分别统计真值命中、错误和预算跳过。
- 只把 Train 失败交给归因器与补丁提议器。引擎诊断单独形成去重线索，Holdout 仅用于独立评测与门禁。
- 每轮物理复制规则与模板，在临时副本预检并评测。仅非演练且 `ACCEPTED` 时允许单写者复核路径和原始哈希后替换一个文件。演练、拒绝、无候选和评测崩溃全程不写原资产。提交冲突、提交失败或复核失败均以 `ABORTED_ERROR` 中止。
- 新增 `yasa-agent eval` 与 `yasa-agent evolve`，在 `<dir>/<run_id>/` 分别导出 `eval_report.{json,md,html}` 与 `evolution_report.{json,md,html}`。后者另有 `yasa_engine_leads.md` 和 `round_<k>/`。所有输出先脱敏，HTML 模板直接渲染内联 SVG。任一文件写出失败优先退出 5。

## Out of Scope

仅用于已获授权的静态分析与历史样本复核。禁止自动改写核心源码、配置、测试或门禁，禁止执行样本、安装第三方项目依赖、生成利用载荷或开展在线攻击。未经真值验证的线上结果不参与进化。不扩展到其他语言、Web 控制台、并发多写者或跨目录事务。

## Capabilities

### New Capabilities

- `cve-pair-benchmark` 管理 70/30 切分、只读隔离、四基线打分与运行级用量统计。
- `failure-attribution` 隔离 Holdout，输出四类互斥 Train 归因及结构化上游线索。
- `controlled-artifact-evolution` 在副本执行 Train 提升与 Holdout 零退化门禁，限制真实提交并记录每轮结果。
- `eval-cli-reporting` 定义实验配置、退出码、两类版本化报告、脱敏账本与离线图表。

### Modified Capabilities

无。保留 Change 1 五份主规格、`src/yasa_agent/config.py` 和单仓审计契约。

## Impact

- 实施阶段在 `src/yasa_agent/eval/` 和 `src/yasa_agent/rsi/` 增加组合层，在 `cli.py` 注册子命令。新增 `benchmarks/` 离线样例，在 `.gitignore` 忽略默认输出目录 `eval_runs/`。复用 Pydantic v2、Jinja2 与既有网关，无需前端构建链。
- 进化仅可提交 `artifacts/rules/*.json` 或 `artifacts/playbooks/*.md`。临时副本增加磁盘开销。单文件替换不保证多文件同时可见，预算预留也无法硬封顶已发请求的最终费用。
- `EvalReport` 与 `EvolutionRunReport` 默认输出从 `"1.0-draft"` 起步。离线回归与 WSL2 真 YASA 集成均实际通过后，归档前独立冻结为 `"1.0"`、导出两份 Schema 并复测。跳过不算通过，真实 API 在线实验可选。
