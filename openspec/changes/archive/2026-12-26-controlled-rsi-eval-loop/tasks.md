# Tasks

## 1. 配置、模型、清单与只读隔离

- [x] 1.1 在 `src/yasa_agent/eval/config.py` 实现严格的 `ExperimentSettings`、共享 `_Record`、混合 YAML 拆分、`YASA_AGENT_` 前缀、CLI 优先级、四项预算默认值与脱敏指纹。保持 Change 1 的 `config.py` 不变。将 `eval_runs/` 加入 `.gitignore`，执行 `git check-ignore -v eval_runs/check/eval_report.json` 验证命中，执行 `uv run pytest tests/test_eval_config.py tests/test_models_config.py` 验证零值、未知字段和环境指定 YAML 不重复加载。
- [x] 1.2 在 `eval/models.py` 实现设计第 2 节的全部严格模型、可空矩阵、独立根对象与 Schema 导出函数。执行 `uv run pytest tests/test_eval_models.py`，验证 `1.0-draft` 往返、UTC、非负计数、非有限数与额外字段拒绝、隐藏错误输入、分层用量、早期中止和未评测轮次。
- [x] 1.3 在 `eval/dataset.py` 实现 JSON/YAML 清单、切分锁和 SHA-256 指纹。准备 `benchmarks/offline_mvp_pairs/` 的 7/3 样例，覆盖 CWE-78、22、918 与解析失败，另备 `benchmarks/python_cve_pairs.yaml` 元数据模板。执行 `uv run pytest tests/test_eval_dataset.py` 验证稳定指纹、分组变化、重复 ID、空组、行区间与非法路径。
- [x] 1.4 在 `eval/dataset.py` 实现本地物理副本、Git 提交对系统临时目录只读导出及 `finally` 清理。执行 `uv run pytest tests/test_eval_isolation.py`，验证离线禁止网络与 clone/fetch、缺 Git 或对象返回 `CONFIG_ERROR`，以及成功、超时和异常下原仓含 `.git` 零写入、无新增 `logs/`。

## 2. 四基线与运行级预算

- [x] 2.1 在 `eval/scorer.py` 强制校验原始版本和 `AuditReport.schema_version == "1.0"`，实现位置、CWE、验真、两阶段打分及分组指标。执行 `uv run pytest tests/test_eval_scorer.py` 验证拒绝缺版本和 `1.0-draft`、幻觉拒绝、错误与预算跳过独立计数、零分母和总体口径。
- [x] 2.2 在 `eval/baselines.py` 编排四基线，为每次 eval 或 evolve 共享唯一网关及其预算账本。执行 `uv run pytest tests/test_eval_baselines.py`，用 mock 覆盖跨样本、基线、轮次和重试不重置，零预算禁外呼、预留与实报超额熔断、缓存不重复计费、分层统计和四种 `usage_status`。

## 3. Train 归因与结构化线索

- [x] 3.1 在 `rsi/attribution.py` 实现整批清单核验、`HoldoutLeakageError`、四类互斥归因与 `UpstreamEngineLead` 去重，仅交付结构化数据。执行 `uv run pytest tests/test_rsi_attribution.py` 验证混入或伪造切分在调用前拒绝、解析失败与超时仅生成诊断线索、模型错误和虚构引用拒绝、引擎缺口不生成补丁。

## 4. 候选隔离、门禁与提交

- [x] 4.1 在 `rsi/patcher.py` 实现 Train 提议守卫、单文件路径白名单、原始字节快照、两目录临时物理复制、副本补丁与预检。执行 `uv run pytest tests/test_rsi_patcher.py`，验证解析后对应子目录、祖先与目标链接、非普通文件、受控新建、无硬链接共享、Unified Diff、非法规则和违规模板拒绝。
- [x] 4.2 在 `rsi/gatekeeper.py` 实现副本双组评测与单写者提交，在 `rsi/engine.py` 串联轮次、共享预算、停止条件与结构化账本。执行 `uv run pytest tests/test_rsi_gatekeeper.py tests/test_rsi_engine.py`，覆盖首轮接受次轮退化、无候选、预检拒绝、熔断、演练及评测崩溃。监测全程写操作并比较原目录成员、内容、inode、mtime、权限。注入检查后路径变化、并发哈希冲突、`os.replace` 失败和读回不符，均断言 `ABORTED_ERROR`、保留诊断且无下一轮。

## 5. 报告、图表与 CLI

- [x] 5.1 在 `eval/reporting.py` 实现独立递归脱敏、两根对象的 JSON/Markdown/HTML 视图、`round_<k>/` 账本及唯一的 `yasa_engine_leads.md` 写出入口。执行 `uv run pytest tests/test_eval_reporting.py`，验证往返、动态围栏、Diff 和嵌套凭据在暂存前脱敏、逐文件替换及部分可见时的 `ReportWriteError`。
- [x] 5.2 在 `eval/svg_charts.py` 只计算有限坐标与结构化数据，Jinja2 模板以 `autoescape=True` 直接渲染基线柱状图和进化折线图，禁止整段 SVG 使用 `|safe`。执行 `uv run pytest tests/test_eval_svg_charts.py`，解析 HTML 断言真实 `<svg>` 元素、无 `<script>`、无 `on*=` 事件属性或外链资源，缺失点不画成零。
- [x] 5.3 在 `src/yasa_agent/cli.py` 注册 eval/evolve，接入配置、预算、`--dataset`、`--output`、`--offline` 以及进化的 `--max-rounds`、`--dry-run`。在 `README.md` 说明离线与 Linux/WSL2 复验。执行 `uv run pytest tests/test_eval_cli.py`，核验 `<dir>/<run_id>/eval_report.{json,md,html}` 与 `<dir>/<run_id>/evolution_report.{json,md,html}` 和进化附属文件，覆盖退出码 `0/1/2/3/4/5`、任一输出写失败优先 5 且终端保留原状态、摘要脱敏、演练零写原资产和无新增日志。

## 6. 独立验收与归档前冻结

验收结果分为 `PASSED`、`SKIPPED`、`FAILED`。实际执行、非空且全部通过才算 `PASSED`。依赖缺失导致跳过记 `SKIPPED`，收集错误、零用例、执行或断言失败记 `FAILED`。必过项跳过或失败均不得勾选、冻结或归档。保存每项命令、环境、通过与跳过数量，不能仅以 pytest 退出码判定。

- [x] 6.1 **必过，离线确定性回归**。编写 `tests/test_change2_e2e_offline.py`，用离线样例、模拟引擎和 mock 网关贯通四基线、Holdout 守卫、接受与丢弃、脱敏线索及图表。执行 `uv run pytest --ignore=tests/test_yasa_wsl_integration.py --ignore=tests/test_change2_wsl_integration.py`、`uv run ruff check .`、`uv run ruff format --check src tests`，离线测试全部通过且无跳过、两项静态检查通过才勾选。真机测试独立验收。
- [x] 6.2 **必过，WSL2 真 YASA 集成**。编写 `tests/test_change2_wsl_integration.py`，在独立临时项目用真实 `yasa 0.2.30-inner-dev`、mock 网关与离线样例验证一轮副本门禁、Train 与 Holdout 检出率提升、有效候选仅提交到临时项目、解析失败线索、离线图表、样本原仓和项目原资产不变、无新增日志。独立执行 `uv run pytest -v -ra tests/test_change2_wsl_integration.py`。开发机缺本地 YASA 允许自动跳过，结果仅为 `SKIPPED`。只有 WSL2 真 YASA 实际执行至少一项、全部 `PASSED` 且 **0 skipped** 才允许勾选并计入冻结条件。
- [ ] 6.3 **可选，在线实验**。如执行，使用已授权的真实开源 CVE 对和真实 OpenAI-Compatible API / Magpie，在 `eval_runs/<run_id>/` 核对脱敏实验记录、版本、指纹、指标和用量来源。未执行保持未勾选，不阻塞冻结或归档。
- [x] 6.4 **必做，冻结 1.0**。仅当 6.1 与 6.2 均实际 `PASSED` 后，归档前将 `EvalReport.schema_version` 与 `EvolutionRunReport.schema_version` 默认输出冻结为 `"1.0"`，导出两份 JSON Schema 至 `artifacts/schemas/`。复跑 `uv run pytest tests/test_eval_models.py tests/test_eval_reporting.py`，核对默认版本、Schema 与往返结果，全部通过后勾选。

## Workflow follow-up

- 所有必做项完成且两份契约已冻结并复测通过后，同步四份新增主规格并归档 `controlled-rsi-eval-loop`。6.3 不作为归档条件。
