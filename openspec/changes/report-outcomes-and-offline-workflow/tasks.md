# Tasks

按 WSL2 上已有的 Python 3.12 虚拟环境执行。每项预计不超过两小时。以合成输入和离线替身验证，完整离线回归必过。WSL2 真机组本轮只收集，在线实验可选且不参与验收。正式冻结与默认版本切换另行处理。

## 1. 让报告可独立阅读

- [x] 1.1 延迟主报告的写出校验和打包依赖，解除脱敏器对运行配置的类型导入。以 `.venv/bin/python -m pytest -q tests/test_report_imports.py -k audit` 验证在独立进程中阻断执行组件、网络和子进程后，仍可解析、脱敏和渲染现行主报告，失败时不泄露正文。
- [x] 1.2 分离实验配置与报告契约的导入，保留已有公开入口。在 README 加入纯读取示例。以 `.venv/bin/python -m pytest -q tests/test_report_imports.py tests/test_reporting.py tests/test_eval_reporting.py` 对三类现行报告分别在独立进程中验证相同的隔离条件、无磁盘写入、脱敏及两种格式展示，同时保留写出目录检查。

## 2. 报告作为唯一运行记录

- [x] 2.1 三类目标版本仅在顶层新增必填的 `elapsed_ms`。在 README 标明现行默认、目标版本与正式切换条件。执行 `.venv/bin/python -m pytest -q tests/test_run_metadata.py tests/test_report_imports.py tests/test_change6_e2e_offline.py -k 'contract or report_imports or historical_frozen_schemas'`，验证目标版本合成样例往返与隔离展示、耗时类型和缺失校验、六份历史 Schema 字节不变、既有消费者拒绝未冻结版本。
- [x] 2.3 主报告改为 `<root>/<run_id>/`，三类顶层 JSON 均最后原子发布。同步 README、现有 CLI、报告及端到端测试中的路径、附件和失败断言，含真机组路径。执行 `.venv/bin/python -m pytest -q tests/test_outcome_cli.py tests/test_reporting.py tests/test_eval_reporting.py tests/test_cli.py tests/test_e2e_offline.py`。
  - 验证连续运行、实际路径、链接和目录冲突。更新 `test_partial_visibility`，模拟前置文件写入失败，确认退出 5、本次顶层 JSON 不存在、既有运行不变。
  - 用合法的 16 MiB 和多 1 字节的报告验证完整发布，只有超限时显示反馈与统计限制提示，原退出码不变。
- [x] 2.4 三类命令统一使用单调时钟。以 `.venv/bin/python -m pytest -q tests/test_outcome_cli.py -k elapsed` 模拟执行、其他文件写出、最终 JSON 发布分别耗时 1000/200/5 ms。现行默认 JSON 不增加字段，目标版本合成样例保存 `elapsed_ms=1200`，终端均显示 `ElapsedMs=1205`，不二次回写。

## 3. 可选人工反馈和本地汇总

- [x] 3.1 按 `feedback.json` 契约校验五个人工字段，区分有用性与行动状态。文档提供完整记录、删除与分享说明，忽略私有反馈文件。执行 `.venv/bin/python -m pytest -q tests/test_outcomes.py -k feedback` 验证有帮助但未行动、未知与零值的往返，无反馈不建文件，编号错配或格式错误不影响机器数据，增删反馈不改变报告且自动导出不含反馈。
- [x] 3.2 增加独立的 `yasa-agent feedback <run_id>` 命令。以 `.venv/bin/python -m pytest -q tests/test_feedback_cli.py -k entry` 验证默认与自定义根目录、先校验再提问、每份顶层报告仅询问一组问题、交互与脚本首次提交等价、条件追问、可选耗时、非终端缺参立即退出 2，以及正常生成和展示报告时不提问。
- [x] 3.3 区分原子首次创建和明确授权后的原子更新。在 README 补充首次填写与事后补录示例。执行 `.venv/bin/python -m pytest -q tests/test_feedback_cli.py -k save`。模拟两个首次提交均已通过检查，验证后提交者退出 2 且首份反馈字节不变。覆盖交互确认、脚本 `--update`、保留未改字段、清空失效原因、取消和输入中断不落盘、写入失败退出 5 且原件不变。
- [x] 3.4 实现 `yasa-agent stats <根目录>` 只读文本汇总，README 说明范围及三个分母。执行 `.venv/bin/python -m pytest -q tests/test_outcomes.py tests/test_outcome_cli.py tests/test_feedback_cli.py -k 'summary or stats or limits'`。
  - 验证标准输出、离线只读、缺少根目录或传入 `--json` 时退出 2。只有普通附件时计 0 次运行并退出 0，孤立反馈单列异常并退出 2。
  - 验证反馈和汇总对 16 MiB 报告均接受，超 1 字节均退出 2，汇总仅排除超限报告。覆盖反馈大小、特殊文件、重复与冲突、删除目录及遍历上限。
  - 覆盖三类顶层用量、部分完成、缺失与无效反馈、不同条目数的报告各计一次、同组样本的反馈覆盖率 3/4、有用率 2/2、行动率 1/2、零分母和耗时中位数。

## 4. 统一开发入口和测试分组

- [x] 4.1 在根 README 使用命名规则替换两份手写清单。分别以 `.venv/bin/python -m pytest --collect-only -q`、追加 `--ignore-glob='*/test_*_wsl_integration.py'`、追加 `tests/test_*_wsl_integration.py` 收集 node ID，验证两组非空、交集为空、并集等于全量，不能以收集代替执行。
- [x] 4.2 根 README 维护现状，docs 索引仅导航，架构和路线文件标明历史范围。用 `git ls-files README.md docs` 核对现行导航在干净检出中可达，不依赖忽略的个人记录，不改归档规格。

## 5. 跨模块离线验收

- [x] 5.1 在无引擎和网络的环境中执行 4.1 定义的完整离线组 `.venv/bin/python -m pytest -q --ignore-glob='*/test_*_wsl_integration.py'`。再执行 `.venv/bin/ruff check src tests`、`.venv/bin/ruff format --check src tests`、`openspec validate report-outcomes-and-offline-workflow --strict` 和 `git diff --check`。分别记录收集与执行结果。
  - 离线组须包含三类默认输出经真实发布入口、`feedback`、`stats` 的集成验收。用合成执行结果验证版本分别为 `1.2`、`1.1`、`1.0`，三份反馈对应三次运行，用量只计一次。验证未启用版本和草案拒绝、模拟正式切换后仅增加相应版本。离线通过不触发正式冻结或默认版本切换。
