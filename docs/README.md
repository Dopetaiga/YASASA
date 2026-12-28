# YASA-Agent 文档中心

本目录维护 `YASA-Agent` 的权威架构蓝图、长期演进路线、战略背景、上游引擎线索与历史归档文档。

## 文档索引

| 路径 | 类别 | 内容与适用读者 | 状态 |
| --- | --- | --- | --- |
| [architecture.md](./architecture.md) | **权威架构（V2.0）** | 5 层架构、模块依赖法则、威胁模型与 4 层权限隔离、在线审计与离线 RSI 双主流程、数据契约与 ADR 取舍（Change 1–5 基线；后续增量见 `openspec/specs/`） | 🟢 现行权威 |
| [roadmap.md](./roadmap.md) | **演进路线（V3.0）** | Change 1–7 已完成里程碑与归档检查清单 | 🟢 现行权威 |
| [benchmarks/change6_ablation_report.md](./benchmarks/change6_ablation_report.md) | 消融基准报告 | Change 6 14 对多文件基准 6 路消融对照报告 | 🟢 已归档基线 |
| [benchmarks/change7_realworld_report.md](./benchmarks/change7_realworld_report.md) | 真实仓实测对照 | Change 7 `dulwich` 0-Token 排序与 `claude-agent-acp` 在线对照数据 | 🟢 已归档基线 |
| [disclosure/README.md](./disclosure/README.md) | 披露打包指南 | `package-disclosure` 离线审阅包使用与 2 分钟人工核对清单 | 🟢 现行权威 |
| [records/competition_points.md](./records/competition_points.md) | 竞赛积分台账 | 按赛道记录预计得分 / 待确认 / 官方确认状态 | 🟢 持续维护 |
| [records/oss_contributions.md](./records/oss_contributions.md) | 开源贡献台账 | 追踪 Issue、PR、评审意见与合入状态 | 🟢 持续维护 |
| [records/technical_decisions.md](./records/technical_decisions.md) | 技术决策记录 | Change 1–7 关键取舍与量化结果索引 | 🟢 持续维护 |
| [records/interview_stories.md](./records/interview_stories.md) | 面试素材库 | 可脱离 AI 独立讲解的 STAR 核心工程故事 | 🟢 持续维护 |
| [upstream-leads/yasa_issue_01_aiohttp_hang.md](./upstream-leads/yasa_issue_01_aiohttp_hang.md) | 上游 Bug 复现包 | YASA `0.2.30-inner-dev` 在 `dulwich/aiohttp/server.py::get_text_file` 符号解释挂起 >110s 的脱敏最小复现 | 🟢 可审阅提交 |
| [upstream-leads/yasa_issue_02_taintsource_hang.md](./upstream-leads/yasa_issue_02_taintsource_hang.md) | 上游 Bug 复现包 | YASA `0.2.30-inner-dev` 在 `taint_flow_python_input` 注入自定义 `TaintSource` 后挂起 >118s 的脱敏最小复现 | 🟢 可审阅提交 |
| [strategy/2026-2027-开源安全奖励计划-个人参赛与开源成长战略-V1.0.md](./strategy/2026-2027-开源安全奖励计划-个人参赛与开源成长战略-V1.0.md) | 顶层战略 | 2026–2027 参赛目标、开源影响力路径与能力边界约束 | 📌 长期基线 |
| [archive/architecture-and-flows-v1.md](./archive/architecture-and-flows-v1.md) | 历史归档 | Change 1 + Change 2 基线架构记录（已被 `architecture.md` 取代） | 📦 历史归档 |
| [archive/roadmap-v2.md](./archive/roadmap-v2.md) | 历史归档 | Change 3 规划前路线图（已被 `roadmap.md` 取代） | 📦 历史归档 |

## 推荐阅读路径

- **快速吃透整套系统（面试讲解 / 独立复现）**：先读 [architecture.md](./architecture.md) 的第 1–5 节与第 8 节（ADR），再对照 `src/yasa_agent/pipeline/state_machine.py` 与 `src/yasa_agent/rsi/engine.py`。
- **评审安全与隔离设计**：直接看 [architecture.md](./architecture.md) 第 3 节《威胁模型与四层权限隔离边界》。
- **开始下一阶段实战审计与开源贡献**：先查看 [roadmap.md](./roadmap.md) 与 [records/oss_contributions.md](./records/oss_contributions.md)，再用 [disclosure/README.md](./disclosure/README.md) 做离线人工复核。
