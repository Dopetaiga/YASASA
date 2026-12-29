# yasasa 文档中心

本目录仅提供文档导航；现行 CLI 用法、报告目录结构、`feedback` / `stats` 与离线测试入口请直接查阅根 [README.md](../README.md)。

## 文档索引

| 路径 | 类别 | 范围说明 |
| --- | --- | --- |
| [../README.md](../README.md) | 现行入口 | 安装、配置、CLI 命令、纯读取报告、版本政策、`feedback`/`stats` 与测试分组 |
| [../AGENTS.md](../AGENTS.md) | Agent 共识（SSOT） | 跨协作 Agent 的硬规则、工程门禁、版本不变量与已验证踩坑清单（`CLAUDE.md`/`GEMINI.md` 均指向此文件） |
| [architecture.md](./architecture.md) | 系统架构（V3.0） | 截至 Change 9 的流水线架构图、Immutable Core 与 4 层权限隔离（含 Stage 0 `RECON` / `rule_overlay_v1`） |
| [rfcs/change10-agent-architecture-rfc-v1.1.md](./rfcs/change10-agent-architecture-rfc-v1.1.md) | 架构 RFC（已核对源码） | Change 10a/10b：视野解锁（`redaction_v4`/`model_access_v3`）与 `Caseboard` 审计 Agent 主循环 |
| [roadmap.md](./roadmap.md) | 历史路线图（V3.0） | Change 1–7 已归档里程碑记录 |
| [benchmarks/change6_ablation_report.md](./benchmarks/change6_ablation_report.md) | 历史消融报告 | Change 6 14 对多文件基准实测对照报告 |
| [benchmarks/change7_realworld_report.md](./benchmarks/change7_realworld_report.md) | 历史实测报告 | Change 7 `dulwich` 与 `claude-agent-acp` 实测对照数据 |
| [disclosure/README.md](./disclosure/README.md) | 披露打包指南 | `package-disclosure` 离线审阅包使用与 2 分钟人工核对清单 |
| [upstream-leads/yasa_issue_01_aiohttp_hang.md](./upstream-leads/yasa_issue_01_aiohttp_hang.md) | 上游缺陷复现 | YASA `0.2.30-inner-dev` 在 `dulwich/aiohttp/server.py` 挂起最小复现 |
| [upstream-leads/yasa_issue_02_taintsource_hang.md](./upstream-leads/yasa_issue_02_taintsource_hang.md) | 上游缺陷复现 | YASA `0.2.30-inner-dev` 注入自定义 `TaintSource` 后挂起最小复现 |
| [archive/architecture-and-flows-v1.md](./archive/architecture-and-flows-v1.md) | 历史归档 | Change 1 + Change 2 基线架构记录 |
| [archive/roadmap-v2.md](./archive/roadmap-v2.md) | 历史归档 | Change 3 规划前路线图 |

## 推荐阅读路径

- **日常使用、纯读取与验证门禁**：直接看根 [README.md](../README.md)。
- **理解核心状态机与 4 层隔离设计**：阅读 [architecture.md](./architecture.md) 第 1–5 节与第 8 节（ADR）。
- **离线人工审阅与协调披露**：参阅 [disclosure/README.md](./disclosure/README.md)。
