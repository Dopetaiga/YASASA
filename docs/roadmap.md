# YASA-Agent 历史演进路线图（Roadmap V3.0）

> **历史范围说明**：本文档仅记录 Change 1–7 已落地的阶段性里程碑与归档检查清单；现行 CLI 使用、报告目录、`feedback` / `stats` 与测试分组入口请以根 [README.md](../README.md) 为准。本文档同时对齐 [architecture.md](./architecture.md) 历史架构快照。

---

## 阶段总览

| 阶段 | OpenSpec Change | 核心目标 | 关键交付物 | 状态 |
| --- | --- | --- | --- | --- |
| **Phase 0** | 探路 Spike | 实测 WSL2 下 `yasa 0.2.30-inner-dev` 的 Python/JS 能力与真实引擎短板 | 引擎实测基线 + 上游问题定位 | ✅ 已完成 |
| **Change 1** | `mvp-static-audit-core` | 不可变确定性审计状态机、YASA 隔离执行、Python AST 切片、分层网关与缓存、0-Token 源码硬验真、自包含报告 | `yasa-agent doctor/audit` + `AuditReport v1.0` | ✅ 已归档 |
| **Change 2** | `controlled-rsi-eval-loop` | 70/30 CVE-Pair 基准框架、四基线评测、Train-only 失败归因、`/tmp` 副本预检、零退化门禁与单写者提交 | `yasa-agent eval/evolve` + `Eval/EvolutionReport v1.0` + SVG 图表 | ✅ 已归档 |
| **Change 3** | `bounded-audit-agent` | **审计侧有界 Agent 化 + 4 层权限隔离**：标准 OpenAI `tools` 4 项只读代码工具、Finding 粒度缓存、社区披露草稿 `--emit-advisories` | `AuditReport v1.1` + `O_NOFOLLOW` 沙箱 + Magpie 消融验证 | ✅ 已归档 |
| **Change 4** | `multilang-jsts-and-python-hardening` | **主线 A（JS/TS 多语言零 `uast4py` 审计）+ 辅线 B（Python 工程加固与上游 Bug 复现包）**：`--language`、`jsts_lexer.py`、`--shard-by-subdir`、Linux `PR_SET_PDEATHSIG`、2 份脱敏 YASA 上游 Bug 草稿 | 289 离线 + 2 真机 WSL2 全绿；`docs/upstream-leads/` 2 份复现包 | ✅ 已归档 |
| **Change 5** | `unified-agent-loop-and-agentic-rsi` | **统一 `BoundedAgentLoop` + 双通道候选发现 + 进化侧有界 Agent + 脱敏模块收敛** | 统一 `agent/` 内核、0-Token Sink 兜底反向追查、Train-only 进化 Agent（Python+JS/TS）、统一 `security/redaction_v3`；306 离线 + 2 真机 WSL2 + Magpie 实测通过 | ✅ 已归档 |
| **Change 6** | `real-cve-benchmark-and-oss-disclosure` | **多语言多文件基准 + 工具链扩容（`loop_v2` / `search_code` / 可选 `FastCodeLocator`）+ 6 路消融 + 离线披露打包** | 14 对 Python+JS/TS 多文件基准、`AuditReport 1.2` + `EvalReport 1.1` 冻结（4 份历史 Schema 零改动）、`package-disclosure` 离线打包器、13/13 主规格同步、414 离线 + 2 真机 WSL2 全绿、`deepseek-v4.1-flash` 实测 `F1=0.833`（10/10 建模全中 + 0 误报）及 `AgentHerd` 全 6 工具实战 | ✅ 已归档 |
| **Change 7** | `realworld-audit-precision-and-ranking` | **真实开源仓降噪排序 + `loop_v3` 尾步防占位 + 默认 8 步 + 双模式验真后写缓存** | HTTP 字典接收者黑名单降噪、4 档软风险分级、跨平台分词化攻击面热度排序与分层单文件配额（`max_per_file=2` + 2 MiB 硬预算透传）、`loop_v3` + `verifier_v2` + `agent_prompt_v3`、`critic_max_steps=8`、6 份冻结 Schema 零改动、422 离线 + 2 真机 WSL2 全绿，`claude-agent-acp` 实测 `0` 占位 / `0` 超步 / `1` `HIGH_CONFIDENCE` 草稿 | ✅ 已归档 |

---

## 为什么 Change 5 → Change 6 这样排？

1. **先用 Change 5 把“核心引擎形态”做彻底、做对称**：
   - 把当前耦合在 Critic 里的多轮工具循环抽成统一的不可变 **`BoundedAgentLoop`**，让**审计侧**与**进化侧**共用同一套协议、预算、沙箱、脱敏与 Trace 基础设施；
   - 补上 **Channel B（0-Token 确定性 Sink 兜底 + 反向追查）**，彻底解决实测中 `dulwich` 等非框架纯库或单分片超时时 YASA 0 告警的盲区；
   - 把 **进化侧（RSI）** 从模板拼接升级为 **Train-only 有界取证 Agent**，具备真实查看函数签名、推断 `args` 污点参数位、生成多语言规则与 Playbook 补丁的能力；
   - 将分散在 3 处的脱敏逻辑统一收敛进 `src/yasa_agent/security/`，堵住后续扩展时的维护漂移风险。
2. **再用 Change 6 在真实开源世界打出可公开复验的硬核成绩**：
   - 迷你合成样本无法拉开 `single_pass_llm` 与 `YASA + Dual-Channel Agent + Agentic RSI` 的差距；
   - 带着 Change 5 的完整双通道 + 双 Agent 架构，去构建 **12–20 对真实中大型开源 Python / JS&TS 历史 CVE 基准**，跑出可一键复现的 5 基线消融对比（`纯 YASA` vs `单轮 LLM` vs `单次切片 Workflow` vs `双通道有界 Agent` vs `Agentic RSI 进化后`），同时提交 YASA 上游 Issue/PR 与授权开源仓高置信防御性披露。

---

## Change 6–7 归档检查清单

- [x] 归档 Change 4（`multilang-jsts-and-python-hardening`），同步 4 份增量规格至 `openspec/specs/`。
- [x] 归档 Change 5（`unified-agent-loop-and-agentic-rsi`），同步 6 份增量规格（12/12 主规格校验通过），完成 `AgentHerd` 与 `dulwich` 的 WSL2 + Magpie 双通道实战验证。
- [x] 放宽 `BoundedAgentLoop` 单轮并行只读工具上限为可配置 `max_readonly_calls_per_turn`（默认 `8`，范围 `1..16`，`loop_v2` 对超限合法批量软拦截回填 `BATCH_LIMIT_SKIPPED`），并补充 `search_code` 与可选同信任域 `FastCodeLocator`（`locate_code_context`）。
- [x] 完成并归档 Change 6（`real-cve-benchmark-and-oss-disclosure`）：同步 8 份增量规格至 `openspec/specs/`（13/13 主规格严格校验通过），冻结 `AuditReport 1.2` 与 `EvalReport 1.1`，完成 6 路消融、[change6_ablation_report.md](./benchmarks/change6_ablation_report.md) 与 [人工审阅披露指南](./disclosure/README.md)。
- [x] 完成并归档 Change 7（`realworld-audit-precision-and-ranking`）：同步 3 份增量规格至 `openspec/specs/`（13/13 主规格严格校验通过），锁定全部 6 份冻结 Schema 字节零改动，完成 `dulwich` 0-Token 排序对照与 `claude-agent-acp` 在线实测，详见 [change7_realworld_report.md](./benchmarks/change7_realworld_report.md)（`glm-5.3-flash` 横向对照按用户决定延后测试）。
