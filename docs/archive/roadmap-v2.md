# YASA-Agent 长期演进提纲（Roadmap V2.0）

结合个人参赛与开源安全成长战略、Change 1+2 归档底座以及首场真机实测（`yasa 0.2.30-inner-dev` + `gpt-6-luna` + `gpt-6.2-sol`）的经验，项目演进划分为 5 个清晰的里程碑阶段。

---

## 阶段总览

| 阶段 | OpenSpec Change | 核心目标 | 里程碑交付物 | 状态 |
| --- | --- | --- | --- | --- |
| **Phase 0** | 探路 Spike | 摸清 WSL2 下 YASA Python 引擎能力与真实短板 | 实测体检报告 + 2 条上游 PR 线索 | ✅ 已完成 |
| **Change 1** | `mvp-static-audit-core` | 不可变确定性审计状态机、YASA 隔离执行、AST 切片、分层网关与缓存、防幻觉硬验真、自包含报告 | `yasa-agent doctor/audit` CLI + `AuditReport v1.0` | ✅ 已归档 |
| **Change 2** | `controlled-rsi-eval-loop` | 70/30 CVE-Pair 基准框架、四基线对比、Train 归因、临时副本门禁与受控资产进化 | `yasa-agent eval/evolve` CLI + `EvalReport/EvolutionRunReport v1.0` | ✅ 已归档 |
| **Change 3（当前）** | `bounded-audit-agent` | **审计侧真正 Agent 化**：标准 OpenAI `tools` 有界只读取证循环 + 解决首场真机 3 大硬坑 + 社区可提交级防御性安全 Issue/Advisory 草稿 | 可跑通本地/开源 Python 仓、产出高质量社区披露草稿；`Workflow vs Bounded Agent` 消融对比数据 | 🟡 规划中 |
| **Change 4** | `real-oss-audit-and-upstream-pr` | **实战开源仓审计 & 上游反哺**：在授权开源 Python（FastAPI/MCP/AI 工具）仓库实跑审计与披露；向蚂蚁 YASA-Engine 提交高价值上游 PR（修复嵌套 `@server.call_tool()` 入口识别、排查 OOM/语法解析缺口） | 真实开源社区 PR/Issue 记录 + 真实历史 Python CVE 成对基准集（12~20 对） | ⬜ 待启动 |
| **Change 5** | `agentic-rsi-evolution` | **进化侧 Agent 化 & 公开复验实验包**：将 RSI 归因与补丁提议升级为受控工具 Agent（精准推断 Sink 参数位、自定义框架入口、Sanitizer 与 Playbook 演进），在真实 CVE 基准上产出可公开复验的四基线 + 消融实验报告 | 可一键复现的公开实验数据包、成本/P/R/F1 进化曲线、技术博客与简历核心项目成果 | ⬜ 待启动 |

---

## 为什么按“先审计侧 Agent → 再真仓实战/上游 PR → 最后进化侧 Agent”推进？

1. **先打穿单仓审计质量底线（Change 3）**：
   - 审计侧是整个系统的“眼睛”和“裁判”。如果 Critic 停留在单次静态切片（Workflow），不仅审真实开源仓容易误拒或漏判，连离线 RSI 门禁也会因为裁判看不清自定义函数而误回滚（首场真机 Round 1 已验证这一点）。
   - 优先把审计侧升级为 **标准 OpenAI `tools` 协议的有界取证 Agent**（网关隔离由 Magpie 承担），并补齐面向开源社区的防御性披露草稿，立刻就能产出真实可用的审计成果。
2. **用真实开源仓和上游 PR 尽快兑现开源声誉（Change 4）**：
   - 对齐个人成长战略第 1 优先级：先把 Phase 0 发现的 YASA 嵌套 MCP 入口点缺口等上游 PR 推上去，同时拿升级后的 `YASA-Agent` 审一批真实 Python AI/Web 开源仓库，沉淀真实历史 CVE 对基准。
3. **在真实大仓基准上做强进化侧 RSI（Change 5）**：
   - 在迷你 20 行样例里 `single_pass_llm` 就能拿 100%，体现不出 `YASA + Agent + RSI` 的护城河；
   - 等有了 12~20 对真实中大型开源 Python CVE 数据集，再升级进化侧为 Agent 化规则/Playbook 建模器，跑出的四基线对比与消融实验（`纯 YASA` vs `纯 LLM` vs `单次切片 Workflow` vs `有界取证 Agent` vs `RSI 进化后`）才具备真正的硬核说服力。

---

## 全周期不可变红线

- **防御性边界**：全程只做静态源码审计、证据链锚定、2 分钟人工核对清单与防御性修复建议；不做利用载荷生成、不做自动化攻击、不做单元测试生成。
- **不可变内核边界**：运行时策略与 RSI 只能修改版本化可变资产（`artifacts/rules/`、`artifacts/playbooks/`），绝不自修改 `src/yasa_agent/` 核心代码。
- **协议与复现边界**：内核只说标准 OpenAI-Compatible HTTP 协议（含标准 `tools`/`tool_calls`），不绑定特定私有网关；所有关键机制均通过离线确定性回归 + WSL2 真 YASA 集成双门禁验证。
