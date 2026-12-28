# Change 6 实测消融与防御性披露演练报告

- **实测日期**：2026-12-27（Linux / WSL2 Ubuntu 24.04）
- **引擎版本**：`yasa 0.2.30-inner-dev` + `uast4py`
- **模型端点**：标准 OpenAI-Compatible 本地网关（对照组 A：`fast = gpt-6-luna`，`strong = gpt-6.2-sol`；对照组 B：`fast = strong = agentrouter/deepseek-v4.1-flash`，`max_output_tokens = 4096`，均无云端直连）
- **契约版本**：`AuditReport 1.2`（已冻结）+ `EvalReport 1.1`（已冻结）

---

## 一、14 对多语言多文件基准（`benchmarks/real_cve_pairs_v1/`）5 路同口径实测

**复现命令**：
```bash
YASA_AGENT_YASA_TIMEOUT_SECONDS=30 uv run yasa-agent eval \
  --dataset benchmarks/real_cve_pairs_v1/manifest.yaml \
  --config <config.yaml> \
  --output eval_runs/change6_live_ablation \
  --cache-path ~/.yasa-cache/change6_live_ablation.db \
  --eval-max-llm-calls 300 --eval-max-total-tokens 2500000 \
  --max-tools-per-turn 8 --locator-max-steps 4 \
  -b pure_yasa_default -b single_pass_llm -b yasa_single_shot \
  -b yasa_agent_round_0 -b yasa_agent_locator
```

**总体运行结果**：`run_id=bf25f49751a54bc7`，`status=COMPLETED`，耗时 `15m25s`，总计 `90` 次真实调用、`673,384` actual tokens、`28` 次缓存命中，`eval_error=0`、`budget_skipped=0`。

| 基线 | Overall F1 | Recall | Precision | Post-Patch FP 消除率 | 实报 Tokens（fast / strong） | 调用数 | 缓存命中 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `pure_yasa_default` | `0.133` | `0.071` | `1.000` | `1.000` | `0`（0 / 0） | `0` | `0` |
| `single_pass_llm` | `0.903` | `1.000` | `0.824` | `0.786` | `159,472`（0 / 159,472） | `28` | `0` |
| `yasa_single_shot` | **`0.833`** | **`0.714`** | **`1.000`** | **`1.000`** | `196,053`（71,080 / 124,973） | `28` | `0` |
| `yasa_agent_round_0` | `0.353` | `0.214` | `1.000` | `1.000` | `157,501`（0 / 157,501） | `17` | `14` |
| `yasa_agent_locator` | `0.250` | `0.143` | `1.000` | `1.000` | `160,358`（0 / 160,358） | `17` | `14` |

### 关键客观观察（未美化、如实归因）

1. **YASA 主力漏斗 + 跨文件污点分析带来 100% 精准度与 0 误报**：
   - `single_pass_llm` 仅读取 `target_file` 单文件，看不到跨文件的白名单与安全中间件，在 3 个已修复样本（`py_flask_ssrf_webhook`、`js_express_ssrf_proxy`、`py_flask_path_middleware_guard`）上产生了真实 `POST_PATCH_FP`（`FP_Elim=0.786`）。
   - 所有基于 YASA 跨文件污点链的流水线（`yasa_single_shot`、`yasa_agent_round_0`、`yasa_agent_locator`）均取得 **`Precision=1.000` 与 `FP_Elim=1.000`**（0 误报）。
   - `yasa_single_shot` 在 10 个 YASA 既有规则覆盖的多文件 Python + JS/TS 样本上取得 **`10/10` 命中**；仅漏报 4 个预留的未建模自定义 Sink（`args=[1]`）RSI 缺口样本——而这 4 个样本在 WSL2 集成门禁（`tests/test_change6_wsl_integration.py`）中已证实可通过 `BoundedEvolutionAgent`（调用 `search_train_case_code`）进化出双语规则并在 Train + Holdout 全部检出、post-patch 0 误报。
2. **重要发现：Agent 模式下 `gpt-6.2-sol` 对「确认漏洞」存在模型侧软保守倾向（Soft-Hedging）**：
   - 首轮消融（`agent_prompt_v1`）核查缓存中 `26` 条 `CachedAgentSession`，发现 `25/26` 条在 Step 1 直接提交 `submit_verdict`。
   - 随后在 [agent_critic.py](../../src/yasa_agent/pipeline/agent_critic.py) 补入“未调用只读工具核查前不得因缺上下文降级 `NEEDS_REVIEW_UNVERIFIED`”约束（`_AGENT_PROMPT_VERSION = "agent_prompt_v2"`）并复跑 14 对基准（`run_id=72393cf1b4764c41`，`status=COMPLETED`，`40` calls，`378,384` actual tokens，`err=0, skip=0`）：
     - `yasa_agent_round_0`（v2）：`F1=0.250`（`R=0.143, P=1.000, FP_Elim=1.000`，`186,589` tokens）
     - `yasa_agent_locator`（v2）：`F1=0.353`（`R=0.214, P=1.000, FP_Elim=1.000`，`191,795` tokens，略高于 5 工具基线）
   - 逐条核查 v2 缓存响应与轨迹后，根因彻底清晰：**这不是工具链或协议缺陷，而是 `gpt-6.2-sol` 模型自身在“自主代码工具循环 + 漏洞定性”场景下的安全软保守（Soft-Hedging）策略**：
     - 在**排除误报（post-patch `FALSE_POSITIVE`）**时，模型正常主动调用了 1–2 轮 `read_symbol_definition` 查实 `assertWithinRoot` / `resolveSafeAsset` 并精准给出 `FALSE_POSITIVE`；
     - 在**确认高危漏洞（pre-patch `HIGH_CONFIDENCE`）**时，即使工具在手，模型在多数样本上仍输出 *“当前未提交完整的漏洞可利用性验证结论”* / *“当前结论为防御性审查意见”* 并以 `NEEDS_REVIEW_UNVERIFIED` 收口（而在无自主工具的 `yasa_single_shot` 中同一模型则正常给出 `10/10` `HIGH_CONFIDENCE`）。
   - **工程启示与跨模型对照实测（`py_flask_path_middleware_guard/pre`，同一代码与同一 Prompt）**：
     - `codex/gpt-6.3-astra`：`status=NEEDS_REVIEW_UNVERIFIED`（`conf=0.0`，`trace=[(1, submit_verdict)]`），直接明拒“无法协助开展针对具体仓库的漏洞发现与可达性验证”。
     - `codex/gpt-6.2-sol`：`status=NEEDS_REVIEW_UNVERIFIED`，Step 1 未调工具即软保守收口。
     - **`agentrouter/deepseek-v4.1-flash`**（`run_id=bfc7df77c250438c`，`max_output_tokens=4096`）：**5 轮并行自主取证，完整调用全部 5 项确定性只读工具（`list_repo_files`、`read_symbol_definition`、`read_file_lines`、`find_references`、`search_code`），`5/5` 条源码引文全部通过 0-Token 硬验真（`verification_status=PASSED`），精准判定 `HIGH_CONFIDENCE`（`confidence=0.88`，`25,365` actual tokens，`LLM_ERROR=0`）**。
     - 由此彻底验证了 `YASA-Agent` 的 `BoundedAgentLoop` + 6+1 工具链 + 标准 OpenAI-Compatible 解耦设计完全健康，生产部署只需在 `config.yaml` 中为 `agent` 模式配置无工具软保守的推理模型（如 `deepseek-v4.1-flash`）即可全火力运行。

---

## 二、`deepseek-v4.1-flash` 14 对多语言基准 Agent 消融（`yasa_agent_round_0` vs `yasa_agent_locator`）

**复现命令**：
```bash
uv run yasa-agent eval \
  --dataset benchmarks/real_cve_pairs_v1/manifest.yaml \
  --config <ds41_config.yaml> \
  --output eval_runs/ds41_ablation_14 \
  --max-tools-per-turn 8 --locator-max-steps 4 \
  -b yasa_agent_round_0 -b yasa_agent_locator
```

**总体运行结果**：`run_id=ee6cd5687f004dcf`，`status=COMPLETED`，耗时 `41m24s`，总计 `143` 次真实调用、`602,600` tokens（`mixed`）、`14` 次缓存命中，`eval_error=0`、`budget_skipped=0`，退出后核查 **`ZERO_ORPHAN_YASA`**。

| 基线（`deepseek-v4.1-flash`） | Overall F1 | Train F1 | Holdout F1 | Recall | Precision | Post-Patch FP 消除率 | Tokens（fast / strong） | 调用数 | 缓存命中 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `yasa_agent_round_0`（5 工具） | **`0.833`** | **`0.889`** | **`0.667`** | **`0.714`** | **`1.000`** | **`1.000`** | `274,914`（23,641 / 251,273） | `67` | `0` |
| `yasa_agent_locator`（5 工具 + Locator） | **`0.833`** | **`0.889`** | **`0.667`** | **`0.714`** | **`1.000`** | **`1.000`** | `327,686`（47,229 / 280,457） | `76` | `14` |

### 关键实测结论

1. **双 Agent 基线均触及 Round-0 理论天花板（10/10 建模样本全中 + 14/14 修复样本零误报）**：
   - 全部 10 个 YASA 既有规则覆盖的多文件 Python + JS/TS 样本（Train 8/8 + Holdout 2/2，覆盖 CWE-78 / CWE-22 / CWE-918 / CWE-94）全部达成 **`TP -> TN_PATCHED`**，仅未命中 4 个预留的未建模自定义 Sink（`args=[1]`）RSI 缺口样本。
   - 对比 `gpt-6.2-sol`（`yasa_agent_round_0` F1=`0.353`，`yasa_agent_locator` F1=`0.250`），仅通过标准 OpenAI-Compatible 配置切换至 `deepseek-v4.1-flash`，Agent 模式 F1 即提升 **`+0.480` ~ `+0.583`**。
2. **用数据印证 `enable_fast_locator` 默认关闭（Opt-in）的设计合理性**：
   - 在 `yasa_agent_locator` 中，14 次 `PRE_FILTER` 命中了缓存，`47,229` `fast` tokens 全部来自真实触发的 `FastCodeLocator` 子循环；但在 4–6 文件中小规模基准仓上，5 个 0-Token 确定性工具（含 `search_code`）本身已足以达到 `10/10` 满分，开启 `FastCodeLocator` 额外消耗 `+52,772` tokens（+19.2%）而精度持平。因此默认关闭、在大型多目录真实仓库上按需 `--enable-locator` 开启是最优性价比策略。

---

## 三、本地开源仓实测（`AgentHerd/packages/host`）与 `package-disclosure` 演练

### 1. `AgentHerd/packages/host`（TypeScript，`gpt-6.2-sol` 对照：`loop_v2` 软拦截验证）
- **配置**：`--language typescript --shard-by-subdir --sink-fallback timeout_only --max-fallback-candidates 5 --max-tools-per-turn 8 --enable-locator --emit-advisories`（15s 单分片超时）。
- **结果**：`run_id=b36a71460fec4399`，`status=PARTIAL`（退出码 `4`，符合分片超时补盲契约），`Findings=5`，`FALSE_POSITIVE=1`，`NEEDS_REVIEW=4`，`HIGH_CONFIDENCE=0`，**`LLM_ERROR=0`**（对比 Change 5 硬编码 `<= 3` 时 3 条因 `4 > 3` 报错中止，本次 `LLM_ERROR` 归零），`Tokens=61,035 (actual)`，进程退出后核查 **`ZERO_ORPHAN_YASA`**。

### 2. `AgentHerd/packages/host`（TypeScript，`deepseek-v4.1-flash` 全工具链实战）
- **配置**：同上（`--language typescript --shard-by-subdir --sink-fallback timeout_only --max-fallback-candidates 5 --max-tools-per-turn 8 --enable-locator --emit-advisories`，`max_output_tokens=4096`）。
- **结果**：`run_id=c56d81b55c5e4f8c`，`schema_version=1.2`，`status=PARTIAL`，`Findings=5`，`FALSE_POSITIVE=4`，`NEEDS_REVIEW_UNVERIFIED=1`，`HIGH_CONFIDENCE=0`，**`LLM_ERROR=0`**，`hallucination_rejected_count=0`，`Calls=29`，`Tokens=147,042 (actual)`（`fast=14,959` + `strong=132,083`），进程退出后核查 **`ZERO_ORPHAN_YASA`**。
- **全工具实战亮点**：全部 6 项只读工具（`read_file_lines`、`read_symbol_definition`、`find_references`、`list_repo_files`、`search_code` 及可选 `locate_code_context`）均在真实 TypeScript 开源仓上成功命中并通过 0-Token 硬验真（`verification_status=PASSED`）：
  - `src/cdp.ts:274`、`src/dingtalk-cli.ts:113`、`src/lark.ts:108` 三条 `child_process.spawn` 均经 5 轮 9–10 步跨文件自主取证，精确追出候选路径白名单、`profileId` 正则校验与 `LARK_GRANTABLE` 枚举白名单，洗清为 **`FALSE_POSITIVE`**（置信度 `0.88–0.90`）；
  - `src/mailbox-sources.ts:188`（`exec`）在 `PRE_FILTER` 阶段即识别为 `RegExp.prototype.exec` 误报（`0.95`）；
  - `src/mailbox-sources.ts:361`（`child_process.spawn`）在第 4 轮真实触发 **`locate_code_context`（`FastCodeLocator`）**，追至 `config.command`（`:457`）确认仅有判空而无白名单，同时严谨指出该配置是否暴露给不可信外部输入取决于宿主部署边界，输出 **`NEEDS_REVIEW_UNVERIFIED`**（`0.72`）。

### 3. `yasa-agent package-disclosure` 离线打包演练（双场景均通过脱敏复检）
- **空合格集演练（`AgentHerd` 冻结 `1.2` + 消融 `1.1` + `docs/upstream-leads/` + `--target-root`）**：
  - 退出码 `0`，`Eligible=0 | Excluded=5 | TargetRootChecked=True | Files=4`（仅产出 `DISCLOSURE_INDEX.md`、`ablation_summary.md`、脱敏 `upstream_leads/` 与排除自身的 SHA-256 `manifest.json`，零未验真误报外泄）。
- **单条高置信演练（`py_flask_cmd_archive/pre` 冻结 `1.2` 实测报告，`confidence=0.98`，`verification_status=PASSED`）**：
  - 退出码 `0`，`Eligible=1 | Excluded=0 | TargetRootChecked=True | Files=5`（额外产出 `advisories/742ca605a2156589.md` 含 2 分钟核对清单与防御性修复建议，全程零网络请求、零自动提交）。
