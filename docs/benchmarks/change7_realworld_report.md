# Change 7 真实开源仓实测对照报告

- **实测日期**：2026-12-28（Linux / WSL2 Ubuntu 24.04）
- **引擎版本**：`yasa 0.2.30-inner-dev` + `uast4py`
- **模型端点**：标准 OpenAI-Compatible 本地网关（`fast = strong = agentrouter/deepseek-v4.1-flash`，`max_output_tokens = 4096`，零云端直连）
- **核心版本**：`AGENT_LOOP_VERSION = "loop_v3"`、`VERIFIER_VERSION = "verifier_v2"`、`_AGENT_PROMPT_VERSION = "agent_prompt_v3"`、默认 `critic_max_steps = 8`
- **冻结契约校验**：全部 6 份冻结 Schema（`audit_report_v1.0/1.1/1.2`、`eval_report_v1.0/1.1`、`evolution_report_v1.0`）字节 SHA-256 零改动；离线全量回归 **422 passed / 0 skipped**，WSL2 真机 YASA 集成 **2 passed / 0 skipped**。

---

## 一、`dulwich/dulwich`（115 个 Python 核心模块）Channel B 候选降噪与排序前后对照

| 维度（`max_fallback_candidates = 15`，0 Token） | Change 6（修订前） | Change 7（修订后） |
| --- | --- | --- |
| `aiohttp/server.py` 字典 `handlers.get()` 假 SSRF | **2 条**（占 2/15 槽位） | **0 条**（彻底清除） |
| `filters.py` + `hooks.py` 单文件占位总数 | **8 条**（各占 4 个槽位） | **4 条**（受 `max_per_file=2` 限额约束） |
| Top 3 候选分布 | `filters.py:172, 354, 398` | **`porcelain/lfs.py:404, 675`（`open(..., "wb")` 写路径）+ `lfs.py:152`** |
| 读取顺序与 2 MiB 硬预算 | 字母序 `a→z`，2 MiB 前未读到 `web.py`/`server.py` | **高攻击面路径优先读盘** + `max_remaining_scan_bytes` 透传 |

---

## 二、`claude-agent-acp/src`（181 个 TypeScript 模块）全链路实测前后对照

**Change 7 复现命令**（不显式传 `--critic-max-steps`，直接走默认 `8` 步）：
```bash
uv run yasa-agent audit /path/to/claude-agent-acp/src \
  --language typescript --shard-by-subdir --audit-mode agent \
  --sink-fallback auto --max-fallback-candidates 8 \
  --max-tools-per-turn 8 --enable-locator --locator-max-steps 4 \
  --emit-advisories --config /tmp/yasa_c7_live_claude_acp.yaml \
  --output eval_runs/c7_live_claude_acp
```
*(说明：Change 7 实测时目标仓位于 `fix/guard-session-id-in-find-transcript` 分支，恰好同时验证了上游补丁后的误报洗清能力。)*

| 指标 | Change 6 实测（`run_id=700fa652451145a2`） | Change 7 实测（`run_id=93e95dac35144c47`） |
| --- | ---: | ---: |
| 默认 `critic_max_steps` | `5` | **`8`** |
| 候选数 / 耗时 | `12` / `33m26s` | `8` / **`7m58s`** |
| `HIGH_CONFIDENCE` / 导出草稿数 | `0` / `0` | **`1`** / **`1`**（`3a183651f5662ee2.md`） |
| `FALSE_POSITIVE` / `NEEDS_REVIEW_UNVERIFIED` | `6` / `6` | **`6`** / **`1`** |
| 字面 `"placeholder"` 占位结论数 | **3 条**（含 2 条误判 `PASSED`） | **`0 条`** |
| `Exceeded critic_max_steps` 超步中止数 | **2 条** | **`0 条`** |
| `LLM_ERROR` / `BUDGET_SKIPPED` / 孤儿进程 | `0` / `0` / `ZERO_ORPHAN_YASA` | **`0` / `0` / `ZERO_ORPHAN_YASA`** |
| 真实用量（`usage_status`） | `430,980` (`mixed`)，`79` calls | `510,653` (`actual`：`fast=48,939` + `strong=461,714`)，`71` calls |

### 逐项改进实证

1. **`gateway-models.ts:247`（`fetch`，CWE-918 SSRF）从 `"placeholder"` 崩溃升级为完整 6/6 验真通过的高置信报告**：
   - Change 6 在 5 步尾步强制提交时吐出 `"placeholder"` 且 `evidence=[]`；
   - Change 7 经 13 步跨文件取证完整追出 `providers/set` `_meta.gateway.baseUrl`（`providers.ts:463-467`）→ `isValidBaseUrl`（`providers.ts:421-431`，仅校验绝对 http/https 未拒私网/环回）→ `listGatewayModels`（`gateway-models.ts:87-90`）→ `fetch(url)`（`gateway-models.ts:242-247`），6/6 源码引用全部通过 0-Token 硬验真（`verification_status=PASSED`，`hallucination_rejected=False`），成功导出脱敏防御性披露草稿 `eval_runs/c7_live_claude_acp/advisories/3a183651f5662ee2.md`（注：仍属本地 stdio 信任边界下的纵深防御加固项，需人工结合部署模型评估）。
2. **`session-rewind.ts:419`（`fs.promises.writeFile`）排位跃升至 `#2` 并完成深度洗清**：
   - Change 6 排在第 12 位且尾步吐出 `"placeholder"`；Change 7 按写路径 Tier 1 + 高攻击面将其提至 `#2`，14 步跨文件追至 `session-rewind.ts:407` 与 `paths.ts:14-20` 的 `isSessionId` 守卫，精准证伪为 `FALSE_POSITIVE`（`0.92`，`PASSED`）。
3. **此前 5 步超步中止的全部样本在 8 步下平稳收敛**：
   - `session-env.ts:78`（含 1 次 `locate_code_context`）与 `session-index/live-registry.ts:168` 在 Change 6 均触发 `Exceeded critic_max_steps (5)`，Change 7 均在 12–14 步工具取证内完整收敛并精准判定 `FALSE_POSITIVE`（`PASSED`），其中 `session-env.ts:78` 自主追出 `serve.ts:28-46` 与 `index.ts:87` 的本地 stdio 信任边界。
4. **`transcript-scan.ts:646, 670` 顺利追至 `findTranscript` 实现**：
   - 此前 5 步耗尽未能读取的 `resumed-session.ts` `findTranscript` 在 8 步下完整展开；`transcript-scan.ts:670` 精准证伪为 `FALSE_POSITIVE`（`0.88`，`PASSED`），`transcript-scan.ts:646` 因一处跨行引文超 ±2 行容差被 0-Token 硬验真器正常拦截为 `NEEDS_REVIEW_UNVERIFIED`（无漏放幻觉）。
