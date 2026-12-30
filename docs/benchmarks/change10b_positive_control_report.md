# Change 10b 阳性对照盲测对照报告（Task 7.3）

- **日期**：2026-12-30（Linux / WSL2 Ubuntu 24.04）
- **基线与修复**：修复前 `main @ e9f063d`（PR #14）vs 修复后 `961bad4`（PR #16，已合入 `main @ 851e09f`）
- **模型端点**：标准 OpenAI-Compatible 本地环回网关（`agentrouter/deepseek-v4.1-flash`，`max_output_tokens=8192`，`max_llm_calls=150`，`max_total_tokens=1_500_000`，`enable_fast_locator=true`）
- **测试边界**：纯防御性静态盲测（不向 CLI/Prompt 传入 CVE 编号、公告描述、补丁 diff 或目标函数名；不含任何 exploit/payload；目标仓独立浅克隆于临时目录，零修改、零动态执行）。

## 一、锁定靶标清单

| Slug | 仓库 | 语言 / 子目录 | `pre-patch` SHA (`fix^`) | 公开公告与 CWE | 预期锚点 |
| --- | --- | --- | --- | --- | --- |
| `starlette` | `encode/starlette` | python / `starlette/`（34 文件） | `24c1fac62a80bb153c6548145334fc643991e35a` | CVE-2023-29159 / GHSA-v5gw-mw7f-84px（CWE-22） | `starlette/staticfiles.py:172`（`os.path.commonprefix`） |
| `gitpython` | `gitpython-developers/GitPython` | python / `git/`（37 文件，分片） | `787359d80d80225095567340aa5e7ec01847fa9a` | CVE-2022-24439（CWE-78 / CWE-88） | `git/repo/base.py:1218,1250`（`Repo.clone` / `Repo.clone_from`） |
| `simple_git` | `steveukx/git-js` | typescript / `simple-git/src/`（90 文件，分片） | `9bf9baa54b9389e797992d717afdfc05dceaa524` | CVE-2022-24066 / GHSA-28xr-mwxg-3qc8（CWE-78 / CWE-88） | `simple-git/src/lib/tasks/clone.ts:23-33`（`cloneTask`） |

## 二、修复前 (`e9f063d`) vs 修复后 (`961bad4`) 结果对照

| 指标 | `starlette` 前 | `starlette` 后 | `gitpython` 前 | `gitpython` 后 | `simple_git` 前 | `simple_git` 后 |
| --- | --- | --- | --- | --- | --- | --- |
| Run ID | `63647134a8b94d84` | `a4cc6be010314de0` | `afab30a0a61c4624` | `bc7926bbcb564854` | `99602f1bc8164011` | `1f2eebade72a494b` |
| 阳性对照命中 | `HIT_CONFIRMED` | **`HIT_CONFIRMED`** | `MISS` | **`HIT_NEEDS_REVIEW`**（间接） | `MISS`（误判 `DISPROVED`） | **`HIT_NEEDS_REVIEW`**（直击） |
| 假设数 / Origins | `4`（`sr:2, map:2`） | `2`（`sr:1, map:1`） | `5`（`map:5`） | `5`（**`sr:4, map:1`**） | `5`（`sr:1, map:4`） | `4`（`sr:1, map:3`） |
| `early_stopped` / `pivots` | `True` / `0` | **`False`** / `0` | `True` / `0` | **`False`** / `0` | `True` / `0` | **`False`** / `0` |
| 有效可核对线索（`PASSED`，非 FP） | `1` | **`1`** | `0` | **`1`** | `0` | **`1`** |
| Leads / 100k Tokens | `0.277` | **`0.379`** | `0.000` | **`0.175`** | `0.000` | **`0.274`** |
| 耗时 (ms) / 调用 / 总 Token | `334,615` / `43` / `361,633` | `303,106` / `27` / **`263,700`** | `368,488` / `35` / `300,673` | `499,614` / `62` / `570,215` | `213,482` / `39` / `291,952` | `547,243` / `49` / `364,397` |
| 符号工具调用（空命中率） | `4`（`0.0%`） | `1`（`0.0%`） | `3`（`0.0%`） | `5`（`0.0%`） | `1`（`0.0%`） | `2`（`0.0%`） |

### 汇总与诚实说明

- **总体阳性对照命中率**：**`1/3 (33.3%)` → `3/3 (100.0%)`**；即便严格排除 `gitpython` 的间接路径也达 **`2/3 (66.7%)`**，超过 `>= 50%` 目标门禁。
- **有效可核对线索 / 100k Tokens**：**`1 → 3`**；总体密度 **`0.105 → 0.250`（+138%）**。
- **契约与安全校验**：全部 6 轮运行均通过 `AuditReport 1.2`、`CaseboardReport`（`caseboard_v1`）、`RuntimeDiagnostics 1.0` 严格校验，且 `caseboard.json` 与 `review_queue.md` 均满足 `contains_unredacted_credential() == False`，`pgrep -a yasa` 为空。
- **已知局限**：
  - `gitpython` 复测通过 `submodule/base.py:390 → git/repo/base.py:1170-1174` 报出 URL 协议白名单缺失/remote-helper 风险，未直接覆盖 `Repo.clone`/`clone_from:1218,1250` 或 `multi_options`（且该轮 `RuleOverlay` 命中 `MAX_STEPS_EXCEEDED`）。
  - 3 轮复测 `pivots` 仍为 `0`。
  - 样本量仍小（3 仓），**`--audit-profile default` 继续保持发布默认**。
  - Python 与 TS 符号工具空命中率均为 **`0.0%`**，YASA v0.3.3 在 3 仓均零超时零解析失败；因此 `tree-sitter`、`run_yasa_targeted`、`tsconfig.json paths` 暂不作为近期最高优先级。
