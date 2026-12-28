# YASA Upstream Bug Report Draft #1: `PythonAnalyzer` Hang on `dulwich/aiohttp/server.py::get_text_file`

> **Status**: Redacted local draft for human review before manual submission to `antgroup/YASA-Engine`.

## Summary

Running `yasa 0.2.30-inner-dev` (`PythonAnalyzer` / `taint_flow_python_input`) against a 9-module subset of `dulwich` causes `symbolInterpret` to hang until killed by an external 120s timeout on a single entrypoint: `/dulwich/aiohttp/server.get_text_file` (entrypoint `153/167`).

- All 152 preceding entrypoints complete before entrypoint `153/167` hangs (wrapper `SCAN` stage elapsed `120,720ms` before timeout kill; `~105–113s` spent in `get_text_file` after `1,486ms` `preProcess`, `2,168ms` `startAnalyze`, and the 152 earlier entrypoints — exact sum of entrypoints 1–152 is not fully present because the saved log excerpt is truncated between entrypoints 33 and 110).
- Excluding `dulwich/aiohttp/` (leaving 8 modules, `6,708 LOC`, `159` entrypoints, `24` marked sources, `201` matched sinks) allows the scan to complete cleanly in **`15s523ms`** YASA engine total time (`Execution completed, cost: 15,732ms`; wrapper `stage_timings_ms`: `INIT: 196ms` + `SCAN: 16,529ms` = **`16,725ms` / `16.7s`**).
- In separate isolated-shard runs where only `aiohttp/` was staged (`8` entrypoints total), `/aiohttp/server.get_loose_object` (entrypoint `1/8`) completed in `75ms`–`123ms` while `/aiohttp/server.get_text_file` (entrypoint `2/8`) still hung until the `12s` and `20s` shard timeouts.

## Environment

- **YASA Version**: `0.2.30-inner-dev (build 20260717, commit 68ee3cea)`
- **Checker / Analyzer**: `PythonAnalyzer`, `taint_flow_python_input` (`/snapshot/yasa2/dist/checker/taint/python/python-default-taint-checker.js`)
- **Heap Size Reported by YASA**: `11312 MB`
- **OS**: Linux / WSL2 (Ubuntu 24.04 x86_64)
- **Memory Parameter**: `YASA_EP_MEM_LIMIT_DELTA_MB=512`
- **Timeout**: `120s` external timeout
- **Target Repo**: `https://github.com/jelmer/dulwich` at commit **`4b0d4308e9af30b10566768080b08ec366a19e1c`**

## Target Modules (9-File Repro Set)

Verified from the 8-module control run (`files_scanned: 8`, entrypoints `152/159`–`159/159`) plus `dulwich/aiohttp/server.py`:

1. `dulwich/aiohttp/server.py` (with `dulwich/aiohttp/__init__.py` — verified minimal 2-file set reproduces the hang in isolation)
2. `dulwich/bundle_uri.py`
3. `dulwich/filters.py`
4. `dulwich/hooks.py`
5. `dulwich/lfs.py`
6. `dulwich/lfs_server.py`
7. `dulwich/merge_drivers.py`
8. `dulwich/server.py`
9. `dulwich/web.py`

*(Control run excludes item 1, leaving items 2–9.)*

## Minimal Reproduction Steps

1. Clone upstream `dulwich` (`https://github.com/jelmer/dulwich`) into `/tmp/repro_dulwich` and check out `4b0d4308e9af30b10566768080b08ec366a19e1c`.
2. Stage the 9 target module paths above into `/tmp/repro_stage` preserving the `dulwich/...` directory layout.
3. Save the rule config below to `/tmp/repro_rules.json` (verbatim copy of the `python_mvp_cwe.json` rules used during the probe).
4. Run YASA from an isolated working directory `/tmp/repro_cwd`:

```bash
cd /tmp/repro_cwd
YASA_EP_MEM_LIMIT_DELTA_MB=512 timeout 120 \
  /path/to/yasa \
  --sourcePath /tmp/repro_stage \
  --language python \
  --checkerIds taint_flow_python_input \
  --uastSDKPath /path/to/deps/uast4py \
  --ruleConfigFile /tmp/repro_rules.json \
  --report /tmp/repro_out
echo "exit_code=$?"
```

- Expected exit code when killed by GNU `timeout 120`: **`124`** (a Python `subprocess` runner sending `SIGTERM` reports **`-15`**).

### Rule Config (`python_mvp_cwe.json`)

<details>
<summary>Expand exact JSON rule config (148 lines)</summary>

```json
[
  {
    "checkerIds": [
      "taint_flow_python_input"
    ],
    "entrypoints": [],
    "sources": {
      "TaintSource": []
    },
    "sinks": {
      "FuncCallTaintSink": [
        {
          "fsig": "os.system",
          "args": [0],
          "attribute": "CWE-78:CommandInjection"
        },
        {
          "fsig": "os.popen",
          "args": [0],
          "attribute": "CWE-78:CommandInjection"
        },
        {
          "fsig": "subprocess.run",
          "args": [0],
          "attribute": "CWE-78:CommandInjection"
        },
        {
          "fsig": "subprocess.Popen",
          "args": [0],
          "attribute": "CWE-78:CommandInjection"
        },
        {
          "fsig": "subprocess.call",
          "args": [0],
          "attribute": "CWE-78:CommandInjection"
        },
        {
          "fsig": "subprocess.check_call",
          "args": [0],
          "attribute": "CWE-78:CommandInjection"
        },
        {
          "fsig": "subprocess.check_output",
          "args": [0],
          "attribute": "CWE-78:CommandInjection"
        },
        {
          "fsig": "open",
          "args": [0],
          "attribute": "CWE-22:PathTraversal"
        },
        {
          "fsig": "io.open",
          "args": [0],
          "attribute": "CWE-22:PathTraversal"
        },
        {
          "fsig": "pathlib.Path.open",
          "args": ["*"],
          "attribute": "CWE-22:PathTraversal"
        },
        {
          "fsig": "pathlib.Path.read_text",
          "args": ["*"],
          "attribute": "CWE-22:PathTraversal"
        },
        {
          "fsig": "pathlib.Path.read_bytes",
          "args": ["*"],
          "attribute": "CWE-22:PathTraversal"
        },
        {
          "fsig": "urllib.request.urlopen",
          "args": [0],
          "attribute": "CWE-918:SSRF"
        },
        {
          "fsig": "requests.get",
          "args": [0],
          "attribute": "CWE-918:SSRF"
        },
        {
          "fsig": "requests.post",
          "args": [0],
          "attribute": "CWE-918:SSRF"
        },
        {
          "fsig": "requests.request",
          "args": [1],
          "attribute": "CWE-918:SSRF"
        },
        {
          "fsig": "httpx.get",
          "args": [0],
          "attribute": "CWE-918:SSRF"
        },
        {
          "fsig": "httpx.post",
          "args": [0],
          "attribute": "CWE-918:SSRF"
        },
        {
          "fsig": "httpx.request",
          "args": [1],
          "attribute": "CWE-918:SSRF"
        },
        {
          "fsig": "urllib3.PoolManager.request",
          "args": [1],
          "attribute": "CWE-918:SSRF"
        },
        {
          "fsig": "urllib3.request",
          "args": [1],
          "attribute": "CWE-918:SSRF"
        },
        {
          "fsig": "aiohttp.ClientSession.get",
          "args": [0],
          "attribute": "CWE-918:SSRF"
        },
        {
          "fsig": "aiohttp.ClientSession.post",
          "args": [0],
          "attribute": "CWE-918:SSRF"
        },
        {
          "fsig": "aiohttp.ClientSession.request",
          "args": [1],
          "attribute": "CWE-918:SSRF"
        }
      ]
    },
    "sanitizers": {
      "TaintSanitizer": [
        {
          "fsig": "shlex.quote"
        },
        {
          "fsig": "os.path.basename"
        },
        {
          "fsig": "urllib.parse.quote"
        }
      ]
    }
  }
]
```

</details>

## Observed Behavior (Redacted Log Excerpt)

```text
[YASA][preProcess] Completed parseCode, cost: 1152ms, used: 17.92MB, growth: 0MB, cur: 63.43MB, rss: 157.36MB
[YASA][preProcess] Completed preload, cost: 12ms, used: 2.37MB, growth: 0MB, cur: 63.33MB, rss: 158.48MB
[YASA][preProcess][processModule] call summary: enabled, calls=140, hits=24, hitRate=17.14%
[YASA][preProcess] Completed processModule, cost: 268ms, used: 23.9MB, growth: 7.48MB, cur: 70.83MB, rss: 170.35MB
[YASA] Completed preProcess, cost: 1486ms, used: 0MB, growth: 0MB, cur: 70.04MB, rss: 170.35MB
[YASA][startAnalyze] Completed makeFullCallGraph(BySymbolInterpret), cost: 2059ms, used: 34.77MB, growth: 25.47MB, cur: 99.18MB, rss: 215.55MB
[YASA] Completed startAnalyze, cost: 2168ms, used: 30.14MB, growth: 25.9MB, cur: 96.19MB, rss: 215.55MB
...
[YASA][symbolInterpret] Execute entrypoint (152/167): /dulwich/aiohttp/server.get_loose_object ...
[YASA][symbolInterpret] Find 0 findings, cost: 77ms, used: 10.7MB, growth: 3.5MB, cur: 117.5MB, rss: 237.6MB
[YASA][symbolInterpret] Execute entrypoint (153/167): /dulwich/aiohttp/server.get_text_file ...
<hangs until 120s timeout; wrapper SCAN stage elapsed 120,720ms (INIT: 224ms)>
<Python subprocess exit code: -15 (SIGTERM); GNU `timeout 120` exit code: 124>
```

### Minimal 2-File Repro Verification (`dulwich/aiohttp/__init__.py` + `server.py`)

Verified locally against `dulwich@4b0d4308e9af30b10566768080b08ec366a19e1c` with GNU `timeout 20` and `python_mvp_cwe.json`:

- **With `YASA_EP_MEM_LIMIT_DELTA_MB=512`**: `1/8 /dulwich/aiohttp/server.get_loose_object` completed in `143ms`; hung on `2/8 /dulwich/aiohttp/server.get_text_file` → GNU `timeout` exit code **`124`**.
- **Without `YASA_EP_MEM_LIMIT_DELTA_MB`**: `1/8 /dulwich/aiohttp/server.get_loose_object` completed in `86ms`; hung on `2/8 /dulwich/aiohttp/server.get_text_file` → GNU `timeout` exit code **`124`**.

This confirms the hang is independent of `YASA_EP_MEM_LIMIT_DELTA_MB` and does not require the other 8 `dulwich` modules.

### Corroborating Isolated-Shard Observation (`dulwich/aiohttp/` Only)

In a separate sharded run (`timeout_seconds: 20`, `YASA_EP_MEM_LIMIT_DELTA_MB=512`), staging only `dulwich/aiohttp/` produced `8` entrypoints and reproduced the same hang on entrypoint `2/8`:

```text
[YASA] Completed preProcess, cost: 1067ms, used: 0MB, growth: 0MB, cur: 56.16MB, rss: 151.22MB
[YASA][startAnalyze] Completed makeFullCallGraph(BySymbolInterpret), cost: 178ms, used: 13.85MB, growth: 1.08MB, cur: 58.05MB, rss: 157.22MB
[YASA] Completed startAnalyze, cost: 197ms, used: 2.18MB, growth: 1.4MB, cur: 57.57MB, rss: 157.22MB
[YASA][symbolInterpret] Execute entrypoint (1/8): /aiohttp/server.get_loose_object ...
[YASA][symbolInterpret] Find 0 findings, cost: 75ms, used: 9.9MB, growth: 2.1MB, cur: 60.1MB, rss: 160.6MB
[YASA][symbolInterpret] Execute entrypoint (2/8): /aiohttp/server.get_text_file ...
<TIMED_OUT after 20s shard timeout; also reproduced with 12s timeout (get_loose_object: 123ms)>
```

## Control Experiment (Without `dulwich/aiohttp/`)

Removing `dulwich/aiohttp/` from `/tmp/repro_stage` (leaving the 8 modules listed above) completes cleanly with exit code `0`:

```text
[YASA] Execution completed, cost: 15732ms, used: 137.61MB, growth: 81.99MB, cur: 112.96MB, rss: 275.3MB

Files analyzed    : 8
Lines of code     : 6,708
Total time        : 15s523ms
Sources marked    : 24
Sinks matched     : 201
Valid entrypoints : 159
Findings          : 0

preProcess cost: 1s683ms (10.7%)
  parseCode cost: 1s369ms (81.3%)
  preload cost: 0s15ms (0.9%)
  processModule cost: 0s235ms (14.0%)
startAnalyze cost: 2s40ms (13.0%)
  makeFullCallGraph(BySymbolInterpret) cost: 1s949ms (95.5%)
symbolInterpret cost: 11s476ms (72.9%)
other cost: 0s533ms (3.4%)
```

Wrapper `stage_timings_ms` for the same control run: `INIT: 196ms`, `SCAN: 16,529ms`, `REPORT: 0ms` (sum: **`16,725ms` ≈ `16.7s`**; vs. YASA engine internal `Total time: 15s523ms` and `Execution completed, cost: 15,732ms`).

## Expected Behavior

`symbolInterpret` on `/dulwich/aiohttp/server.get_text_file` should either finish within bounded symbolic-execution step/time budgets or abort that single entrypoint gracefully and continue analyzing the remaining entrypoints (`154/167`–`167/167`).

---

## Pre-Submission Human Checklist *(remove before posting publicly)*

- [x] `dulwich` commit SHA pinned: `4b0d4308e9af30b10566768080b08ec366a19e1c`.
- [x] Verified `dulwich/aiohttp/` contains `__init__.py` and `server.py`, and that this 2-file minimal set reproduces the hang directly.
- [x] Verified reproduction both with and without `YASA_EP_MEM_LIMIT_DELTA_MB=512`.
- [x] Confirmed GNU `timeout` exit code **`124`**.
- [ ] Check whether a newer `antgroup/YASA-Engine` release exists beyond `0.2.30-inner-dev (build 20260717, commit 68ee3cea)` and search existing GitHub Issues for duplicates.
- [ ] Remove this checklist section and confirm no private paths, usernames, or tokens remain before posting.
