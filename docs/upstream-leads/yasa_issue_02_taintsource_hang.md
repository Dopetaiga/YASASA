# YASA Upstream Bug Report Draft #2: `taint_flow_python_input` Hangs When Custom `sources.TaintSource` Targets Library Function Parameters

> **Status**: Redacted local draft for human review before manual submission to `antgroup/YASA-Engine`.

## Summary

In `yasa 0.2.30-inner-dev` (`PythonAnalyzer` / `taint_flow_python_input`), adding custom `entrypoints` with an empty `sources.TaintSource` list runs cleanly on a 5-module non-web subset of `dulwich` (`2,551 LOC`, `77` entrypoints, `100` matched sinks): `/dulwich/bundle_uri.fetch_bundle_uri` completes in `166ms`, and the entire scan finishes in **`9s540ms`** YASA engine total time (`Execution completed, cost: 9,685ms`; wrapper `stage_timings_ms`: `INIT: 164ms` + `SCAN: 10,262ms` = **`10,426ms` / `10.4s`**).

However, once a matching parameter-level `sources.TaintSource` (`path` + `scopeFile` + `scopeFunc`) is added for `fetch_bundle_uri` (`"path": "uri"`), `symbolInterpret` hangs immediately at entrypoint `5/77` (full rule set, `~118.2s` before 120s kill) and `5/63` (minimal reduced rule set, GNU `timeout 20` exit code **`124`**, both with and without `YASA_EP_MEM_LIMIT_DELTA_MB=512`). A 5-line synthetic `repro_min.py` with the same `TaintSource` and `urllib3.PoolManager.request` sink completes in **`1.2–1.4s` (`exit=0`, `Findings: 2`)**, proving this hang is specific to `dulwich`'s call graph / code rather than a universal `TaintSource` failure.

## Environment

- **YASA Version**: `0.2.30-inner-dev (build 20260717, commit 68ee3cea)`
- **Checker / Analyzer**: `PythonAnalyzer`, `taint_flow_python_input` (`/snapshot/yasa2/dist/checker/taint/python/python-default-taint-checker.js`)
- **Heap Size Reported by YASA**: `11312 MB`
- **OS**: Linux / WSL2 (Ubuntu 24.04 x86_64)
- **Memory Parameter**: `YASA_EP_MEM_LIMIT_DELTA_MB=512`
- **Timeout**: `120s` external timeout
- **Target Repo**: `https://github.com/jelmer/dulwich` at commit **`4b0d4308e9af30b10566768080b08ec366a19e1c`**

## Target Modules (5-File Repro Set)

Verified from the baseline run (`files_scanned: 5`, `2,551 LOC`, entrypoints `73/77`–`77/77`) and confirmed identical across the baseline and triggering runs via identical `repo_fingerprint`:

1. `dulwich/bundle_uri.py`
2. `dulwich/filters.py`
3. `dulwich/hooks.py`
4. `dulwich/lfs_server.py`
5. `dulwich/merge_drivers.py`

## Evidence Table (Baseline vs. Triggering Run)

Baseline timings come from the completed 5-module custom-entrypoint run with `sources.TaintSource: []` (`77` entrypoints, `100` matched sinks; custom-modeled entrypoints occupied slots `5–19/77`, with auto-discovered duplicates later in the list). Triggering timings come from the timed-out run with `TaintSource` targeting `uri` in `fetch_bundle_uri` (where only `fetch_bundle_uri` was captured in retained run artifacts):

| Entrypoint | Baseline (`TaintSource: []`) | With Matching `TaintSource` | Notes |
|---|---|---|---|
| `/dulwich/bundle_uri.fetch_bundle_uri` | `166ms` (`77`-ep full rule) / **`8s522ms` total** (`63`-ep minimal rule, `exit=0`) | **HANG** — `~118.2s` at `5/77` (full rule, 120s kill); **`exit=124`** at `5/63` (minimal rule, GNU `timeout 20`, with **and** without `YASA_EP_MEM_LIMIT_DELTA_MB=512`) | Verified directly against `dulwich@4b0d4308e9af30b10566768080b08ec366a19e1c` |
| Synthetic `repro_min.py::fetch_bundle_uri` | N/A | **No hang** — `1s417ms` (`mem=512`) / `1s184ms` (no mem env), `exit=0`, `Findings: 2` | Confirms call-graph / code-structure sensitivity |

## Minimal Rule Config Comparison

> **Verified**: The minimal reduced JSON rule config below **directly reproduces the hang** on `dulwich@4b0d4308e9af30b10566768080b08ec366a19e1c` (`63` entrypoints: baseline finishes in `8s522ms` with `exit=0`; adding `TaintSource` for `uri` hangs on `5/63 /dulwich/bundle_uri.fetch_bundle_uri` with GNU `timeout 20` `exit=124`, both with and without `YASA_EP_MEM_LIMIT_DELTA_MB=512`).

### Baseline Rule (`sources.TaintSource: []`)

```json
[
  {
    "checkerIds": ["taint_flow_python_input"],
    "entrypoints": [
      {
        "filePath": "/dulwich/bundle_uri.py",
        "functionName": "fetch_bundle_uri",
        "attribute": "NetworkProtocol",
        "type": "functionCall"
      }
    ],
    "sources": { "TaintSource": [] },
    "sinks": {
      "FuncCallTaintSink": [
        { "fsig": "urllib3.PoolManager.request", "args": [1], "attribute": "CWE-918:SSRF" }
      ]
    }
  }
]
```

### Triggering Rule (Add Parameter `TaintSource` for `uri`)

```json
    "sources": {
      "TaintSource": [
        {
          "path": "uri",
          "scopeFile": "/dulwich/bundle_uri.py",
          "scopeFunc": "fetch_bundle_uri"
        }
      ]
    }
```

## Minimal Reproduction Command (`dulwich` 5-Module Set)

```bash
cd /tmp/repro_cwd
YASA_EP_MEM_LIMIT_DELTA_MB=512 timeout 120 \
  /path/to/yasa \
  --sourcePath /tmp/repro_dulwich_5mod \
  --language python \
  --checkerIds taint_flow_python_input \
  --uastSDKPath /path/to/deps/uast4py \
  --ruleConfigFile /tmp/repro_taintsource_rule.json \
  --report /tmp/repro_out
echo "exit_code=$?"
```

- Expected exit code when killed by GNU `timeout 120`: **`124`** (a Python `subprocess` runner sending `SIGTERM` reports **`-15`**).

## Observed Behavior (Redacted Log Excerpts)

- **Baseline (without `TaintSource` — `sources_count: 0`, `sinks_count: 100`, `entrypoints_count: 77`, exit code `0`)**:
  ```text
  [YASA] Completed preProcess, cost: 1275ms, used: 0MB, growth: 0MB, cur: 58.49MB, rss: 151.16MB
  [YASA][startAnalyze] Completed makeFullCallGraph(BySymbolInterpret), cost: 1090ms, used: 17.93MB, growth: 11.47MB, cur: 71.59MB, rss: 179.53MB
  [YASA] Completed startAnalyze, cost: 1140ms, used: 13.9MB, growth: 11.37MB, cur: 70.09MB, rss: 179.53MB
  [YASA][symbolInterpret] Execute entrypoint (5/77): /dulwich/bundle_uri.fetch_bundle_uri ...
  [YASA][symbolInterpret] Find 0 findings, cost: 166ms, used: 13.8MB, growth: 0.9MB, cur: 71.6MB, rss: 182.9MB
  ...
  [YASA] Completed symbolInterpret, cost: 6863ms, used: 14.3MB, growth: 14.09MB, cur: 84.2MB, rss: 201.18MB
  [YASA] Execution completed, cost: 9685ms, used: 105.78MB, growth: 54.31MB, cur: 85.41MB, rss: 202.78MB
  Files analyzed: 5 | Lines of code: 2,551 | Total time: 9s540ms
  ```
  Wrapper `stage_timings_ms`: `INIT: 164ms`, `SCAN: 10,262ms`, `REPORT: 0ms` (sum: **`10,426ms` ≈ `10.4s`**).

- **Triggering run (with `TaintSource` targeting `uri` in `fetch_bundle_uri`)**:
  ```text
  [YASA] Completed preProcess, cost: 1533ms, used: 0MB, growth: 0MB, cur: 58.51MB, rss: 151.3MB
  [YASA][startAnalyze] Completed makeFullCallGraph(BySymbolInterpret), cost: 1049ms, used: 17.13MB, growth: 11.38MB, cur: 71.6MB, rss: 182.18MB
  [YASA] Completed startAnalyze, cost: 1096ms, used: 13.97MB, growth: 11.43MB, cur: 70.11MB, rss: 182.18MB
  [YASA][symbolInterpret] Execute entrypoint (1/77): /dulwich/lfs_server.do_POST ...
  [YASA][symbolInterpret] Find 0 findings, cost: 110ms, used: 15.4MB, growth: 0.3MB, cur: 70.6MB, rss: 182.5MB
  [YASA][symbolInterpret] Execute entrypoint (2/77): /dulwich/lfs_server.do_PUT ...
  [YASA][symbolInterpret] Find 0 findings, cost: 45ms, used: 13.6MB, growth: 0.0MB, cur: 70.8MB, rss: 182.5MB
  [YASA][symbolInterpret] Execute entrypoint (3/77): /dulwich/lfs_server.do_GET ...
  [YASA][symbolInterpret] Find 0 findings, cost: 29ms, used: 9.5MB, growth: 0.0MB, cur: 70.8MB, rss: 182.7MB
  [YASA][symbolInterpret] Execute entrypoint (4/77): /dulwich/lfs_server.__init__ ...
  [YASA][symbolInterpret] Find 0 findings, cost: 12ms, used: 2.3MB, growth: 0.0MB, cur: 70.7MB, rss: 182.7MB
  [YASA][symbolInterpret] Execute entrypoint (5/77): /dulwich/bundle_uri.fetch_bundle_uri ...
  <hangs ~118.2s until 120s timeout; wrapper SCAN stage elapsed 121,009ms (INIT: 116ms)>
  <Python subprocess exit code: -15 (SIGTERM); GNU `timeout 120` exit code: 124>
  ```

## Synthetic Minimal Reproducer (To Isolate Call-Graph Dependency)

Save the snippet below as `/tmp/repro_min/repro_min.py` and run YASA with the same rule structure pointing `filePath`/`scopeFile` to `/repro_min.py` and `functionName`/`scopeFunc` to `fetch_bundle_uri`:

```python
import urllib3

_http = urllib3.PoolManager()


def fetch_bundle_uri(uri: str) -> bytes:
    """Minimal synthetic reproducer for custom TaintSource hang."""
    resp = _http.request("GET", uri)
    return resp.data
```

- **Verified synthetic repro result (`dulwich`-free control)**: Does **NOT** hang — completes cleanly with `exit=0`, `Findings: 2`, in **`1s417ms`** (`YASA_EP_MEM_LIMIT_DELTA_MB=512`) and **`1s184ms`** (without `YASA_EP_MEM_LIMIT_DELTA_MB`). This indicates the hang requires `dulwich`'s call graph / code structure rather than occurring on every `TaintSource`.

### Verified Reduced-Rule 5-Module Output (`timeout 20`)

- **Baseline (`TaintSource: []`)**: `exit=0`, `63/63` entrypoints completed, `Total time: 8s522ms`, `Findings: 0`.
- **With `TaintSource` on `uri` (`YASA_EP_MEM_LIMIT_DELTA_MB=512`)**: hangs at `5/63: /dulwich/bundle_uri.fetch_bundle_uri` → GNU `timeout 20` `exit=124`.
- **With `TaintSource` on `uri` (no `YASA_EP_MEM_LIMIT_DELTA_MB`)**: hangs at `5/63: /dulwich/bundle_uri.fetch_bundle_uri` → GNU `timeout 20` `exit=124`.

## Expected Behavior

Tainting a function parameter via `sources.TaintSource` on a custom Python library entrypoint should propagate taint through `fetch_bundle_uri` (reaching `urllib3.PoolManager.request`) within bounded symbolic-execution time, or enforce a per-entrypoint analysis budget rather than hanging indefinitely.

---

## Pre-Submission Human Checklist *(remove before posting publicly)*

- [x] `dulwich` commit SHA pinned: `4b0d4308e9af30b10566768080b08ec366a19e1c`.
- [x] Minimal reduced `fetch_bundle_uri` rule JSON verified to reproduce the hang (`exit=124` at `5/63`).
- [x] Unverified sibling claims removed (report focuses strictly on the reproduced `fetch_bundle_uri` hang).
- [x] Synthetic `repro_min.py` control run verified (`exit=0`, `1.2–1.4s`, `Findings: 2`).
- [x] Verified reproduction both with and without `YASA_EP_MEM_LIMIT_DELTA_MB=512`.
- [x] Confirmed GNU `timeout` exit code **`124`**.
- [ ] Check whether a newer `antgroup/YASA-Engine` release exists beyond `0.2.30-inner-dev (build 20260717, commit 68ee3cea)` and search existing GitHub Issues for duplicates.
- [ ] Remove this checklist section and confirm no private paths, usernames, or tokens remain before posting.
