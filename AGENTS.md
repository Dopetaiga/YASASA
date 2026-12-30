# AGENTS.md — `yasasa` Project Consensus

`yasasa` is a defensive static code security auditing CLI built on Ant Group's `YASA-Engine`.
This file is the **single source of truth** for repository-wide rules, invariants, and engineering gotchas across all collaborating agents (Codex, Gemini, Claude, humans).
`CLAUDE.md` and `GEMINI.md` intentionally point here — update **this** file rather than duplicating rules elsewhere.

## 1. Scope & Safety Boundaries

- **Defensive static analysis only**: source-anchored evidence chains, falsification/triage, 2-minute human verification checklists, and defensive remediation.
- **Strictly out of scope**: exploit or payload generation, live target attacks, dynamic execution of target repos, modifying target repos, and Level 3 self-modifying core code.
- **Architecture**: Immutable Core + Versioned / Ephemeral Artifacts (`artifacts/rules/`, `artifacts/playbooks/`, run-scoped `rule_overlay.json`, `runtime_diagnostics.json`).
- **Release default**: `--audit-profile default` stays the release default; experimental agent capabilities remain opt-in until measured against locked positive controls.
- **Git / PR hygiene**: Never auto-merge PRs or auto-submit issues/PRs/advisories/emails to external repositories without explicit user approval. Never commit `eval_runs/`, `logs/`, `docs/strategy/`, `docs/records/`, `.agents/`, `.zcode/`, `.env*`, `config.yaml`, `*.db`, `*.pem`, `*.key`, or `feedback.json`.

## 2. Non-Negotiable Contracts & Invariants

1. **Frozen schemas (6 files, byte-identical SHA-256 locked)**: Never modify files under `artifacts/schemas/` (`AuditReport 1.0/1.1/1.2`, `EvalReport 1.0/1.1`, `EvolutionRunReport 1.0`). Put new diagnostics or agent state in optional, independently versioned sidecars (e.g., `runtime_diagnostics.json`, `caseboard.json`, `review_queue.md`).
2. **Immutable base rule packs**: Never mutate `artifacts/rules/python_mvp_cwe.json` or `artifacts/rules/js_ts_mvp_cwe.json` at runtime. Per-repo additions go strictly through validated ephemeral `rule_overlay_v1` (merged into temp dir, never into `artifacts/rules/`).
3. **Sandbox & Fail-Closed redaction**:
   - Read target code exclusively via `StagingFileSandbox` (`dir_fd + O_NOFOLLOW`, `262_144` B per-file cap, symlink-origin exclusion).
   - `RedactionError` is a terminating Fail-Closed error — never swallow it into `LLM_ERROR`, fallback, or cache writes.
   - Maintain same-trust-domain `(scheme, hostname, port)` locks across multi-turn sessions and sub-loops (`FastCodeLocator`); non-loopback outbound source transfer stays blocked unless explicitly authorized.
   - Subprocesses running `yasa` use minimal env-var allowlists (no LLM keys), isolated temp `cwd`, and `PR_SET_PDEATHSIG(SIGKILL)`.
4. **Leaf-module import isolation**: Sidecar/report/overlay schemas (e.g., `src/yasasa/runtime_diagnostics.py`, `src/yasasa/recon/schemas.py`) must remain pure leaf modules (stdlib + `pydantic` + `yasasa.security` only) so `tests/test_report_imports.py` continues to pass.
5. **Policy version bumps on behavior change**: When changing access rules (`ACCESS_POLICY_VERSION`, currently `model_access_v3`) or redaction rules (`REDACTION_POLICY_VERSION`, currently `redaction_v4`), always bump the version constant so stale SQLite `GatewayCache` entries cannot collide or leak old semantics.
6. **Cache & fallback integrity**: Never cache degraded sessions (`LOCATOR_UNAVAILABLE`, endpoint fallback, mixed models, or failed verification). Always re-verify anchors/citations on cache replay.

## 3. Environment & Verification Gates

- **Platform**: Ubuntu 24.04 / Linux / WSL2 native filesystem (no native Windows execution).
- **Python / pytest**: Managed by `uv` (Python 3.12). Use `.venv/bin/pytest` and `.venv/bin/ruff` offline (avoid `uv run` in offline sandboxes where `hatchling` tries to rebuild).
- **OpenSpec CLI**: On hosts where `node` is unavailable, run `/home/dopetaiga/.bun/bin/bun /home/dopetaiga/.bun/bin/openspec ...` (or `openspec` if on `PATH`). Always pass an explicit change name or `--specs` to `openspec validate` to avoid interactive prompts.
- **Required gates before opening/updating code PRs**:
  ```bash
  .venv/bin/ruff check src tests
  .venv/bin/ruff format --check src tests
  .venv/bin/pytest -q --ignore-glob='tests/*_wsl_integration.py'
  .venv/bin/pytest -q tests/test_change6_wsl_integration.py   # when WSL2 YASA binary is present
  pgrep -a yasa                                               # must be empty
  ```
  *(Note: do not use `-m "not integration"` under `--strict-markers`; no `integration` marker is registered.)*
- **OpenSpec gate for spec/change edits**: `openspec validate "<change>" --strict --json` or `openspec validate --specs --strict --json` (`0 errors, 0 warnings`).

## 4. Verified Engineering Gotchas (Read Before Editing)

- **Dual sensitive-filename lists**: `_SENSITIVE_BASENAME_PATTERNS` exists in **both** `src/yasasa/runner/staging.py` and `src/yasasa/recon/manifest.py`. Update both (or extract a shared constant) when modifying access rules.
- **Hidden-path filter blocks `.github/`**: `staging.py` rejects any path component starting with `.` as `hidden_path`. Allowing `.github/workflows/*.{yml,yaml}` requires an explicit narrow exception before the hidden-path check.
- **Strict enum locks on telemetry & traces**:
  - `AuditReport 1.2` `ToolName` (`src/yasasa/models/contracts.py`) and `runtime_diagnostics.json 1.0` `Observation.tool_name` (`src/yasasa/runtime_diagnostics.py`) reject unregistered tool names. Do not emit `record_helper_note`, `propose_hypothesis`, or Stage 0 tools into those fields.
- **Global `BudgetTracker.budget_tripped` is run-fatal**: `src/yasasa/gateway/budget.py` has no built-in per-stage/per-hypothesis sub-cap. Never flip `budget_tripped` for a single hypothesis cap; track sub-caps with a scoped wrapper / `settlement_listener`.
- **Mixed YAML env-var splitting**: Adding any strict int/bool/string setting in `src/yasasa/config.py` requires updating `_STRICT_INT_KEYS` / `_STRICT_BOOL_KEYS` (and keeping `doctor --config` consistent).
- **Redaction regex interaction**: When extending `src/yasasa/security/redaction.py`, exact key-name exemptions must never bypass `extra_secrets` or `_KNOWN_TOKEN_PREFIX` (`sk-`, `ghp_`, `AIza`, `AKIA`). Also note `DEFAULT_EXCLUDED_DIRS` intentionally does **not** exclude `scripts/`, `bin/`, or `cli/`.
- **Cache key extensions**: Use `extra_cache_parts` in `BoundedCriticAgent` (`src/yasasa/pipeline/agent_critic.py`) so default-mode cache keys stay byte-identical.
- **Current `YASA v0.3.3` multi-language status** (default dir `~/.yasa-agent/tools/linux-x86-64/yasa/`):
  - `python`, `javascript`, `java` (Spring) work (always pass explicit `--checkerIds`);
  - `golang` (Gin) requires `--uastSDKPath` pointing to the `deps/uast4go` **binary** (not directory) and works best with `taint_flow_gin_input` only;
  - `php` currently crashes with a WASM `CompileError` (exit 20).

## 5. Current Key Identifiers & Authoritative Docs

- **Versions**: `loop_v3` · `tools_v4` · `verifier_v2` · `model_access_v3` · `redaction_v4` · `rule_overlay_v1` · `agent_investigator_v2` · `hypothesis_cache_v1` · `runtime_diagnostics.json 1.0`.
- **Frozen compatibility names**: Keep historical enum names (`yasa_agent_round_0`, `yasa_agent_round_n`, `yasa_agent_locator`) and default tool dir `~/.yasa-agent/tools/linux-x86-64/yasa/`.
- **Authoritative docs**:
  - Architecture overview: [`docs/architecture.md`](docs/architecture.md)
  - Behavioral contracts: [`openspec/specs/`](openspec/specs/)
  - OpenSpec workflow context: [`openspec/config.yaml`](openspec/config.yaml)
  - Change 10 Agent RFC (v1.1 + source-verified notes): [`docs/rfcs/change10-agent-architecture-rfc-v1.1.md`](docs/rfcs/change10-agent-architecture-rfc-v1.1.md)
  - CLI & testing guide: [`README.md`](README.md)
