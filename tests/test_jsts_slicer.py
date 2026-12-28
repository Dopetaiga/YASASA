"""Tests for JS/TS lexical block slicer, fallback mode, and JS/TS readonly code tools."""

from __future__ import annotations

import json
from pathlib import Path

from yasa_agent.languages import JAVASCRIPT_PROFILE
from yasa_agent.models import NormalizedFinding, TraceHop
from yasa_agent.runner.staging import create_staging_view
from yasa_agent.slicer import AstContextSlicer
from yasa_agent.tools import StagingFileSandbox, ToolDispatcher


def _seed_ts_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "ts_app"
    (repo / "src").mkdir(parents=True)
    (repo / ".env").write_text("SECRET_TOKEN=NeverReadTsEnv123\n", encoding="utf-8")
    (repo / "src" / "secrets.ts").write_text("export const K = 'NeverReadSecretTs';\n")
    (repo / "src" / "execHelper.ts").write_text(
        "\n".join(
            [
                "import { exec } from 'child_process';",
                "",
                "export const ALLOWED_CMDS = new Set(['status', 'health']);",
                "",
                "export function runShell(cmd: string): unknown {",
                "  const banner = `template { brace } ${cmd}`; // comment { ignored }",
                "  return exec('echo ' + cmd);",
                "}",
                "",
                "export function unrelatedHelper(): number {",
                "  return 42;",
                "}",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    (repo / "src" / "route.ts").write_text(
        "\n".join(
            [
                "import express from 'express';",
                "import { runShell } from './execHelper.js';",
                "",
                "export async function handlePing(req: any, res: any) {",
                "  const host = req.query.host;",
                "  if (host) {",
                "    return res.send(runShell(host));",
                "  }",
                "}",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    (repo / "src" / "broken.ts").write_text(
        "export function oops(x: string) {\n  if (x) {\n    return x;\n",
        encoding="utf-8",
    )
    return repo


def test_jsts_slicer_extracts_cross_file_blocks_and_handles_unbalanced_fallback(
    tmp_path: Path,
) -> None:
    repo = _seed_ts_repo(tmp_path)
    with create_staging_view(
        repo, allowed_extensions=JAVASCRIPT_PROFILE.source_extensions
    ) as staging:
        assert "src/route.ts" in staging.model_accessible_files
        assert "src/execHelper.ts" in staging.model_accessible_files
        assert ".env" not in staging.model_accessible_files
        assert "src/secrets.ts" not in staging.model_accessible_files

        finding = NormalizedFinding(
            finding_id="1122334455667788",
            checker_id="taint_flow_js_input",
            rule_name="exec",
            sink_rule="exec",
            cwe_tag="CWE-78:CommandInjection",
            entrypoint_file="src/route.ts",
            entrypoint_func="handlePing",
            entrypoint_attr="HTTP",
            sink_file="src/execHelper.ts",
            sink_line=7,
            hops=[
                TraceHop(
                    file_path="src/route.ts",
                    start_line=5,
                    end_line=5,
                    snippet="const host = req.query.host;",
                    role="SOURCE",
                ),
                TraceHop(
                    file_path="src/execHelper.ts",
                    start_line=7,
                    end_line=7,
                    snippet="return exec('echo ' + cmd);",
                    role="SINK",
                ),
            ],
        )
        slicer = AstContextSlicer(max_chars=12_000, max_func_lines=120)
        sliced = slicer.slice_finding(
            finding,
            root_dir=staging.staging_dir,
            allowed_files=set(staging.model_accessible_files),
        )
        joined = "\n".join(sliced.snippet_blocks)
        assert sliced.fallback_mode == "ast"
        assert "handlePing" in joined
        assert "runShell" in joined
        assert "unrelatedHelper" not in joined

        # Unbalanced JS/TS file degrades cleanly to line_window
        broken_finding = finding.model_copy(
            update={
                "finding_id": "aabbccddeeff0011",
                "sink_file": "src/broken.ts",
                "sink_line": 3,
                "hops": [
                    TraceHop(
                        file_path="src/broken.ts",
                        start_line=3,
                        end_line=3,
                        snippet="return x;",
                        role="SINK",
                    )
                ],
            }
        )
        broken_slice = slicer.slice_finding(
            broken_finding,
            root_dir=staging.staging_dir,
            allowed_files=set(staging.model_accessible_files),
        )
        assert broken_slice.fallback_mode == "line_window"
        assert "return x;" in "\n".join(broken_slice.snippet_blocks)


def test_jsts_readonly_tools_resolve_esm_ts_imports_and_block_sensitive_files(
    tmp_path: Path,
) -> None:
    repo = _seed_ts_repo(tmp_path)
    with create_staging_view(
        repo, allowed_extensions=JAVASCRIPT_PROFILE.source_extensions
    ) as staging:
        sandbox = StagingFileSandbox(staging.staging_dir, staging.model_accessible_files)
        dispatcher = ToolDispatcher(sandbox)

        # Follow TS ESM `./execHelper.js` import -> resolves to `src/execHelper.ts`!
        out_sym = dispatcher.execute_readonly(
            step_index=1,
            tool_call_id="c1",
            tool_name="read_symbol_definition",
            arguments={"symbol": "runShell", "file_path": "src/route.ts"},
        )
        data = json.loads(out_sym.observation_json)
        assert data["ok"] is True
        assert data["definitions"][0]["file_path"] == "src/execHelper.ts"
        assert "exec('echo ' + cmd)" in data["definitions"][0]["content"]

        # Find exported const allowlist without file_path hint
        out_const = dispatcher.execute_readonly(
            step_index=2,
            tool_call_id="c2",
            tool_name="read_symbol_definition",
            arguments={"symbol": "ALLOWED_CMDS"},
        )
        const_data = json.loads(out_const.observation_json)
        assert const_data["ok"] is True
        assert "ALLOWED_CMDS" in const_data["definitions"][0]["content"]

        # Sensitive JS/TS file (`src/secrets.ts`) and `.env` are DENIED_POLICY
        for blocked in (".env", "src/secrets.ts"):
            out_deny = dispatcher.execute_readonly(
                step_index=3,
                tool_call_id=f"deny_{blocked}",
                tool_name="read_file_lines",
                arguments={"file_path": blocked, "start_line": 1, "end_line": 5},
            )
            deny_data = json.loads(out_deny.observation_json)
            assert deny_data["ok"] is False
            assert deny_data["status_code"] == "DENIED_POLICY"
            assert "NeverRead" not in out_deny.observation_json

        # EvidenceVerifier verifies JS/TS citations and rejects unauthorized files
        from yasa_agent.models import EvidenceCitation
        from yasa_agent.pipeline.verifier import EvidenceVerifier

        verifier = EvidenceVerifier()
        ok_res = verifier.verify(
            [
                EvidenceCitation(
                    file_path="src/execHelper.ts",
                    start_line=7,
                    end_line=7,
                    symbol_or_quote="exec('echo ' + cmd)",
                    reason="Unsanitized exec call",
                )
            ],
            root_dir=staging.staging_dir,
            allowed_files=staging.model_accessible_files,
            require_non_empty=True,
        )
        assert ok_res.passed is True
        assert ok_res.citations[0].verified is True

        bad_res = verifier.verify(
            [
                EvidenceCitation(
                    file_path="src/secrets.ts",
                    start_line=1,
                    end_line=1,
                    symbol_or_quote="export const K",
                    reason="Unauthorized sensitive file",
                )
            ],
            root_dir=staging.staging_dir,
            allowed_files=staging.model_accessible_files,
            require_non_empty=True,
        )
        assert bad_res.passed is False


def test_jsts_find_references_list_files_and_dollar_symbol(tmp_path: Path) -> None:
    repo = tmp_path / "jsts_refs"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "helper.ts").write_text(
        "export function $runCmd(arg: string) {\n  return arg;\n}\n",
        encoding="utf-8",
    )
    (repo / "src" / "route.ts").write_text(
        "import { $runCmd } from './helper';\nexport const out = $runCmd('x');\n",
        encoding="utf-8",
    )
    with create_staging_view(
        repo,
        allowed_extensions=JAVASCRIPT_PROFILE.source_extensions,
    ) as staging:
        sandbox = StagingFileSandbox(staging.staging_dir, staging.model_accessible_files)
        dispatcher = ToolDispatcher(sandbox)

        list_out = dispatcher.execute_readonly(
            step_index=1,
            tool_call_id="list_1",
            tool_name="list_repo_files",
            arguments={},
        )
        list_payload = json.loads(list_out.observation_json)
        assert list_payload["ok"] is True
        assert list_payload["files"] == ["src/helper.ts", "src/route.ts"]

        ref_out = dispatcher.execute_readonly(
            step_index=2,
            tool_call_id="ref_1",
            tool_name="find_references",
            arguments={"symbol": "$runCmd"},
        )
        ref_payload = json.loads(ref_out.observation_json)
        assert ref_payload["ok"] is True
        assert {h["file_path"] for h in ref_payload["hits"]} == {"src/helper.ts", "src/route.ts"}
