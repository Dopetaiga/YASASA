"""Tests for deterministic read-only code tools and ToolDispatcher (Task 2.2)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from yasasa.runner import create_staging_view
from yasasa.tools import (
    StagingFileSandbox,
    ToolDispatcher,
    TurnProtocolError,
    get_openai_tool_schemas,
)


def _make_sample_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    (repo / "app").mkdir(parents=True)
    (repo / "custom_runtime.py").write_text(
        "import os\n\n"
        "ALLOWED_COMMANDS = {'status': 'echo ok'}\n\n"
        "def shell_exec_tool(cmd: str) -> int:\n"
        "    return os.system(cmd)\n",
        encoding="utf-8",
    )
    (repo / "app" / "helper.py").write_text(
        "from custom_runtime import shell_exec_tool, ALLOWED_COMMANDS\n\n"
        "def run_custom(cmd: str) -> int:\n"
        "    full = 'echo ' + cmd\n"
        "    return shell_exec_tool(full)\n",
        encoding="utf-8",
    )
    (repo / "app" / "long.py").write_text(
        "\n".join(f"line_{i} = {i}" for i in range(1, 201)) + "\n",
        encoding="utf-8",
    )
    (repo / ".env").write_text("SECRET_KEY=sk-top-secret-123456\n", encoding="utf-8")
    return repo


def test_cross_file_symbol_definition_and_readonly_tools(tmp_path: Path) -> None:
    repo = _make_sample_repo(tmp_path)
    schemas = get_openai_tool_schemas(include_readonly=True)
    names = [s["function"]["name"] for s in schemas]
    assert names == [
        "read_file_lines",
        "read_symbol_definition",
        "find_references",
        "list_repo_files",
        "search_code",
        "submit_verdict",
    ]
    assert [s["function"]["name"] for s in get_openai_tool_schemas(include_readonly=False)] == [
        "submit_verdict"
    ]

    with create_staging_view(repo) as staging:
        sandbox = StagingFileSandbox(staging.staging_dir, staging.model_accessible_files)
        dispatcher = ToolDispatcher(sandbox)

        # 1. Resolve cross-file custom Sink definition via import in app/helper.py
        out_sym = dispatcher.execute_readonly(
            step_index=1,
            tool_call_id="c1",
            tool_name="read_symbol_definition",
            arguments={"symbol": "shell_exec_tool", "file_path": "app/helper.py"},
        )
        obs = json.loads(out_sym.observation_json)
        assert obs["ok"] is True
        assert obs["definitions"][0]["file_path"] == "custom_runtime.py"
        assert "os.system(cmd)" in obs["definitions"][0]["content"]
        assert "L0005:" in obs["definitions"][0]["content"]
        # Metadata-only trace step MUST NOT contain raw source code!
        assert out_sym.trace_step.target_path == "custom_runtime.py"
        assert out_sym.trace_step.symbol == "shell_exec_tool"
        assert "os.system" not in out_sym.trace_step.model_dump_json()

        # 2. Resolve module-level constant allowlist via import
        out_const = dispatcher.execute_readonly(
            step_index=2,
            tool_call_id="c2",
            tool_name="read_symbol_definition",
            arguments={"symbol": "ALLOWED_COMMANDS", "file_path": "app/helper.py"},
        )
        obs_const = json.loads(out_const.observation_json)
        assert obs_const["ok"] is True
        assert "ALLOWED_COMMANDS" in obs_const["definitions"][0]["content"]

        # 3. find_references & list_repo_files exclude .env
        out_refs = dispatcher.execute_readonly(
            step_index=3,
            tool_call_id="c3",
            tool_name="find_references",
            arguments={"symbol": "shell_exec_tool"},
        )
        obs_refs = json.loads(out_refs.observation_json)
        assert obs_refs["ok"] is True
        assert len(obs_refs["hits"]) >= 2

        out_list = dispatcher.execute_readonly(
            step_index=4,
            tool_call_id="c4",
            tool_name="list_repo_files",
            arguments={},
        )
        obs_list = json.loads(out_list.observation_json)
        assert obs_list["ok"] is True
        assert ".env" not in obs_list["files"]
        assert "custom_runtime.py" in obs_list["files"]

        # 4. read_file_lines enforces 120-line truncation
        out_lines = dispatcher.execute_readonly(
            step_index=5,
            tool_call_id="c5",
            tool_name="read_file_lines",
            arguments={"file_path": "app/long.py", "start_line": 1, "end_line": 180},
        )
        obs_lines = json.loads(out_lines.observation_json)
        assert obs_lines["ok"] is True
        assert obs_lines["truncated"] is True
        assert obs_lines["end_line"] == 120

        # 5. Duplicate identical call is suppressed cleanly
        out_dup = dispatcher.execute_readonly(
            step_index=6,
            tool_call_id="c6",
            tool_name="read_file_lines",
            arguments={"file_path": "app/long.py", "start_line": 1, "end_line": 180},
        )
        obs_dup = json.loads(out_dup.observation_json)
        assert obs_dup["status_code"] == "DUPLICATE_SUPPRESSED"
        assert out_dup.trace_step.duplicate_suppressed is True

        # 6. Denied policy path is NOT echoed back into ToolTraceStep!
        out_denied = dispatcher.execute_readonly(
            step_index=7,
            tool_call_id="c7",
            tool_name="read_file_lines",
            arguments={"file_path": "../secret_dir/.env", "start_line": 1, "end_line": 5},
        )
        assert json.loads(out_denied.observation_json)["status_code"] == "DENIED_POLICY"
        assert out_denied.trace_step.target_path is None
        assert "secret_dir" not in out_denied.trace_step.model_dump_json()

        # 7. Invalid regex-like symbol rejected cleanly (no ReDoS)
        out_bad_sym = dispatcher.execute_readonly(
            step_index=8,
            tool_call_id="c8",
            tool_name="find_references",
            arguments={"symbol": "(a+)+$"},
        )
        assert json.loads(out_bad_sym.observation_json)["status_code"] == "INVALID_ARGUMENT"


def test_turn_protocol_validation_rejects_excess_duplicate_and_mixed_submit() -> None:
    # > 8 calls rejected atomically by legacy validate_turn_calls helper
    nine = [
        {"id": f"c{i}", "function": {"name": "list_repo_files", "arguments": "{}"}}
        for i in range(9)
    ]
    with pytest.raises(TurnProtocolError, match="max 8"):
        ToolDispatcher.validate_turn_calls(nine)

    # Duplicate tool_call_id rejected
    dup_id = [
        {"id": "c1", "function": {"name": "list_repo_files", "arguments": "{}"}},
        {"id": "c1", "function": {"name": "list_repo_files", "arguments": "{}"}},
    ]
    with pytest.raises(TurnProtocolError, match="Duplicate"):
        ToolDispatcher.validate_turn_calls(dup_id)

    # Mixing submit_verdict with readonly tool rejected
    mixed = [
        {"id": "c1", "function": {"name": "list_repo_files", "arguments": "{}"}},
        {"id": "c2", "function": {"name": "submit_verdict", "arguments": "{}"}},
    ]
    with pytest.raises(TurnProtocolError, match="submit_verdict"):
        ToolDispatcher.validate_turn_calls(mixed)

    # Malformed JSON arguments rejected
    bad_json = [{"id": "c1", "function": {"name": "list_repo_files", "arguments": "{bad"}}]
    with pytest.raises(TurnProtocolError, match="Malformed JSON"):
        ToolDispatcher.validate_turn_calls(bad_json)


def test_escaped_envelope_boundary_and_multiple_reasons(tmp_path):
    sandbox = StagingFileSandbox(tmp_path, ["sample.py"])

    def run(text):
        (tmp_path / "sample.py").write_text(text)
        return ToolDispatcher(
            sandbox, redact_text=lambda s: s.replace("sensitive", "[REDACTED]")
        ).execute_readonly(
            step_index=1,
            tool_call_id="x",
            tool_name="read_file_lines",
            arguments=dict(file_path="sample.py", start_line=1, end_line=121),
        )

    special = 'sensitive"\\\t中文'
    overhead = len(run(special).observation_json)
    exact = special + "a" * (4000 - overhead)
    good = run(exact)
    assert len(good.observation_json) == 4000 and not good.reasons
    assert "sensitive" not in good.observation_json
    over = run(exact + "a")
    assert over.reasons == ("ENVELOPE_LIMIT",)
    long = run('"' * 4001 + "\nline" * 120)
    assert set(long.reasons) == {"LINE_LIMIT", "CHAR_LIMIT", "ENVELOPE_LIMIT"}
    for result in [over, long]:
        assert len(result.observation_json) <= 4000
        assert (
            json.loads(result.observation_json)["status_code"]
            == result.trace_step.status_code
            == "TRUNCATED"
        )


def test_symbol_delivery_measures_redacted_fields(tmp_path):
    (tmp_path / "sample.py").write_text('def sample():\n    return "EXPAND"\n')
    dispatcher = ToolDispatcher(
        StagingFileSandbox(tmp_path, ["sample.py"]),
        redact_text=lambda text: text.replace("EXPAND", '"\\' * 2500),
    )
    out = dispatcher.execute_readonly(
        step_index=1,
        tool_call_id="id",
        tool_name="read_symbol_definition",
        arguments=dict(file_path="sample.py", symbol="sample"),
    )
    payload = json.loads(out.observation_json)
    assert payload["definitions"][0]["truncated"] and len(out.observation_json) <= 4000
    assert payload["status_code"] == out.trace_step.status_code == "TRUNCATED"
    assert "CHAR_LIMIT" in out.reasons
