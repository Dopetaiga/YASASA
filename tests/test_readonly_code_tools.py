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


def test_read_symbol_definition_outline_qualified_mode_and_resource_limit(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "git").mkdir(parents=True)
    # Large class with 28 methods (> 120 lines) to verify outline cap at 25 + omitted_methods
    methods_src = []
    for i in range(28):
        methods_src.append(
            f"    def method_{i:02d}(self, arg_{i}: str) -> str:\n"
            f"        val = arg_{i}\n"
            f"        # padding line\n"
            f"        # padding line 2\n"
            f"        return val\n"
        )
    (repo / "git" / "base.py").write_text(
        "class Repo:\n"
        '    """Main repository abstraction.\n    Extra doc line."""\n\n' + "\n".join(methods_src),
        encoding="utf-8",
    )
    (repo / "ambig.py").write_text(
        "def clone():\n    return 'top'\n\n"
        "class Other:\n    def clone(self):\n        return 'other'\n\n"
        "class Repo:\n    def clone(self):\n        return 'target_repo_clone'\n",
        encoding="utf-8",
    )
    (repo / "caller.py").write_text(
        "from ambig import Repo\n\n"
        "def clone():\n    return 'local_noise'\n\n"
        "def use():\n    return Repo.clone\n",
        encoding="utf-8",
    )
    for i in range(4):
        (repo / f"a_dup_{i}.py").write_text("def shared_fn():\n    return 1\n", encoding="utf-8")

    with create_staging_view(repo) as staging:
        sandbox = StagingFileSandbox(staging.staging_dir, staging.model_accessible_files)
        dispatcher = ToolDispatcher(sandbox, deduplicate=False)

        # 1. Large ClassDef auto -> outline (no bogus LINE_LIMIT truncation, <= 4000 chars)
        out_auto = dispatcher.execute_readonly(
            step_index=1,
            tool_call_id="o1",
            tool_name="read_symbol_definition",
            arguments={"symbol": "Repo", "file_path": "git/base.py"},
        )
        obs_auto = json.loads(out_auto.observation_json)
        assert len(out_auto.observation_json) <= 4_000
        d0 = obs_auto["definitions"][0]
        assert d0["view_mode"] == "outline"
        assert d0["truncated"] is False
        assert d0["original_end_line"] > 120
        assert d0["total_lines"] == d0["original_end_line"] - d0["start_line"] + 1
        assert d0["next_start_line"] is None
        assert d0["omitted_methods"] == 3
        assert "Main repository abstraction." in d0["content"]
        assert "method_00" in d0["content"]
        assert "method_24" in d0["content"]
        assert "method_25" not in d0["content"]
        assert "LINE_LIMIT" not in out_auto.reasons

        # 2. Explicit mode='body' -> 120-line slice + next_start_line + truncation_hint
        out_body = dispatcher.execute_readonly(
            step_index=2,
            tool_call_id="o2",
            tool_name="read_symbol_definition",
            arguments={"symbol": "Repo", "file_path": "git/base.py", "mode": "body"},
        )
        obs_body = json.loads(out_body.observation_json)
        assert len(out_body.observation_json) <= 4_000
        db = obs_body["definitions"][0]
        assert db["view_mode"] == "body"
        assert db["truncated"] is True
        assert db["original_end_line"] > 120
        assert db["next_start_line"] is not None
        assert "read_file_lines(" in (db["truncation_hint"] or "")

        # 3. Qualified Class.method matches ONLY Repo.clone (ignores top-level & Other.clone)
        out_q = dispatcher.execute_readonly(
            step_index=3,
            tool_call_id="o3",
            tool_name="read_symbol_definition",
            arguments={"symbol": "Repo.clone", "file_path": "ambig.py"},
        )
        obs_q = json.loads(out_q.observation_json)
        assert obs_q["ok"] is True
        assert len(obs_q["definitions"]) == 1
        assert obs_q["definitions"][0]["symbol"] == "Repo.clone"
        assert "target_repo_clone" in obs_q["definitions"][0]["content"]

        # 4. Qualified Class.method resolves import over local leaf noise in caller.py
        out_imp = dispatcher.execute_readonly(
            step_index=4,
            tool_call_id="o4",
            tool_name="read_symbol_definition",
            arguments={"symbol": "Repo.clone", "file_path": "caller.py"},
        )
        obs_imp = json.loads(out_imp.observation_json)
        assert obs_imp["ok"] is True
        assert obs_imp["definitions"][0]["file_path"] == "ambig.py"
        assert "target_repo_clone" in obs_imp["definitions"][0]["content"]

        # 5. Invalid mode rejected cleanly
        out_bad = dispatcher.execute_readonly(
            step_index=5,
            tool_call_id="o5",
            tool_name="read_symbol_definition",
            arguments={"symbol": "Repo", "mode": "bogus"},
        )
        assert json.loads(out_bad.observation_json)["status_code"] == "INVALID_ARGUMENT"

        # 6. No bogus RESOURCE_LIMIT when 3 results are already collected
        tight_sandbox = StagingFileSandbox(
            staging.staging_dir, staging.model_accessible_files, max_scan_files=3
        )
        tight_disp = ToolDispatcher(tight_sandbox, deduplicate=False)
        out_three = tight_disp.execute_readonly(
            step_index=6,
            tool_call_id="o6",
            tool_name="read_symbol_definition",
            arguments={"symbol": "shared_fn"},
        )
        obs_three = json.loads(out_three.observation_json)
        assert len(obs_three["definitions"]) == 3
        assert "RESOURCE_LIMIT" not in out_three.reasons


def test_outline_redacts_before_slicing_secrets_crossing_boundary(tmp_path: Path) -> None:
    from yasasa.security import Redactor

    doc_secret = "MY_CUSTOM_LONG_SECRET_DOC_TOKEN_9876543210"
    arg_secret = "MY_CUSTOM_LONG_SECRET_ARG_TOKEN_1234567890"
    doc_pad = "d" * 110
    arg_pad = "a" * 68
    repo = tmp_path / "repo"
    (repo / "app").mkdir(parents=True)
    body_lines = "\n".join(f"        step_{i} = {i}" for i in range(45))
    (repo / "app" / "svc.py").write_text(
        "class SecretSvc:\n"
        f'    """{doc_pad} {doc_secret} trailing"""\n'
        f'    def connect(self, {arg_pad}="{arg_secret}"):\n'
        f"{body_lines}\n"
        "        return True\n",
        encoding="utf-8",
    )
    redactor = Redactor((), extra_secrets=(doc_secret, arg_secret))
    with create_staging_view(repo) as staging:
        sandbox = StagingFileSandbox(staging.staging_dir, staging.model_accessible_files)
        dispatcher = ToolDispatcher(
            sandbox,
            redact_text=redactor.text,
            redact_file_text=lambda s, fp: redactor.text(s, file_path=fp),
            deduplicate=False,
        )
        out = dispatcher.execute_readonly(
            step_index=1,
            tool_call_id="r1",
            tool_name="read_symbol_definition",
            arguments={"symbol": "SecretSvc", "file_path": "app/svc.py"},
        )
        obs = json.loads(out.observation_json)
        content = obs["definitions"][0]["content"]
        assert obs["definitions"][0]["view_mode"] == "outline"
        assert content.count("[REDACTED]") >= 2
        assert doc_secret[:10] not in out.observation_json
        assert arg_secret[:10] not in out.observation_json
        assert "[REDAC" not in content.replace("[REDACTED]", "")


def test_qualified_lookup_does_not_starve_jsts_or_python_imports(tmp_path: Path) -> None:
    # 1. JS/TS dotted lookup with tight max_scan_files=3 resolves ./mod_05 directly
    ts_repo = tmp_path / "ts_repo"
    ts_repo.mkdir()
    for i in range(10):
        (ts_repo / f"mod_{i:02d}.ts").write_text(
            f"export function helper_{i}(x: string) {{ return x + '{i}'; }}\n",
            encoding="utf-8",
        )
    (ts_repo / "entry.ts").write_text(
        "import { helper_5 } from './mod_05';\nexport const run = (v: string) => helper_5(v);\n",
        encoding="utf-8",
    )
    with create_staging_view(ts_repo, allowed_extensions=(".ts",)) as staging:
        sandbox = StagingFileSandbox(
            staging.staging_dir, staging.model_accessible_files, max_scan_files=3
        )
        disp = ToolDispatcher(sandbox, deduplicate=False)
        out = disp.execute_readonly(
            step_index=1,
            tool_call_id="ts1",
            tool_name="read_symbol_definition",
            arguments={"symbol": "Svc.helper_5", "file_path": "entry.ts"},
        )
        obs = json.loads(out.observation_json)
        assert obs["ok"] is True
        assert obs["definitions"][0]["file_path"] == "mod_05.ts"
        assert "helper_5" in obs["definitions"][0]["content"]

    # 2. Python mod.helper with tight max_scan_files=3 reuses cached import_cands (not starved)
    py_repo = tmp_path / "py_repo"
    py_repo.mkdir()
    for i in range(10):
        (py_repo / f"a_fill_{i:02d}.py").write_text(f"def other_{i}():\n    return {i}\n")
    (py_repo / "zmod.py").write_text("def helper(v):\n    return v\n")
    (py_repo / "caller.py").write_text("import zmod\n\ndef run(x):\n    return zmod.helper(x)\n")
    with create_staging_view(py_repo, allowed_extensions=(".py",)) as staging:
        sandbox = StagingFileSandbox(
            staging.staging_dir, staging.model_accessible_files, max_scan_files=3
        )
        disp = ToolDispatcher(sandbox, deduplicate=False)
        out_py = disp.execute_readonly(
            step_index=1,
            tool_call_id="py1",
            tool_name="read_symbol_definition",
            arguments={"symbol": "zmod.helper", "file_path": "caller.py"},
        )
        obs_py = json.loads(out_py.observation_json)
        assert obs_py["ok"] is True
        assert obs_py["definitions"][0]["file_path"] == "zmod.py"
        assert "def helper" in obs_py["definitions"][0]["content"]

    # 3. Python self.helper skips qonly repo scan completely
    self_repo = tmp_path / "self_repo"
    self_repo.mkdir()
    for i in range(5):
        (self_repo / f"a_noise_{i}.py").write_text("x = 1\n")
    (self_repo / "cls.py").write_text(
        "class Foo:\n    def helper(self):\n        return 1\n"
        "    def run(self):\n        return self.helper()\n"
    )
    with create_staging_view(self_repo, allowed_extensions=(".py",)) as staging:
        sandbox = StagingFileSandbox(
            staging.staging_dir, staging.model_accessible_files, max_scan_files=1
        )
        disp = ToolDispatcher(sandbox, deduplicate=False)
        out_self = disp.execute_readonly(
            step_index=1,
            tool_call_id="py2",
            tool_name="read_symbol_definition",
            arguments={"symbol": "self.helper", "file_path": "cls.py"},
        )
        obs_self = json.loads(out_self.observation_json)
        assert obs_self["ok"] is True
        assert obs_self["definitions"][0]["file_path"] == "cls.py"
        assert "def helper" in obs_self["definitions"][0]["content"]


def test_char_limit_and_envelope_limit_refresh_truncation_hints(tmp_path: Path) -> None:
    import re

    repo = tmp_path / "repo"
    repo.mkdir()
    # 160-line function with ~80-char lines triggers CHAR_LIMIT well before line 120
    body = "\n".join(f"    val_{i:03d} = '{'x' * 65}'" for i in range(1, 161))
    (repo / "big_fn.py").write_text(f"def huge():\n{body}\n    return val_160\n")

    # Two 30-method classes sharing name BigService trigger ENVELOPE_LIMIT across outline defs
    for name in ("svc_a.py", "svc_b.py"):
        methods = "\n".join(
            f"    def operation_with_long_name_{i:02d}(self, param_alpha_{i}: str) -> str:\n"
            f"        return param_alpha_{i}\n"
            for i in range(30)
        )
        (repo / name).write_text(f"class BigService:\n{methods}\n")

    with create_staging_view(repo) as staging:
        sandbox = StagingFileSandbox(staging.staging_dir, staging.model_accessible_files)
        disp = ToolDispatcher(sandbox, deduplicate=False)

        # 1. CHAR_LIMIT body truncation refreshes next_start_line to last retained line (never 121!)
        out_fn = disp.execute_readonly(
            step_index=1,
            tool_call_id="h1",
            tool_name="read_symbol_definition",
            arguments={"symbol": "huge", "file_path": "big_fn.py", "mode": "body"},
        )
        obs_fn = json.loads(out_fn.observation_json)
        assert len(out_fn.observation_json) <= 4_000
        d_fn = obs_fn["definitions"][0]
        assert d_fn["truncated"] is True
        assert "CHAR_LIMIT" in out_fn.reasons
        line_nums = [int(m.group(1)) for m in re.finditer(r"^L(\d+):", d_fn["content"], re.M)]
        assert line_nums
        last_ln = line_nums[-1]
        assert last_ln < 120
        assert d_fn["end_line"] == last_ln
        assert d_fn["next_start_line"] in {last_ln, last_ln + 1}
        assert f"start_line={d_fn['next_start_line']}" in d_fn["truncation_hint"]

        # 2. ENVELOPE_LIMIT outline truncation refreshes truncation_hint on truncated outline items
        out_cls = disp.execute_readonly(
            step_index=2,
            tool_call_id="h2",
            tool_name="read_symbol_definition",
            arguments={"symbol": "BigService"},
        )
        obs_cls = json.loads(out_cls.observation_json)
        assert len(out_cls.observation_json) <= 4_000
        assert "ENVELOPE_LIMIT" in out_cls.reasons or "CHAR_LIMIT" in out_cls.reasons
        truncated_items = [d for d in obs_cls["definitions"] if d.get("truncated")]
        assert truncated_items
        for item in truncated_items:
            assert item["truncation_hint"] is not None
            assert (
                "mode='outline'" in item["truncation_hint"]
                or "read_file_lines(" in item["truncation_hint"]
            )
