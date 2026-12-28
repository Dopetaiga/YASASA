"""Tests for Python AST minimal context slicing across functions, classes, and long bodies."""

from __future__ import annotations

from pathlib import Path

from yasa_agent.models import NormalizedFinding, TraceHop, compute_finding_id
from yasa_agent.slicer import AstContextSlicer


def _make_finding(
    hops: list[TraceHop],
    *,
    sink_file: str,
    sink_line: int,
    rule_name: str = "cmd_rule",
) -> NormalizedFinding:
    return NormalizedFinding(
        finding_id=compute_finding_id(hops[0].file_path, "ep", sink_file, sink_line, rule_name),
        checker_id="taint_flow_python_input",
        rule_name=rule_name,
        cwe_tag="CWE-78:CommandInjection",
        entrypoint_file=hops[0].file_path,
        entrypoint_func="ep",
        entrypoint_attr="HTTP",
        sink_file=sink_file,
        sink_line=sink_line,
        hops=hops,
    )


def test_cross_file_async_decorated_and_class_method_excludes_unrelated_functions(
    tmp_path: Path,
) -> None:
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "routes.py").write_text(
        "\n".join(
            [
                "from fastapi import FastAPI",
                "from app.helper import Runner",
                "",
                "app = FastAPI()",
                "",
                "def unrelated_helper():",
                "    return 'DO_NOT_INCLUDE_THIS'",
                "",
                "@app.get('/run')",
                "async def run_endpoint(host: str):",
                "    runner = Runner()",
                "    return runner.execute(host)",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    (tmp_path / "app" / "helper.py").write_text(
        "\n".join(
            [
                "import os",
                "",
                "def noisy_unused():",
                "    return 'UNRELATED_HELPER'",
                "",
                "class Runner:",
                "    def execute(self, cmd: str):",
                "        return os.system(cmd)",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    finding = _make_finding(
        [
            TraceHop(
                file_path="app/routes.py",
                start_line=10,
                end_line=10,
                snippet="async def run_endpoint(host: str):",
                role="SOURCE",
            ),
            TraceHop(
                file_path="app/routes.py",
                start_line=12,
                end_line=12,
                snippet="return runner.execute(host)",
                role="CALL",
            ),
            TraceHop(
                file_path="app/helper.py",
                start_line=8,
                end_line=8,
                snippet="return os.system(cmd)",
                role="SINK",
            ),
        ],
        sink_file="app/helper.py",
        sink_line=8,
    )

    sliced = AstContextSlicer().slice_finding(finding, root_dir=tmp_path)
    joined = "\n".join(sliced.snippet_blocks)

    assert sliced.fallback_mode == "ast"
    assert sliced.truncated is False
    assert sliced.files_included == ["app/helper.py", "app/routes.py"]
    assert "@app.get('/run')" in joined
    assert "async def run_endpoint" in joined
    assert "class Runner:" in joined
    assert "def execute(self, cmd: str):" in joined
    assert "from fastapi import FastAPI" in joined
    assert "import os" in joined
    assert "DO_NOT_INCLUDE_THIS" not in joined
    assert "UNRELATED_HELPER" not in joined


def test_module_top_level_hop_extracts_numbered_window(tmp_path: Path) -> None:
    lines = [f"var_{i} = {i}" for i in range(1, 45)]
    lines[24] = "result = run_top(user_input)"
    (tmp_path / "script.py").write_text("\n".join(lines) + "\n", encoding="utf-8")

    finding = _make_finding(
        [
            TraceHop(
                file_path="script.py",
                start_line=25,
                end_line=25,
                snippet="result = run_top(user_input)",
                role="SINK",
            )
        ],
        sink_file="script.py",
        sink_line=25,
    )

    sliced = AstContextSlicer(module_window=5).slice_finding(finding, root_dir=tmp_path)
    joined = "\n".join(sliced.snippet_blocks)
    assert "<module>" in joined
    assert "L0025: result = run_top(user_input)" in joined
    assert "L0020:" in joined
    assert "L0030:" in joined
    assert "L0001:" not in joined


def test_long_function_preserves_signature_guards_and_omission_annotations(tmp_path: Path) -> None:
    body = [
        "@route('/big')",
        "def big_handler(user_cmd: str, is_admin: bool):",
        "    if is_admin:",
        "        safe = user_cmd.strip()",
    ]
    # Pad > 130 lines inside the if block
    for i in range(1, 130):
        body.append(f"        filler_{i} = {i}")
    body.append("        return execute(safe)")
    (tmp_path / "big.py").write_text("\n".join(body) + "\n", encoding="utf-8")

    sink_line = len(body)
    finding = _make_finding(
        [
            TraceHop(
                file_path="big.py",
                start_line=4,
                end_line=4,
                snippet="safe = user_cmd.strip()",
                role="SOURCE",
            ),
            TraceHop(
                file_path="big.py",
                start_line=sink_line,
                end_line=sink_line,
                snippet="return execute(safe)",
                role="SINK",
            ),
        ],
        sink_file="big.py",
        sink_line=sink_line,
    )

    sliced = AstContextSlicer(max_func_lines=120).slice_finding(finding, root_dir=tmp_path)
    joined = "\n".join(sliced.snippet_blocks)
    assert "@route('/big')" in joined
    assert "def big_handler(user_cmd: str, is_admin: bool):" in joined
    assert "if is_admin:" in joined
    assert "# ... omitted lines " in joined
    assert f"L{sink_line:04d}:         return execute(safe)" in joined


def test_rejects_out_of_root_and_disallowed_paths(tmp_path: Path) -> None:
    (tmp_path / "ok.py").write_text("x = 1\n", encoding="utf-8")
    finding = _make_finding(
        [
            TraceHop(
                file_path="../secret.py",
                start_line=1,
                end_line=1,
                snippet="secret",
                role="SOURCE",
            ),
            TraceHop(
                file_path="ok.py",
                start_line=1,
                end_line=1,
                snippet="x = 1",
                role="SINK",
            ),
        ],
        sink_file="ok.py",
        sink_line=1,
    )

    sliced = AstContextSlicer().slice_finding(finding, root_dir=tmp_path, allowed_files={"ok.py"})
    assert sliced.files_included == ["ok.py"]
    assert any("out-of-root" in note for note in sliced.notes)
