"""Tests for AST slicer 12,000-char budget truncation and syntax/encoding fallback."""

from __future__ import annotations

from pathlib import Path

from yasa_agent.models import NormalizedFinding, TraceHop, compute_finding_id
from yasa_agent.slicer import AstContextSlicer


def _make_finding(hops: list[TraceHop]) -> NormalizedFinding:
    return NormalizedFinding(
        finding_id=compute_finding_id(
            hops[0].file_path, "src_fn", hops[-1].file_path, hops[-1].start_line, "chain_rule"
        ),
        checker_id="taint_flow_python_input",
        rule_name="chain_rule",
        cwe_tag="CWE-78:CommandInjection",
        entrypoint_file=hops[0].file_path,
        entrypoint_func="src_fn",
        entrypoint_attr="HTTP",
        sink_file=hops[-1].file_path,
        sink_line=hops[-1].start_line,
        hops=hops,
    )


def test_long_15_hop_chain_enforces_char_budget_preserving_source_and_sink(tmp_path: Path) -> None:
    hops: list[TraceHop] = []
    for i in range(15):
        mod = tmp_path / f"mod_{i:02d}.py"
        # Each function ~1,500 chars -> 15 frames > 22,000 chars > 12,000 budget
        padding = "\n".join(
            f"    val_{j} = 'payload_padding_{i}_{j}_xxxxxxxxxxxx'" for j in range(30)
        )
        tag = "SOURCE_ENTRY_MARKER" if i == 0 else ("SINK_FINAL_MARKER" if i == 14 else f"MID_{i}")
        code = f"def step_{i}(data: str):\n    marker = '{tag}'\n{padding}\n    return data\n"
        mod.write_text(code, encoding="utf-8")
        hops.append(
            TraceHop(
                file_path=f"mod_{i:02d}.py",
                start_line=2,
                end_line=2,
                snippet=f"marker = '{tag}'",
                role="SOURCE" if i == 0 else ("SINK" if i == 14 else "CALL"),
            )
        )

    finding = _make_finding(hops)
    sliced = AstContextSlicer(max_chars=12_000).slice_finding(finding, root_dir=tmp_path)
    joined = "\n\n".join(sliced.snippet_blocks)

    assert sliced.truncated is True
    assert sliced.char_count <= 12_000
    assert sliced.char_count == len(joined)
    assert sliced.estimated_tokens > 0
    assert 0.0 < sliced.compression_ratio < 1.0
    assert "SOURCE_ENTRY_MARKER" in joined
    assert "SINK_FINAL_MARKER" in joined


def test_syntax_error_falls_back_to_line_window(tmp_path: Path) -> None:
    bad_py = tmp_path / "broken_syntax.py"
    bad_py.write_text(
        "def broken(:\n    x = 1\n    os.system(user_cmd)\n    return x\n",
        encoding="utf-8",
    )

    finding = _make_finding(
        [
            TraceHop(
                file_path="broken_syntax.py",
                start_line=3,
                end_line=3,
                snippet="os.system(user_cmd)",
                role="SINK",
            )
        ]
    )

    sliced = AstContextSlicer().slice_finding(finding, root_dir=tmp_path)
    joined = "\n".join(sliced.snippet_blocks)
    assert sliced.fallback_mode == "line_window"
    assert "L0003:     os.system(user_cmd)" in joined
    assert any("SyntaxError" in note for note in sliced.notes)


def test_invalid_utf8_encoding_falls_back_to_line_window(tmp_path: Path) -> None:
    bad_bytes = tmp_path / "latin_bad.py"
    bad_bytes.write_bytes(b"# comment \xff\xfe\ndef f(x):\n    open(x)\n")

    finding = _make_finding(
        [
            TraceHop(
                file_path="latin_bad.py",
                start_line=3,
                end_line=3,
                snippet="open(x)",
                role="SINK",
            )
        ]
    )

    sliced = AstContextSlicer().slice_finding(finding, root_dir=tmp_path)
    joined = "\n".join(sliced.snippet_blocks)
    assert sliced.fallback_mode == "line_window"
    assert "L0003:     open(x)" in joined
    assert any("UnicodeDecodeError" in note for note in sliced.notes)
