"""Tests for deterministic source-anchored EvidenceVerifier."""

from __future__ import annotations

from pathlib import Path

from yasa_agent.models import EvidenceCitation
from yasa_agent.pipeline import EvidenceVerifier


def _seed_file(tmp_path: Path) -> None:
    (tmp_path / "app").mkdir(parents=True, exist_ok=True)
    (tmp_path / "app" / "service.py").write_text(
        "\n".join(
            [
                "import os",
                "",
                "def run_tool(user_cmd: str):",
                "    cmd = f'echo {user_cmd}'",
                "    return os.system(cmd)",
            ]
        )
        + "\n",
        encoding="utf-8",
    )


def test_exact_and_within_tolerance_citations_pass(tmp_path: Path) -> None:
    _seed_file(tmp_path)
    verifier = EvidenceVerifier(line_tolerance=2)

    citations = [
        EvidenceCitation(
            file_path="app/service.py",
            start_line=5,
            end_line=5,
            symbol_or_quote="os.system(cmd)",
            reason="Direct shell sink",
        ),
        # Line 3 shifted by +1 -> still within ±2 line tolerance of line 4
        EvidenceCitation(
            file_path="app/service.py",
            start_line=3,
            end_line=3,
            symbol_or_quote="echo {user_cmd}",
            reason="String interpolation",
        ),
    ]

    result = verifier.verify(citations, root_dir=tmp_path, allowed_files={"app/service.py"})
    assert result.passed is True
    assert result.hallucination_rejected is False
    assert result.failures == []
    assert all(c.verified for c in result.citations)


def test_missing_file_or_out_of_root_path_rejected(tmp_path: Path) -> None:
    _seed_file(tmp_path)
    verifier = EvidenceVerifier(line_tolerance=2)

    citations = [
        EvidenceCitation(
            file_path="app/does_not_exist.py",
            start_line=1,
            end_line=1,
            symbol_or_quote="os.system",
            reason="Hallucinated file",
        ),
        EvidenceCitation(
            file_path="../escape.py",
            start_line=1,
            end_line=1,
            symbol_or_quote="secret",
            reason="Path traversal",
        ),
    ]

    result = verifier.verify(citations, root_dir=tmp_path, allowed_files={"app/service.py"})
    assert result.passed is False
    assert result.hallucination_rejected is True
    assert len(result.failures) == 2
    assert all(not c.verified for c in result.citations)


def test_out_of_bounds_line_and_fabricated_symbol_rejected(tmp_path: Path) -> None:
    _seed_file(tmp_path)
    verifier = EvidenceVerifier(line_tolerance=2)

    citations = [
        EvidenceCitation(
            file_path="app/service.py",
            start_line=1,
            end_line=99,
            symbol_or_quote="os.system",
            reason="Exceeds file length",
        ),
        EvidenceCitation(
            file_path="app/service.py",
            start_line=5,
            end_line=5,
            symbol_or_quote="subprocess.Popen",
            reason="Fabricated symbol not present in file",
        ),
    ]

    result = verifier.verify(citations, root_dir=tmp_path, allowed_files={"app/service.py"})
    assert result.passed is False
    assert result.hallucination_rejected is True
    assert len(result.failures) == 2
    assert "exceeds file" in result.failures[0]
    assert "not found" in result.failures[1]


def test_high_confidence_requires_non_empty_citations(tmp_path: Path) -> None:
    _seed_file(tmp_path)
    verifier = EvidenceVerifier()
    result = verifier.verify([], root_dir=tmp_path, require_non_empty=True)
    assert result.passed is False
    assert result.hallucination_rejected is True
