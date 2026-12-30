"""Tests for deterministic source-anchored EvidenceVerifier."""

from __future__ import annotations

from pathlib import Path

from yasasa.models import EvidenceCitation
from yasasa.pipeline import EvidenceVerifier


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


def test_redacted_view_matching_and_multiline_alignment(tmp_path: Path) -> None:
    (tmp_path / "app").mkdir(parents=True, exist_ok=True)
    (tmp_path / "app" / "cfg.yaml").write_text(
        "service: demo\ndb_password: supersecretvalue\nport: 5432\n",
        encoding="utf-8",
    )
    verifier = EvidenceVerifier(line_tolerance=2)

    # Single-line redacted quote matches redacted window; "dbpassword" = 10 effective chars >= 8
    res = verifier.verify(
        [
            EvidenceCitation(
                file_path="app/cfg.yaml",
                start_line=2,
                end_line=2,
                symbol_or_quote="db_password: [REDACTED]",
                reason="Hardcoded DB password",
            )
        ],
        root_dir=tmp_path,
        allowed_files={"app/cfg.yaml"},
    )
    assert res.passed is True
    assert res.hollow_redacted is False
    assert res.hallucination_rejected is False
    assert res.citations[0].verified is True

    # Multi-line citation spanning redacted line also aligns with tool output
    multi = verifier.verify(
        [
            EvidenceCitation(
                file_path="app/cfg.yaml",
                start_line=1,
                end_line=3,
                symbol_or_quote="service: demo\ndb_password: [REDACTED]\nport: 5432",
                reason="Config block",
            )
        ],
        root_dir=tmp_path,
        allowed_files={"app/cfg.yaml"},
    )
    assert multi.passed is True
    assert multi.hollow_redacted is False


def test_hollow_redacted_evidence_only_triggers_when_quote_has_redacted_token(
    tmp_path: Path,
) -> None:
    (tmp_path / "app").mkdir(parents=True, exist_ok=True)
    (tmp_path / "app" / "auth.py").write_text(
        "\n".join(
            [
                "def check():",
                "    x = y",
                "    auth()",
                "    secret = 'superlongsecretvalue'",
                "    return",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    verifier = EvidenceVerifier(line_tolerance=2)

    # Short valid unredacted code lines MUST NOT be rejected!
    for ln, snippet in ((2, "x = y"), (3, "auth()"), (5, "return")):
        ok_res = verifier.verify(
            [
                EvidenceCitation(
                    file_path="app/auth.py",
                    start_line=ln,
                    end_line=ln,
                    symbol_or_quote=snippet,
                    reason="Valid short line",
                )
            ],
            root_dir=tmp_path,
            allowed_files={"app/auth.py"},
        )
        assert ok_res.passed is True, f"Short valid quote {snippet!r} falsely rejected"
        assert ok_res.hollow_redacted is False

    # Line containing [REDACTED] with < 8 effective chars remaining ("secret" = 6) -> hollow!
    hollow_res = verifier.verify(
        [
            EvidenceCitation(
                file_path="app/auth.py",
                start_line=4,
                end_line=4,
                symbol_or_quote="secret = '[REDACTED]'",
                reason="Hollow redacted quote",
            )
        ],
        root_dir=tmp_path,
        allowed_files={"app/auth.py"},
    )
    assert hollow_res.passed is False
    assert hollow_res.hollow_redacted is True
    assert hollow_res.hallucination_rejected is False
    assert "hollow redacted evidence" in hollow_res.failures[0]


def test_p1_6_unredacted_literal_redacted_marker_not_downgraded(tmp_path: Path) -> None:
    (tmp_path / "app").mkdir(parents=True, exist_ok=True)
    (tmp_path / "app" / "notes.py").write_text("# note: [REDACTED]\n", encoding="utf-8")
    verifier = EvidenceVerifier(line_tolerance=2)

    res = verifier.verify(
        [
            EvidenceCitation(
                file_path="app/notes.py",
                start_line=1,
                end_line=1,
                symbol_or_quote="[REDACTED]",
                reason="Literal marker in source",
            )
        ],
        root_dir=tmp_path,
        allowed_files={"app/notes.py"},
    )
    assert res.passed is True
    assert res.hollow_redacted is False
    assert res.citations[0].verified is True


def test_p2_failure_messages_redact_file_path(tmp_path: Path) -> None:
    (tmp_path / "app").mkdir(parents=True, exist_ok=True)
    secret_name = "app/sk-secretpath12345.py"
    (tmp_path / secret_name).write_text("x = 1\n", encoding="utf-8")
    verifier = EvidenceVerifier(line_tolerance=2)

    res = verifier.verify(
        [
            EvidenceCitation(
                file_path=secret_name,
                start_line=1,
                end_line=50,
                symbol_or_quote="x = 1",
                reason="Out of range",
            )
        ],
        root_dir=tmp_path,
        allowed_files={secret_name},
    )
    assert res.passed is False
    assert "sk-secretpath12345" not in res.failures[0]
    assert "[REDACTED]" in res.failures[0]


def test_p2_sandbox_access_error_redacted_in_verifier_failure(tmp_path: Path, monkeypatch) -> None:
    from yasasa.pipeline import verifier as verifier_mod
    from yasasa.tools.sandbox import SandboxAccessError

    verifier = EvidenceVerifier(line_tolerance=2)

    def _fail(*_args, **_kwargs):
        raise SandboxAccessError("DENIED_POLICY", "blocked sk-leak999999")

    monkeypatch.setattr(verifier_mod, "safe_read_file_bytes", _fail)
    res = verifier.verify(
        [
            EvidenceCitation(
                file_path="app/a.py",
                start_line=1,
                end_line=1,
                symbol_or_quote="x = 1",
                reason="Triggers SandboxAccessError",
            )
        ],
        root_dir=tmp_path,
        allowed_files={"app/a.py"},
    )
    assert res.passed is False
    assert "sk-leak999999" not in res.failures[0]
    assert "[REDACTED]" in res.failures[0]


def test_verifier_redacts_failure_quotes_and_propagates_redaction_error(tmp_path: Path) -> None:
    import pytest

    from yasasa.security import RedactionError

    _seed_file(tmp_path)
    verifier = EvidenceVerifier(line_tolerance=2)

    res = verifier.verify(
        [
            EvidenceCitation(
                file_path="app/service.py",
                start_line=5,
                end_line=5,
                symbol_or_quote="password = 'leaked_sentinel_123'",
                reason="Unmatched quote with secret",
            )
        ],
        root_dir=tmp_path,
        allowed_files={"app/service.py"},
    )
    assert res.passed is False
    assert "leaked_sentinel_123" not in res.failures[0]
    assert "[REDACTED]" in res.failures[0]

    def boom(_s: str) -> str:
        raise RedactionError("boom")

    with pytest.raises(RedactionError):
        verifier.verify(
            [
                EvidenceCitation(
                    file_path="app/service.py",
                    start_line=5,
                    end_line=5,
                    symbol_or_quote="nonexistent_quote",
                    reason="Triggers redactor",
                )
            ],
            root_dir=tmp_path,
            allowed_files={"app/service.py"},
            redact_text=boom,
        )


def test_verifier_matches_strict_json_redacted_verdict_quote(tmp_path: Path) -> None:
    from yasasa.security.redaction import Redactor

    (tmp_path / "oauth_proxy").mkdir(parents=True, exist_ok=True)
    (tmp_path / "oauth_proxy" / "proxy.py").write_text(
        "async def refresh():\n"
        "    return await client.refresh_token(\n"
        "        refresh_token=upstream_refresh_token,\n"
        "    )\n"
        "    token=raw_value\n",
        encoding="utf-8",
    )
    redactor = Redactor(())
    raw_quote = "return await client.refresh_token(\n        refresh_token=upstream_refresh_token,"
    # submit_verdict is redacted with file_path=None by gateway.redact_json_text()
    strict_quote = redactor.text(raw_quote)
    assert "[REDACTED]" in strict_quote
    # File-aware redaction preserves the variable reference
    assert "[REDACTED]" not in redactor.text(raw_quote, file_path="oauth_proxy/proxy.py")

    verifier = EvidenceVerifier(line_tolerance=2)
    res = verifier.verify(
        [
            EvidenceCitation(
                file_path="oauth_proxy/proxy.py",
                start_line=2,
                end_line=3,
                symbol_or_quote=strict_quote,
                reason="Strict redacted verdict quote matches strict window",
            )
        ],
        root_dir=tmp_path,
        allowed_files={"oauth_proxy/proxy.py"},
        redact_text=redactor.text,
        redact_file_text=lambda s, fp: redactor.text(s, file_path=fp),
    )
    assert res.passed is True
    assert res.hollow_redacted is False

    hollow = verifier.verify(
        [
            EvidenceCitation(
                file_path="oauth_proxy/proxy.py",
                start_line=5,
                end_line=5,
                symbol_or_quote="token=[REDACTED]",
                reason="Hollow redacted quote must still fail",
            )
        ],
        root_dir=tmp_path,
        allowed_files={"oauth_proxy/proxy.py"},
        redact_text=redactor.text,
        redact_file_text=lambda s, fp: redactor.text(s, file_path=fp),
    )
    assert hollow.passed is False
    assert hollow.hollow_redacted is True


def test_tool_dispatcher_tracks_empty_result_counts(tmp_path: Path) -> None:
    from yasasa.tools import StagingFileSandbox, ToolDispatcher

    (tmp_path / "app").mkdir(parents=True, exist_ok=True)
    (tmp_path / "app" / "mod.py").write_text("x = 1\n", encoding="utf-8")
    (tmp_path / "package.json").write_text('{"name":"demo"}\n', encoding="utf-8")
    sandbox = StagingFileSandbox(tmp_path, {"app/mod.py", "package.json"})
    dispatcher = ToolDispatcher(sandbox, deduplicate=False)

    res1 = dispatcher.execute_readonly(
        step_index=1,
        tool_call_id="c1",
        tool_name="search_code",
        arguments={"query": "does_not_exist_xyz"},
    )
    assert res1.trace_step.ok is True
    assert res1.trace_step.item_count == 0

    res2 = dispatcher.execute_readonly(
        step_index=2,
        tool_call_id="c2",
        tool_name="read_symbol_definition",
        arguments={"symbol": "missing_symbol"},
    )
    assert res2.trace_step.status_code == "NOT_FOUND"
    assert dispatcher.empty_result_counts == {
        "search_code": 1,
        "read_symbol_definition": 1,
    }


def test_audit_pipeline_exposes_visibility_metrics_without_mutating_diagnostics(
    tmp_path: Path,
) -> None:
    from yasasa.config import Settings
    from yasasa.pipeline import AuditPipeline
    from yasasa.pipeline.state_machine import VisibilityMetrics

    pipeline = AuditPipeline(Settings())
    assert isinstance(pipeline.last_visibility_metrics, VisibilityMetrics)
    assert pipeline.last_visibility_metrics.staging_excluded_source_files == 0
    assert pipeline.last_visibility_metrics.tool_empty_result_counts == {}
    assert pipeline.last_visibility_metrics.redacted_lines_count == 0
    assert pipeline.last_visibility_metrics.redacted_files_count == 0
