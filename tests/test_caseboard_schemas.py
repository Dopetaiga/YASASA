"""Tests for pure leaf caseboard_v1 schemas, limits, and Fail-Closed serialization."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from yasasa.caseboard.schemas import (
    CASEBOARD_SCHEMA_VERSION,
    MAX_ENTRY_SURFACES,
    MAX_HYPOTHESES,
    MAX_REVIEWED_HELPERS,
    MAX_TRUST_BOUNDARIES,
    AnchorRef,
    CaseboardReport,
    EntrySurface,
    HelperNote,
    HypothesisRecord,
    TrustBoundary,
    UnselectedSignal,
    serialize_caseboard,
)
from yasasa.security import RedactionError, Redactor, contains_unredacted_credential


def _hyp(idx: int, *, depth: int = 0, parent_id: str | None = None) -> HypothesisRecord:
    hid = f"{idx:016x}"
    return HypothesisRecord(
        id=hid,
        parent_id=parent_id,
        depth=depth,  # type: ignore[arg-type]
        title=f"Hypothesis {idx}",
        vuln_class="CWE-918:SSRF",
        origin="yasa" if depth == 0 else "pivot",
        planner_tier="high",
        priority=80,
        status="OPEN",
        attacker_premise="Caller controls target URL parameter",
        expected_failure="Outbound HTTP request reaches internal host",
        seed_files=["app/routes.py"],
        seed_anchors=[AnchorRef(file_path="app/routes.py", line_start=12, line_end=15)],
        dedup_file="app/routes.py",
        dedup_symbol=None,
        dedup_line_bucket=1,
    )


def test_caseboard_roundtrip_and_strict_limits() -> None:
    report = CaseboardReport(
        run_id="0123456789abcdef",
        repo_archetype="web_api",
        budget_profile="quota_a",
        entry_surfaces=[
            EntrySurface(
                id="e1",
                file_path="app/routes.py",
                line_start=1,
                line_end=10,
                kind="http_route",
                auth_note="no auth decorator",
            )
        ],
        trust_boundaries=[
            TrustBoundary(
                id="tb1",
                name="HTTP to Fetch",
                untrusted_source="query.url",
                privileged_sink="httpx.get",
                evidence_anchor=AnchorRef(file_path="app/routes.py", line_start=12, line_end=12),
            )
        ],
        reviewed_helpers=[
            HelperNote(
                file_path="app/net.py",
                symbol="fetch_url",
                verdict="unsafe_bypassable",
                summary="Follows redirects without IP allowlist.",
                line_start=5,
                line_end=25,
                last_referenced_seq=1,
            )
        ],
        hypotheses=[_hyp(1)],
        unselected_signals=[
            UnselectedSignal(
                source="sink_radar",
                file_path="app/other.py",
                line_start=40,
                vuln_class="CWE-22",
                reason="BELOW_PREFILTER_CUTOFF",
            )
        ],
    )
    encoded = report.model_dump_json()
    restored = CaseboardReport.model_validate_json(encoded, strict=True)
    assert restored == report
    assert restored.schema_version == CASEBOARD_SCHEMA_VERSION

    # Reject unknown fields (extra="forbid")
    with pytest.raises(ValidationError):
        CaseboardReport.model_validate({**report.model_dump(), "unexpected": 1})

    # Reject depth=2
    with pytest.raises(ValidationError):
        _hyp(2, depth=2, parent_id=f"{1:016x}")

    # Reject depth=1 without parent_id
    with pytest.raises(ValidationError):
        _hyp(3, depth=1, parent_id=None)

    # Reject hypotheses > 24
    with pytest.raises(ValidationError):
        CaseboardReport(
            run_id="r1",
            hypotheses=[_hyp(i) for i in range(MAX_HYPOTHESES + 1)],
        )

    # Reject entry_surfaces > 50, trust_boundaries > 20, reviewed_helpers > 50
    with pytest.raises(ValidationError):
        CaseboardReport(
            run_id="r1",
            entry_surfaces=[
                EntrySurface(id=f"e{i}", file_path="a.py", line_start=1, line_end=1, kind="route")
                for i in range(MAX_ENTRY_SURFACES + 1)
            ],
        )
    with pytest.raises(ValidationError):
        CaseboardReport(
            run_id="r1",
            trust_boundaries=[
                TrustBoundary(id=f"t{i}", name="n", untrusted_source="s", privileged_sink="k")
                for i in range(MAX_TRUST_BOUNDARIES + 1)
            ],
        )
    with pytest.raises(ValidationError):
        CaseboardReport(
            run_id="r1",
            reviewed_helpers=[
                HelperNote(
                    file_path="h.py",
                    symbol=f"fn{i}",
                    verdict="neutral",
                    summary="neutral helper",
                    line_start=1,
                    line_end=2,
                    last_referenced_seq=i,
                )
                for i in range(MAX_REVIEWED_HELPERS + 1)
            ],
        )


def test_serialize_caseboard_redacts_and_fails_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    report = CaseboardReport(
        run_id="abc123",
        reviewed_helpers=[
            HelperNote(
                file_path="app/auth.py",
                symbol="check",
                verdict="unsafe_bypassable",
                summary="Uses leaked sk-testsecret999999999999 token",
                line_start=1,
                line_end=5,
                last_referenced_seq=1,
            )
        ],
    )
    out = serialize_caseboard(report, extra_secrets=["sk-testsecret999999999999"])
    assert "sk-testsecret999999999999" not in out
    assert not contains_unredacted_credential(out, ["sk-testsecret999999999999"])

    def _boom(self: Redactor, value: str) -> str:
        raise RedactionError("forced redaction failure")

    monkeypatch.setattr(Redactor, "json_text", _boom)
    with pytest.raises(RedactionError):
        serialize_caseboard(report)


def test_sanitize_caseboard_clamps_redaction_expansion_without_partial_tokens() -> None:
    import re

    from yasasa.caseboard.schemas import sanitize_caseboard_report

    partial_re = re.compile(r"\[(?:R(?:E(?:D(?:A(?:C(?:T(?:E(?:D)?)?)?)?)?)?)?)?$")
    hyp = _hyp(1).model_copy(update={"title": "a" * 155 + " xy1"})
    note = HelperNote(
        file_path="app/auth.py",
        symbol="check",
        verdict="unsafe_bypassable",
        summary="x" * 290 + " api_key=1",
        line_start=1,
        line_end=2,
        last_referenced_seq=1,
    )
    report = CaseboardReport(run_id="r_clamp", reviewed_helpers=[note], hypotheses=[hyp])
    cleaned = sanitize_caseboard_report(report, extra_secrets=("xy1",))

    assert len(cleaned.reviewed_helpers[0].summary) <= 300
    assert len(cleaned.hypotheses[0].title) <= 160
    assert not partial_re.search(cleaned.reviewed_helpers[0].summary)
    assert not partial_re.search(cleaned.hypotheses[0].title)
    assert "xy1" not in cleaned.hypotheses[0].title

    encoded = serialize_caseboard(report, extra_secrets=("xy1",))
    assert not contains_unredacted_credential(encoded, ("xy1",))
    assert "[REDAC" not in encoded.replace("[REDACTED]", "")


def test_verdict_summary_accepts_1200_rejects_over_2000_and_clamps_to_2000() -> None:
    from yasasa.caseboard.schemas import MAX_VERDICT_SUMMARY_CHARS, sanitize_caseboard_report

    assert MAX_VERDICT_SUMMARY_CHARS == 2_000
    long_ok = _hyp(1).model_copy(update={"verdict_summary": "s" * 1_200})
    assert len(long_ok.verdict_summary or "") == 1_200

    with pytest.raises(ValidationError):
        HypothesisRecord.model_validate({**_hyp(2).model_dump(), "verdict_summary": "s" * 2_001})

    # Dynamic redaction clamp picks up max_length=2000
    expand_hyp = _hyp(3).model_copy(update={"verdict_summary": "s" * 1_995 + " xy1"})
    cleaned = sanitize_caseboard_report(
        CaseboardReport(run_id="r_vs", hypotheses=[expand_hyp]), extra_secrets=("xy1",)
    )
    vs = cleaned.hypotheses[0].verdict_summary or ""
    assert 1_990 <= len(vs) <= 2_000
    assert "xy1" not in vs


def test_dropped_early_stop_roundtrips_in_caseboard_v1() -> None:
    hyp = _hyp(9).model_copy(
        update={
            "status": "DROPPED_EARLY_STOP",
            "drop_reason": "Stopped after 3 consecutive DISPROVED hypotheses",
        }
    )
    report = CaseboardReport(
        run_id="0123456789abcdef",
        early_stopped=True,
        early_stop_reason="Stopped after 3 consecutive DISPROVED hypotheses",
        hypotheses=[hyp],
    )
    raw = serialize_caseboard(report)
    restored = CaseboardReport.model_validate_json(raw, strict=True)
    assert restored == report
    assert restored.schema_version == "caseboard_v1"
    assert restored.hypotheses[0].status == "DROPPED_EARLY_STOP"
