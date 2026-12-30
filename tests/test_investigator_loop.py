"""Tests for Stage 5 Investigator loop_v3, strict frozen enum isolation, and pivot mixing."""

from __future__ import annotations

import json
from pathlib import Path

import httpx

from yasasa.caseboard import AnchorRef, CaseboardStore
from yasasa.config import Endpoint, Settings
from yasasa.gateway import TieredModelGateway
from yasasa.models import AuditReport, AuditVerdict, NormalizedFinding
from yasasa.pipeline.investigator import (
    TERMINAL_HYPOTHESIS_TOOL,
    HypothesisInvestigator,
)
from yasasa.pipeline.scoped_budget import ScopedBudgetView
from yasasa.pipeline.verifier import EvidenceVerifier
from yasasa.runner.staging import create_staging_view
from yasasa.runtime_diagnostics import DiagnosticsCollector, RuntimeDiagnostics, capture
from yasasa.tools import StagingFileSandbox


def _tool_reply(calls: list[tuple[str, str, dict[str, object]]]) -> httpx.Response:
    return httpx.Response(
        200,
        json={
            "choices": [
                {
                    "message": {
                        "role": "assistant",
                        "content": None,
                        "tool_calls": [
                            {
                                "id": cid,
                                "type": "function",
                                "function": {"name": name, "arguments": json.dumps(args)},
                            }
                            for cid, name, args in calls
                        ],
                    },
                    "finish_reason": "tool_calls",
                }
            ],
            "usage": {"prompt_tokens": 50, "completion_tokens": 40, "total_tokens": 90},
        },
    )


def test_state_write_tools_excluded_from_frozen_enums(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "app").mkdir(parents=True)
    (repo / "app" / "routes.py").write_text(
        "def run_cmd(cmd):\n    return os.system(cmd)\n", encoding="utf-8"
    )
    (repo / "app" / "helper.py").write_text(
        "def sanitize(val):\n    return val\n", encoding="utf-8"
    )
    staging = create_staging_view(repo, excluded_dirs=(), allowed_extensions=(".py",))
    try:
        sandbox = StagingFileSandbox(staging.staging_dir, staging.model_accessible_files)
        store = CaseboardStore(
            run_id="0123456789abcdef", accessible_files=staging.model_accessible_files
        )
        hyp = store.add_initial_hypothesis(
            title="Command injection in run_cmd",
            vuln_class="CWE-78:CommandInjection",
            origin="yasa",
            planner_tier="critical",
            priority=95,
            attacker_premise="Untrusted cmd parameter reaches os.system",
            expected_failure="Arbitrary shell command executes",
            seed_files=["app/routes.py"],
            seed_anchors=[AnchorRef(file_path="app/routes.py", line_start=1, line_end=2)],
        )
        assert hyp is not None

        responses = iter(
            [
                # Turn 1: call record_helper_note + propose_hypothesis (NO terminal tool!)
                _tool_reply(
                    [
                        (
                            "c1",
                            "record_helper_note",
                            {
                                "file": "app/helper.py",
                                "symbol": "sanitize",
                                "verdict": "unsafe_bypassable",
                                "summary": "Pass-through helper performs no escaping.",
                                "line_start": 1,
                                "line_end": 2,
                            },
                        ),
                        (
                            "c2",
                            "propose_hypothesis",
                            {
                                "title": "Follow-up in helper",
                                "vuln_class": "CWE-20",
                                "planner_tier": "medium",
                                "attacker_premise": "Bypassed sanitizer",
                                "expected_failure": "Unvalidated data returned",
                                "seed_file": "app/helper.py",
                                "line_start": 1,
                                "line_end": 2,
                            },
                        ),
                    ]
                ),
                # Turn 2: call read_file_lines
                _tool_reply(
                    [
                        (
                            "c3",
                            "read_file_lines",
                            {"file_path": "app/routes.py", "start_line": 1, "end_line": 2},
                        )
                    ]
                ),
                # Turn 3: submit verdict
                _tool_reply(
                    [
                        (
                            "c4",
                            TERMINAL_HYPOTHESIS_TOOL,
                            {
                                "status": "CONFIRMED",
                                "confidence": 0.9,
                                "verdict_summary": "os.system executes caller cmd directly.",
                                "remediation_suggestion": "Use subprocess.run with shell=False.",
                                "evidence": [
                                    {
                                        "file_path": "app/routes.py",
                                        "start_line": 2,
                                        "end_line": 2,
                                        "symbol_or_quote": "return os.system(cmd)",
                                        "reason": "Direct sink execution",
                                    }
                                ],
                                "checklist": [],
                            },
                        )
                    ]
                ),
            ]
        )

        settings = Settings(
            strong=[Endpoint(base_url="http://127.0.0.1:9001/v1", model="strong-m")],  # type: ignore[arg-type]
            cache_path=tmp_path / "cache.db",
            max_llm_calls=10,
            max_total_tokens=20_000,
        )
        collector = DiagnosticsCollector("audit")
        with TieredModelGateway(
            settings,
            target=repo,
            transport=httpx.MockTransport(lambda _r: next(responses)),
            sleep=lambda _: None,
        ) as gw:
            hyp_budget = ScopedBudgetView(gw.budget, name="H1", max_tokens=10_000, max_calls=6)
            investigator = HypothesisInvestigator(gw, EvidenceVerifier(line_tolerance=2))
            with capture(collector):
                res = investigator.investigate(
                    store=store,
                    hypothesis=hyp,
                    sandbox=sandbox,
                    repo_fingerprint=staging.repo_fingerprint,
                    rule_bundle_hash="a" * 64,
                    hyp_budget=hyp_budget,
                )

        assert res.status == "CONFIRMED"
        assert res.verification_status == "PASSED"
        assert res.pivots_spawned == 1
        assert len(store.reviewed_helpers) == 1

        # 1. runtime_diagnostics.json 1.0 strictly validates & excludes state-write tools!
        diag = collector.build("0123456789abcdef", 10, 10)
        revalidated = RuntimeDiagnostics.model_validate_json(diag.model_dump_json(), strict=True)
        obs_names = [o.tool_name for o in revalidated.observations]
        assert obs_names == ["read_file_lines"]
        assert "record_helper_note" not in obs_names
        assert "propose_hypothesis" not in obs_names

        # 2. AuditReport 1.2 ToolTraceStep strictly validates & excludes state-write tools!
        trace_names = [t.tool_name for t in res.frozen_trace]
        assert "record_helper_note" not in trace_names
        assert "propose_hypothesis" not in trace_names
        assert "read_file_lines" in trace_names
        assert "submit_verdict" in trace_names

        # Smoke validate inside AuditVerdict
        verdict = AuditVerdict(
            finding_id=hyp.id,
            status="HIGH_CONFIDENCE",
            confidence=res.confidence,
            falsification_summary=res.verdict_summary,
            remediation_suggestion=res.remediation_suggestion,
            model_used=res.model_used,
            evidence=res.evidence,
            checklist=res.checklist,
            verification_status="PASSED",
            investigation_trace=res.frozen_trace,
        )
        assert verdict.investigation_trace == res.frozen_trace
        assert AuditReport.model_fields["findings"] is not None
        assert NormalizedFinding.model_fields["checker_id"] is not None
    finally:
        staging.cleanup()


def test_mixing_state_write_with_terminal_tool_rejected(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "app").mkdir(parents=True)
    (repo / "app" / "routes.py").write_text("x = 1\n", encoding="utf-8")
    staging = create_staging_view(repo, excluded_dirs=(), allowed_extensions=(".py",))
    try:
        sandbox = StagingFileSandbox(staging.staging_dir, staging.model_accessible_files)
        store = CaseboardStore(run_id="r1", accessible_files=staging.model_accessible_files)
        hyp = store.add_initial_hypothesis(
            title="Test mixing",
            vuln_class="CWE-20",
            origin="yasa",
            planner_tier="medium",
            priority=50,
            attacker_premise="p",
            expected_failure="e",
            seed_files=["app/routes.py"],
            seed_anchors=[AnchorRef(file_path="app/routes.py", line_start=1, line_end=1)],
        )
        assert hyp is not None

        mixed_reply = _tool_reply(
            [
                (
                    "c1",
                    "record_helper_note",
                    {
                        "file": "app/routes.py",
                        "symbol": "x",
                        "verdict": "neutral",
                        "summary": "simple var",
                        "line_start": 1,
                        "line_end": 1,
                    },
                ),
                (
                    "c2",
                    TERMINAL_HYPOTHESIS_TOOL,
                    {
                        "status": "DISPROVED",
                        "confidence": 0.9,
                        "verdict_summary": "Safe constant assignment.",
                        "remediation_suggestion": "No change needed.",
                        "evidence": [],
                        "checklist": [],
                    },
                ),
            ]
        )
        settings = Settings(
            strong=[Endpoint(base_url="http://127.0.0.1:9001/v1", model="strong-m")],  # type: ignore[arg-type]
            cache_path=tmp_path / "cache.db",
            max_llm_calls=5,
            max_total_tokens=10_000,
        )
        with TieredModelGateway(
            settings,
            target=repo,
            transport=httpx.MockTransport(lambda _r: mixed_reply),
            sleep=lambda _: None,
        ) as gw:
            hyp_budget = ScopedBudgetView(gw.budget, name="H1", max_tokens=5_000, max_calls=5)
            res = HypothesisInvestigator(gw, EvidenceVerifier()).investigate(
                store=store,
                hypothesis=hyp,
                sandbox=sandbox,
                repo_fingerprint=staging.repo_fingerprint,
                rule_bundle_hash="a" * 64,
                hyp_budget=hyp_budget,
            )
        assert res.status == "NEEDS_REVIEW"
        assert "Tool protocol violation" in (res.error_reason or "")
        assert store.reviewed_helpers == []  # Mixing rejected before execution
    finally:
        staging.cleanup()


def test_enclosing_investigate_budget_trip_marks_dropped_global_budget(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "app").mkdir(parents=True)
    (repo / "app" / "routes.py").write_text("x = 1\n", encoding="utf-8")
    staging = create_staging_view(repo, excluded_dirs=(), allowed_extensions=(".py",))
    try:
        sandbox = StagingFileSandbox(staging.staging_dir, staging.model_accessible_files)
        store = CaseboardStore(run_id="r_enc", accessible_files=staging.model_accessible_files)
        hyp = store.add_initial_hypothesis(
            title="Test enclosing cap",
            vuln_class="CWE-20",
            origin="yasa",
            planner_tier="medium",
            priority=50,
            attacker_premise="p",
            expected_failure="e",
            seed_files=["app/routes.py"],
            seed_anchors=[AnchorRef(file_path="app/routes.py", line_start=1, line_end=1)],
        )
        assert hyp is not None

        settings = Settings(
            strong=[Endpoint(base_url="http://127.0.0.1:9001/v1", model="strong-m")],  # type: ignore[arg-type]
            cache_path=tmp_path / "cache.db",
            max_llm_calls=10,
            max_total_tokens=20_000,
        )
        with TieredModelGateway(
            settings,
            target=repo,
            transport=httpx.MockTransport(lambda _r: httpx.Response(200)),
            sleep=lambda _: None,
        ) as gw:
            # Enclosing investigate budget has 0 calls remaining; single hyp has plenty.
            inv_budget = ScopedBudgetView(
                gw.budget, name="INVESTIGATE", max_tokens=10_000, max_calls=0
            )
            hyp_budget = ScopedBudgetView(gw.budget, name="H1", max_tokens=5_000, max_calls=5)
            res = HypothesisInvestigator(gw, EvidenceVerifier()).investigate(
                store=store,
                hypothesis=hyp,
                sandbox=sandbox,
                repo_fingerprint=staging.repo_fingerprint,
                rule_bundle_hash="a" * 64,
                hyp_budget=hyp_budget,
                investigate_budget=inv_budget,
            )
        assert res.status == "DROPPED_GLOBAL_BUDGET"
        assert res.global_budget_tripped is True
        assert gw.budget.budget_tripped is False
    finally:
        staging.cleanup()


def test_session_readonly_ms_records_tool_duration_and_long_verdict_summary(
    tmp_path: Path, monkeypatch: object
) -> None:
    import time

    import pytest
    from pydantic import ValidationError

    from yasasa.pipeline.investigator import HypothesisVerdictSubmission
    from yasasa.tools import ToolDispatcher

    # Verify verdict_summary accepts 1200 chars and rejects 2001
    ok_sub = HypothesisVerdictSubmission(
        status="DISPROVED",
        confidence=0.9,
        verdict_summary="v" * 1_200,
        remediation_suggestion="No action needed.",
    )
    assert len(ok_sub.verdict_summary) == 1_200
    with pytest.raises(ValidationError):
        HypothesisVerdictSubmission(
            status="DISPROVED",
            confidence=0.9,
            verdict_summary="v" * 2_001,
            remediation_suggestion="No action needed.",
        )

    repo = tmp_path / "repo"
    (repo / "app").mkdir(parents=True)
    (repo / "app" / "routes.py").write_text("x = 1\n", encoding="utf-8")
    staging = create_staging_view(repo, excluded_dirs=(), allowed_extensions=(".py",))
    try:
        sandbox = StagingFileSandbox(staging.staging_dir, staging.model_accessible_files)
        store = CaseboardStore(
            run_id="0123456789abcdef", accessible_files=staging.model_accessible_files
        )
        hyp = store.add_initial_hypothesis(
            title="Readonly timing test",
            vuln_class="CWE-20",
            origin="agent_map",
            planner_tier="medium",
            priority=50,
            attacker_premise="p",
            expected_failure="e",
            seed_files=["app/routes.py"],
            seed_anchors=[AnchorRef(file_path="app/routes.py", line_start=1, line_end=1)],
        )
        assert hyp is not None

        orig_exec = ToolDispatcher.execute_readonly

        def _slow_exec(self: ToolDispatcher, **kwargs: object) -> object:
            time.sleep(0.015)
            return orig_exec(self, **kwargs)  # type: ignore[arg-type]

        monkeypatch.setattr(ToolDispatcher, "execute_readonly", _slow_exec)  # type: ignore[attr-defined]

        replies = iter(
            [
                _tool_reply(
                    [
                        (
                            "c1",
                            "read_file_lines",
                            {"file_path": "app/routes.py", "start_line": 1, "end_line": 1},
                        )
                    ]
                ),
                _tool_reply(
                    [
                        (
                            "c2",
                            TERMINAL_HYPOTHESIS_TOOL,
                            {
                                "status": "DISPROVED",
                                "confidence": 0.9,
                                "verdict_summary": "x" * 1_000,
                                "remediation_suggestion": "No change needed.",
                                "evidence": [],
                                "checklist": [],
                            },
                        )
                    ]
                ),
            ]
        )
        settings = Settings(
            strong=[Endpoint(base_url="http://127.0.0.1:9001/v1", model="strong-m")],  # type: ignore[arg-type]
            cache_path=tmp_path / "cache.db",
            max_llm_calls=10,
            max_total_tokens=20_000,
        )
        collector = DiagnosticsCollector("audit")
        with TieredModelGateway(
            settings,
            target=repo,
            transport=httpx.MockTransport(lambda _r: next(replies)),
            sleep=lambda _: None,
        ) as gw:
            hyp_budget = ScopedBudgetView(gw.budget, name="H1", max_tokens=10_000, max_calls=6)
            with capture(collector):
                res = HypothesisInvestigator(gw, EvidenceVerifier()).investigate(
                    store=store,
                    hypothesis=hyp,
                    sandbox=sandbox,
                    repo_fingerprint=staging.repo_fingerprint,
                    rule_bundle_hash="a" * 64,
                    hyp_budget=hyp_budget,
                )
        assert res.status == "DISPROVED"
        diag = collector.build("0123456789abcdef", 50, 50)
        assert len(diag.sessions) == 1
        assert diag.sessions[0].readonly_ms >= 10
    finally:
        staging.cleanup()


def test_investigator_prompt_includes_generic_cwe88_rubric_and_pivot_nudge(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "repo"
    (repo / "app").mkdir(parents=True)
    (repo / "app" / "runner.py").write_text("def run(args): return args\n", encoding="utf-8")
    staging = create_staging_view(repo, excluded_dirs=(), allowed_extensions=(".py",))
    try:
        sandbox = StagingFileSandbox(staging.staging_dir, staging.model_accessible_files)
        store = CaseboardStore(run_id="r_rubric", accessible_files=staging.model_accessible_files)
        hyp = store.add_initial_hypothesis(
            title="CLI wrapper option handling",
            vuln_class="CWE-88",
            origin="sink_radar",
            planner_tier="high",
            priority=75,
            attacker_premise="Caller controls CLI arguments",
            expected_failure="Option injection in argv list",
            seed_files=["app/runner.py"],
            seed_anchors=[AnchorRef(file_path="app/runner.py", line_start=1, line_end=1)],
        )
        assert hyp is not None

        captured_prompts: list[str] = []

        def _handler(req: httpx.Request) -> httpx.Response:
            body = json.loads(req.content)
            captured_prompts.append(body["messages"][0]["content"])
            return _tool_reply(
                [
                    (
                        "c1",
                        TERMINAL_HYPOTHESIS_TOOL,
                        {
                            "status": "NEEDS_REVIEW",
                            "confidence": 0.6,
                            "verdict_summary": "Needs manual check of option separator.",
                            "remediation_suggestion": "Insert -- end-of-options separator.",
                            "evidence": [],
                            "checklist": [],
                        },
                    )
                ]
            )

        settings = Settings(
            strong=[Endpoint(base_url="http://127.0.0.1:9001/v1", model="strong-m")],  # type: ignore[arg-type]
            cache_path=tmp_path / "cache.db",
            max_llm_calls=5,
            max_total_tokens=10_000,
        )
        with TieredModelGateway(
            settings,
            target=repo,
            transport=httpx.MockTransport(_handler),
            sleep=lambda _: None,
        ) as gw:
            hyp_budget = ScopedBudgetView(gw.budget, name="H1", max_tokens=5_000, max_calls=5)
            res = HypothesisInvestigator(gw, EvidenceVerifier()).investigate(
                store=store,
                hypothesis=hyp,
                sandbox=sandbox,
                repo_fingerprint=staging.repo_fingerprint,
                rule_bundle_hash="a" * 64,
                hyp_budget=hyp_budget,
            )
        assert res.status == "NEEDS_REVIEW"
        assert len(captured_prompts) == 1
        prompt = captured_prompts[0]
        assert "CWE-88" in prompt
        assert "shell: true" in prompt
        assert "shell=False" in prompt
        assert "end-of-options `--`" in prompt
        assert "propose_hypothesis" in prompt
        assert "CVE-" not in prompt
    finally:
        staging.cleanup()
