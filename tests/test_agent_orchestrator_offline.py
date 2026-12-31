"""Offline end-to-end tests for AgentOrchestrator, early stop, VERIFY, FALSIFIER & cache keys."""

from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest

from yasasa.caseboard import AnchorRef, CaseboardStore
from yasasa.config import Endpoint, Settings
from yasasa.gateway import CacheContext, TieredModelGateway
from yasasa.models import EvidenceCitation, NormalizedFinding
from yasasa.pipeline.agent_critic import BoundedCriticAgent
from yasasa.pipeline.agent_orchestrator import run_agent_investigation_stages
from yasasa.pipeline.falsifier import run_falsifier_pass
from yasasa.pipeline.investigator import (
    TERMINAL_HYPOTHESIS_TOOL,
    HypothesisInvestigationResult,
    build_hypothesis_cache_key,
)
from yasasa.pipeline.scoped_budget import QuotaAllocation, ScopedBudgetView
from yasasa.pipeline.verifier import EvidenceVerifier
from yasasa.runner.staging import create_staging_view
from yasasa.tools import StagingFileSandbox


def _submit(status: str, summary: str, quote: str | None = None) -> httpx.Response:
    evidence = (
        [
            {
                "file_path": "app/f.py",
                "start_line": 1,
                "end_line": 1,
                "symbol_or_quote": quote,
                "reason": "anchored quote",
            }
        ]
        if quote
        else []
    )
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
                                "id": "sub_1",
                                "type": "function",
                                "function": {
                                    "name": TERMINAL_HYPOTHESIS_TOOL,
                                    "arguments": json.dumps(
                                        {
                                            "status": status,
                                            "confidence": 0.85,
                                            "verdict_summary": summary,
                                            "remediation_suggestion": "Apply strict allowlist.",
                                            "evidence": evidence,
                                            "checklist": [],
                                        }
                                    ),
                                },
                            }
                        ],
                    },
                    "finish_reason": "tool_calls",
                }
            ],
            "usage": {"prompt_tokens": 30, "completion_tokens": 20, "total_tokens": 50},
        },
    )


def _setup_findings(n: int) -> list[NormalizedFinding]:
    return [
        NormalizedFinding(
            finding_id=f"{i + 1:016x}",
            checker_id="taint_flow_python_input",
            rule_name=f"r{i}",
            cwe_tag="CWE-78:CommandInjection",
            entrypoint_file=f"app/f{i}.py",
            entrypoint_func=f"fn{i}",
            entrypoint_attr="HTTP",
            sink_file=f"app/f{i}.py",
            sink_line=1,
            hops=[],
        )
        for i in range(n)
    ]


def test_early_stop_after_three_consecutive_disproved_and_no_early_stop(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "app").mkdir(parents=True)
    for i in range(5):
        (repo / "app" / f"f{i}.py").write_text("x = 1\n", encoding="utf-8")
    staging = create_staging_view(repo, excluded_dirs=(), allowed_extensions=(".py",))
    try:
        sandbox = StagingFileSandbox(staging.staging_dir, staging.model_accessible_files)
        findings = _setup_findings(5)

        # Case 1: early_stop_disproved=True stops after 3 DISPROVED
        store1 = CaseboardStore(run_id="r1", accessible_files=staging.model_accessible_files)
        settings1 = Settings(
            audit_profile="agent",
            early_stop_disproved=True,
            strong=[Endpoint(base_url="http://127.0.0.1:9001/v1", model="strong-m")],  # type: ignore[arg-type]
            cache_path=tmp_path / "c1.db",
            max_llm_calls=40,
            max_total_tokens=100_000,
        )
        call_idx = 0

        def _handler(_req: httpx.Request) -> httpx.Response:
            nonlocal call_idx
            call_idx += 1
            if call_idx == 1:
                # Planner response
                return httpx.Response(
                    200,
                    json={
                        "choices": [
                            {
                                "message": {
                                    "role": "assistant",
                                    "content": json.dumps(
                                        {
                                            "hypotheses": [
                                                {
                                                    "title": f"H{i}",
                                                    "vuln_class": "CWE-78",
                                                    "origin": "yasa",
                                                    "planner_tier": "high",
                                                    "attacker_premise": "p",
                                                    "expected_failure": "e",
                                                    "seed_file": f"app/f{i}.py",
                                                    "line_start": 1,
                                                    "line_end": 1,
                                                    "source_ids": [
                                                        f"ch_a:{findings[i].finding_id}"
                                                    ],
                                                }
                                                for i in range(5)
                                            ],
                                            "unselected": [],
                                        }
                                    ),
                                },
                                "finish_reason": "stop",
                            }
                        ],
                        "usage": {
                            "prompt_tokens": 50,
                            "completion_tokens": 50,
                            "total_tokens": 100,
                        },
                    },
                )
            return _submit("DISPROVED", "Verified safe static constant.")

        quota = QuotaAllocation.compute(
            total_tokens=100_000, total_calls=40, enable_falsifier=False
        )
        with TieredModelGateway(
            settings1,
            target=repo,
            transport=httpx.MockTransport(_handler),
            sleep=lambda _: None,
        ) as gw:
            out1 = run_agent_investigation_stages(
                settings=settings1,
                store=store1,
                gateway=gw,
                sandbox=sandbox,
                verifier=EvidenceVerifier(),
                repo_fingerprint=staging.repo_fingerprint,
                rule_bundle_hash="a" * 64,
                findings=findings,
                signals=(),
                quota=quota,
            )
        assert out1.caseboard_report.early_stopped is True
        assert sum(1 for h in out1.caseboard_report.hypotheses if h.status == "DISPROVED") == 3
        assert (
            sum(1 for h in out1.caseboard_report.hypotheses if h.status == "DROPPED_EARLY_STOP")
            == 2
        )
        assert all(
            h.drop_reason
            for h in out1.caseboard_report.hypotheses
            if h.status == "DROPPED_EARLY_STOP"
        )

        # Case 2: early_stop_disproved=False investigates all 5
        store2 = CaseboardStore(run_id="r2", accessible_files=staging.model_accessible_files)
        settings2 = settings1.model_copy(
            update={"early_stop_disproved": False, "cache_path": tmp_path / "c2.db"}
        )
        call_idx = 0
        with TieredModelGateway(
            settings2,
            target=repo,
            transport=httpx.MockTransport(_handler),
            sleep=lambda _: None,
        ) as gw:
            out2 = run_agent_investigation_stages(
                settings=settings2,
                store=store2,
                gateway=gw,
                sandbox=sandbox,
                verifier=EvidenceVerifier(),
                repo_fingerprint=staging.repo_fingerprint,
                rule_bundle_hash="a" * 64,
                findings=findings,
                signals=(),
                quota=quota,
            )
        assert out2.caseboard_report.early_stopped is False
        assert sum(1 for h in out2.caseboard_report.hypotheses if h.status == "DISPROVED") == 5
    finally:
        staging.cleanup()


def test_falsifier_reviews_only_confirmed_and_timeout_keeps_needs_review(tmp_path: Path) -> None:
    store = CaseboardStore(run_id="r1")
    h1 = store.add_initial_hypothesis(
        title="C1",
        vuln_class="CWE-78",
        origin="yasa",
        planner_tier="critical",
        priority=95,
        attacker_premise="p",
        expected_failure="e",
        seed_files=["a.py"],
        seed_anchors=[AnchorRef(file_path="a.py", line_start=1, line_end=1)],
    )
    h2 = store.add_initial_hypothesis(
        title="C2",
        vuln_class="CWE-78",
        origin="yasa",
        planner_tier="critical",
        priority=94,
        attacker_premise="p",
        expected_failure="e",
        seed_files=["b.py"],
        seed_anchors=[AnchorRef(file_path="b.py", line_start=1, line_end=1)],
    )
    h3 = store.add_initial_hypothesis(
        title="R1",
        vuln_class="CWE-78",
        origin="yasa",
        planner_tier="high",
        priority=70,
        attacker_premise="p",
        expected_failure="e",
        seed_files=["c.py"],
        seed_anchors=[AnchorRef(file_path="c.py", line_start=1, line_end=1)],
    )
    assert h1 and h2 and h3

    results = [
        HypothesisInvestigationResult(
            hypothesis_id=h1.id,
            status="CONFIRMED",
            confidence=0.9,
            verdict_summary="bad",
            remediation_suggestion="fix",
            evidence=[
                EvidenceCitation(
                    file_path="a.py",
                    start_line=1,
                    end_line=1,
                    symbol_or_quote="os.system(cmd)",
                    reason="sink",
                    verified=True,
                )
            ],
            verification_status="PASSED",
        ),
        HypothesisInvestigationResult(
            hypothesis_id=h2.id,
            status="CONFIRMED",
            confidence=0.85,
            verdict_summary="bad2",
            remediation_suggestion="fix",
            verification_status="PASSED",
        ),
        HypothesisInvestigationResult(
            hypothesis_id=h3.id,
            status="NEEDS_REVIEW",
            confidence=0.4,
            verdict_summary="unclear",
        ),
    ]

    seen_titles: list[str] = []

    def _handler(req: httpx.Request) -> httpx.Response:
        msg_text = json.loads(req.content)["messages"][0]["content"]
        for label in ("C1", "C2", "R1"):
            if f'"title": "{label}"' in msg_text and label not in seen_titles:
                seen_titles.append(label)
        if '"title": "C1"' in msg_text:
            return httpx.Response(
                200,
                json={
                    "choices": [
                        {
                            "message": {
                                "role": "assistant",
                                "content": json.dumps(
                                    {
                                        "still_confirmed": True,
                                        "reason": "No barrier",
                                        "confidence": 0.92,
                                    }
                                ),
                            },
                            "finish_reason": "stop",
                        }
                    ],
                    "usage": {"prompt_tokens": 20, "completion_tokens": 10, "total_tokens": 30},
                },
            )
        raise httpx.ReadTimeout("timeout on 2nd confirmed")

    settings = Settings(
        strong=[Endpoint(base_url="http://127.0.0.1:9001/v1", model="strong-m")],  # type: ignore[arg-type]
        cache_path=tmp_path / "c.db",
        max_llm_calls=10,
        max_total_tokens=20_000,
    )
    with TieredModelGateway(
        settings,
        target=tmp_path / "repo",
        transport=httpx.MockTransport(_handler),
        sleep=lambda _: None,
    ) as gw:
        fal_budget = ScopedBudgetView(gw.budget, name="FALSIFIER", max_tokens=5_000, max_calls=5)
        out = run_falsifier_pass(
            gw,
            hypotheses_by_id={h.id: h for h in store.hypotheses},
            results=results,
            falsifier_budget=fal_budget,
        )

    assert seen_titles == ["C1", "C2"]  # NEEDS_REVIEW (R1) skipped!
    assert out[0].status == "CONFIRMED"
    assert out[1].status == "NEEDS_REVIEW"  # Timeout keeps NEEDS_REVIEW
    assert out[2].status == "NEEDS_REVIEW"


def test_extra_cache_parts_isolates_agent_digest_and_preserves_default(tmp_path: Path) -> None:
    store = CaseboardStore(run_id="r1")
    hyp = store.add_initial_hypothesis(
        title="H1",
        vuln_class="CWE-918",
        origin="yasa",
        planner_tier="high",
        priority=80,
        attacker_premise="p",
        expected_failure="e",
        seed_files=["app/f.py"],
        seed_anchors=[AnchorRef(file_path="app/f.py", line_start=1, line_end=1)],
    )
    assert hyp is not None
    settings = Settings(
        strong=[Endpoint(base_url="http://127.0.0.1:9001/v1", model="strong-m")],  # type: ignore[arg-type]
        cache_path=tmp_path / "c.db",
    )
    with TieredModelGateway(
        settings,
        target=tmp_path / "repo",
        transport=httpx.MockTransport(lambda _r: httpx.Response(200)),
    ) as gw:
        verifier = EvidenceVerifier()
        k1, _ = build_hypothesis_cache_key(
            gw,
            repo_fingerprint="fp",
            rule_bundle_hash="rh",
            hypothesis=hyp,
            digest_text="<caseboard_digest>A</caseboard_digest>",
            initial_messages=[{"role": "user", "content": "same"}],
            tools_all=[],
            max_steps=10,
            max_readonly_calls_per_turn=8,
            enable_fast_locator=False,
            locator_max_steps=4,
            offline=True,
            max_output_tokens=2048,
        )
        k2, _ = build_hypothesis_cache_key(
            gw,
            repo_fingerprint="fp",
            rule_bundle_hash="rh",
            hypothesis=hyp,
            digest_text="<caseboard_digest>B</caseboard_digest>",
            initial_messages=[{"role": "user", "content": "same"}],
            tools_all=[],
            max_steps=10,
            max_readonly_calls_per_turn=8,
            enable_fast_locator=False,
            locator_max_steps=4,
            offline=True,
            max_output_tokens=2048,
        )
        k_tok8192, _ = build_hypothesis_cache_key(
            gw,
            repo_fingerprint="fp",
            rule_bundle_hash="rh",
            hypothesis=hyp,
            digest_text="<caseboard_digest>A</caseboard_digest>",
            initial_messages=[{"role": "user", "content": "same"}],
            tools_all=[],
            max_steps=10,
            max_readonly_calls_per_turn=8,
            enable_fast_locator=False,
            locator_max_steps=4,
            offline=True,
            max_output_tokens=8192,
        )
        k_ep_false, _ = build_hypothesis_cache_key(
            gw,
            repo_fingerprint="fp",
            rule_bundle_hash="rh",
            hypothesis=hyp,
            digest_text="<caseboard_digest>A</caseboard_digest>",
            initial_messages=[{"role": "user", "content": "same"}],
            tools_all=[],
            max_steps=10,
            max_readonly_calls_per_turn=8,
            enable_fast_locator=False,
            locator_max_steps=4,
            offline=True,
            max_output_tokens=2048,
            include_entrypoints=False,
        )
        k_ep_true, _ = build_hypothesis_cache_key(
            gw,
            repo_fingerprint="fp",
            rule_bundle_hash="rh",
            hypothesis=hyp,
            digest_text="<caseboard_digest>A</caseboard_digest>",
            initial_messages=[{"role": "user", "content": "same"}],
            tools_all=[],
            max_steps=10,
            max_readonly_calls_per_turn=8,
            enable_fast_locator=False,
            locator_max_steps=4,
            offline=True,
            max_output_tokens=2048,
            include_entrypoints=True,
        )
        assert k1 != k2
        assert k1 != k_tok8192
        assert k1 == k_ep_false
        assert k1 != k_ep_true

        # Default mode extra_cache_parts=None is unchanged and matches explicit helper
        from yasasa.pipeline.agent_critic import build_critic_cache_key

        critic = BoundedCriticAgent(gw, verifier, offline=True, max_output_tokens=2048)
        ctx = CacheContext(
            repo_fingerprint="fp",
            rule_bundle_hash="rh",
            finding_id="f1",
            stage="CRITIC_AGENT",
            playbook_hash="pb",
            schema_version="1.2",
        )
        def_a, _ = critic._build_cache_key(
            ctx, [{"role": "user", "content": "same"}], [], locator_active=False
        )
        def_b, _ = critic._build_cache_key(
            ctx,
            [{"role": "user", "content": "same"}],
            [],
            locator_active=False,
            extra_cache_parts=None,
        )
        def_c, _ = build_critic_cache_key(
            gw,
            ctx,
            [{"role": "user", "content": "same"}],
            [],
            max_steps=critic.max_steps,
            max_readonly_calls_per_turn=critic.max_readonly_calls_per_turn,
            enable_fast_locator=critic.enable_fast_locator,
            locator_max_steps=critic.locator_max_steps,
            locator_active=False,
            max_output_tokens=2048,
        )
        assert def_a == def_b == def_c


def test_zero_token_verify_downgrades_hollow_redacted_quote(tmp_path: Path) -> None:
    from yasasa.pipeline.agent_orchestrator import _deterministic_verify_pass

    repo = tmp_path / "repo"
    (repo / "app").mkdir(parents=True)
    secret_val = "sk-abc1234567890123456789"
    (repo / "app" / "f.py").write_text(f"API_KEY = '{secret_val}'\n", encoding="utf-8")
    staging = create_staging_view(repo, excluded_dirs=(), allowed_extensions=(".py",))
    try:
        sandbox = StagingFileSandbox(staging.staging_dir, staging.model_accessible_files)
        raw_res = HypothesisInvestigationResult(
            hypothesis_id="0" * 16,
            status="CONFIRMED",
            confidence=0.9,
            verdict_summary="Hardcoded key suspected",
            remediation_suggestion="Load from env",
            evidence=[
                EvidenceCitation(
                    file_path="app/f.py",
                    start_line=1,
                    end_line=1,
                    symbol_or_quote="[REDACTED]",
                    reason="redacted line",
                    verified=False,
                )
            ],
            verification_status="PASSED",
        )
        out = _deterministic_verify_pass(EvidenceVerifier(), sandbox, None, [raw_res])
        assert out[0].status == "NEEDS_REVIEW"
        assert out[0].verification_status == "FAILED"
        assert out[0].hollow_redacted_downgrade is True
    finally:
        staging.cleanup()


def test_pivot_resets_consecutive_disproved_early_stop(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "app").mkdir(parents=True)
    for i in range(4):
        (repo / "app" / f"f{i}.py").write_text("x = 1\n", encoding="utf-8")
    (repo / "app" / "pivot.py").write_text("y = 2\n", encoding="utf-8")
    staging = create_staging_view(repo, excluded_dirs=(), allowed_extensions=(".py",))
    try:
        sandbox = StagingFileSandbox(staging.staging_dir, staging.model_accessible_files)
        store = CaseboardStore(run_id="r_piv", accessible_files=staging.model_accessible_files)
        findings = _setup_findings(4)
        settings = Settings(
            audit_profile="agent",
            early_stop_disproved=True,
            strong=[Endpoint(base_url="http://127.0.0.1:9001/v1", model="strong-m")],  # type: ignore[arg-type]
            cache_path=tmp_path / "cp.db",
            max_llm_calls=40,
            max_total_tokens=100_000,
        )
        quota = QuotaAllocation.compute(
            total_tokens=100_000, total_calls=40, enable_falsifier=False
        )
        turn_count = 0

        def _handler(_req: httpx.Request) -> httpx.Response:
            nonlocal turn_count
            turn_count += 1
            if turn_count == 1:
                return httpx.Response(
                    200,
                    json={
                        "choices": [
                            {
                                "message": {
                                    "role": "assistant",
                                    "content": json.dumps(
                                        {
                                            "hypotheses": [
                                                {
                                                    "title": f"H{i}",
                                                    "vuln_class": "CWE-78",
                                                    "origin": "yasa",
                                                    "planner_tier": "high",
                                                    "attacker_premise": "p",
                                                    "expected_failure": "e",
                                                    "seed_file": f"app/f{i}.py",
                                                    "line_start": 1,
                                                    "line_end": 1,
                                                    "source_ids": [
                                                        f"ch_a:{findings[i].finding_id}"
                                                    ],
                                                }
                                                for i in range(4)
                                            ],
                                            "unselected": [],
                                        }
                                    ),
                                },
                                "finish_reason": "stop",
                            }
                        ],
                        "usage": {"prompt_tokens": 20, "completion_tokens": 20, "total_tokens": 40},
                    },
                )
            # On the 3rd hypothesis (call 4), spawn a pivot BEFORE submitting DISPROVED!
            if turn_count == 4:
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
                                            "id": "piv_1",
                                            "type": "function",
                                            "function": {
                                                "name": "propose_hypothesis",
                                                "arguments": json.dumps(
                                                    {
                                                        "title": "Pivot H",
                                                        "vuln_class": "CWE-22",
                                                        "planner_tier": "critical",
                                                        "attacker_premise": "p",
                                                        "expected_failure": "e",
                                                        "seed_file": "app/pivot.py",
                                                        "line_start": 1,
                                                        "line_end": 1,
                                                    }
                                                ),
                                            },
                                        }
                                    ],
                                },
                                "finish_reason": "tool_calls",
                            }
                        ],
                        "usage": {"prompt_tokens": 20, "completion_tokens": 20, "total_tokens": 40},
                    },
                )
            return _submit("DISPROVED", "Verified safe.")

        with TieredModelGateway(
            settings,
            target=repo,
            transport=httpx.MockTransport(_handler),
            sleep=lambda _: None,
        ) as gw:
            out = run_agent_investigation_stages(
                settings=settings,
                store=store,
                gateway=gw,
                sandbox=sandbox,
                verifier=EvidenceVerifier(),
                repo_fingerprint=staging.repo_fingerprint,
                rule_bundle_hash="a" * 64,
                findings=findings,
                signals=(),
                quota=quota,
            )
        # Because turn 4 spawned a pivot, H3's DISPROVED did NOT trigger early stop after H3;
        # the loop continued and picked up the pivot + H4!
        assert any(h.origin == "pivot" for h in out.caseboard_report.hypotheses)
        assert sum(1 for h in out.caseboard_report.hypotheses if h.status == "DISPROVED") >= 4
    finally:
        staging.cleanup()


def test_dropped_single_cap_resets_consecutive_disproved_streak(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from yasasa.pipeline import agent_orchestrator

    repo = tmp_path / "repo"
    (repo / "app").mkdir(parents=True)
    for i in range(4):
        (repo / "app" / f"f{i}.py").write_text("x = 1\n", encoding="utf-8")
    staging = create_staging_view(repo, excluded_dirs=(), allowed_extensions=(".py",))
    try:
        sandbox = StagingFileSandbox(staging.staging_dir, staging.model_accessible_files)
        store = CaseboardStore(run_id="r_cap", accessible_files=staging.model_accessible_files)
        findings = _setup_findings(4)
        settings = Settings(
            audit_profile="agent",
            early_stop_disproved=True,
            strong=[Endpoint(base_url="http://127.0.0.1:9001/v1", model="strong-m")],  # type: ignore[arg-type]
            cache_path=tmp_path / "ccap.db",
            max_llm_calls=40,
            max_total_tokens=100_000,
        )
        quota = QuotaAllocation.compute(
            total_tokens=100_000, total_calls=40, enable_falsifier=False
        )
        seq = iter(["DISPROVED", "DISPROVED", "DROPPED_SINGLE_CAP", "DISPROVED"])

        def _fake_investigate(
            _self: object, *, hypothesis: object, **_kwargs: object
        ) -> HypothesisInvestigationResult:
            st = next(seq)
            return HypothesisInvestigationResult(
                hypothesis_id=hypothesis.id,  # type: ignore[attr-defined]
                status=st,  # type: ignore[arg-type]
                verdict_summary="fake",
                error_reason="cap" if st == "DROPPED_SINGLE_CAP" else None,
            )

        monkeypatch.setattr(
            agent_orchestrator.HypothesisInvestigator, "investigate", _fake_investigate
        )

        def _planner_handler(_req: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200,
                json={
                    "choices": [
                        {
                            "message": {
                                "role": "assistant",
                                "content": json.dumps(
                                    {
                                        "hypotheses": [
                                            {
                                                "title": f"H{i}",
                                                "vuln_class": "CWE-78",
                                                "origin": "yasa",
                                                "planner_tier": "high",
                                                "attacker_premise": "p",
                                                "expected_failure": "e",
                                                "seed_file": f"app/f{i}.py",
                                                "line_start": 1,
                                                "line_end": 1,
                                                "source_ids": [f"ch_a:{findings[i].finding_id}"],
                                            }
                                            for i in range(4)
                                        ],
                                        "unselected": [],
                                    }
                                ),
                            },
                            "finish_reason": "stop",
                        }
                    ],
                    "usage": {"prompt_tokens": 20, "completion_tokens": 20, "total_tokens": 40},
                },
            )

        with TieredModelGateway(
            settings,
            target=repo,
            transport=httpx.MockTransport(_planner_handler),
            sleep=lambda _: None,
        ) as gw:
            out = run_agent_investigation_stages(
                settings=settings,
                store=store,
                gateway=gw,
                sandbox=sandbox,
                verifier=EvidenceVerifier(),
                repo_fingerprint=staging.repo_fingerprint,
                rule_bundle_hash="a" * 64,
                findings=findings,
                signals=(),
                quota=quota,
            )
        assert out.caseboard_report.early_stopped is False
        assert sum(1 for h in out.caseboard_report.hypotheses if h.status == "DISPROVED") == 3
        assert (
            sum(1 for h in out.caseboard_report.hypotheses if h.status == "DROPPED_SINGLE_CAP") == 1
        )
    finally:
        staging.cleanup()


def test_agent_map_disproved_streak_does_not_early_stop_with_open_instrumented(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from yasasa.pipeline import agent_orchestrator
    from yasasa.pipeline.hypothesis_planner import PlannerOutcome

    repo = tmp_path / "repo"
    (repo / "app").mkdir(parents=True)
    for i in range(4):
        (repo / "app" / f"f{i}.py").write_text("x = 1\n", encoding="utf-8")
    staging = create_staging_view(repo, excluded_dirs=(), allowed_extensions=(".py",))
    try:
        sandbox = StagingFileSandbox(staging.staging_dir, staging.model_accessible_files)
        settings = Settings(
            audit_profile="agent",
            early_stop_disproved=True,
            strong=[Endpoint(base_url="http://127.0.0.1:9001/v1", model="strong-m")],  # type: ignore[arg-type]
            cache_path=tmp_path / "ces.db",
            max_llm_calls=40,
            max_total_tokens=100_000,
        )
        quota = QuotaAllocation.compute(
            total_tokens=100_000, total_calls=40, enable_falsifier=False
        )

        # Case A: 3 high-priority agent_map DISPROVED + 1 remaining OPEN sink_radar -> DO NOT stop
        store_a = CaseboardStore(run_id="r_a", accessible_files=staging.model_accessible_files)
        for i in range(3):
            store_a.add_initial_hypothesis(
                title=f"Map {i}",
                vuln_class="CWE-20",
                origin="agent_map",
                planner_tier="high",
                priority=90 - i,
                attacker_premise="p",
                expected_failure="e",
                seed_files=[f"app/f{i}.py"],
                seed_anchors=[AnchorRef(file_path=f"app/f{i}.py", line_start=1, line_end=1)],
            )
        store_a.add_initial_hypothesis(
            title="Sink lead",
            vuln_class="CWE-78",
            origin="sink_radar",
            planner_tier="high",
            priority=70,
            attacker_premise="p",
            expected_failure="e",
            seed_files=["app/f3.py"],
            seed_anchors=[AnchorRef(file_path="app/f3.py", line_start=1, line_end=1)],
        )

        def _fake_plan(_self: object, **_kwargs: object) -> PlannerOutcome:
            return PlannerOutcome(enqueued=(), unselected=())

        def _fake_disprove(
            _self: object, *, hypothesis: object, **_kwargs: object
        ) -> HypothesisInvestigationResult:
            return HypothesisInvestigationResult(
                hypothesis_id=hypothesis.id,  # type: ignore[attr-defined]
                status="DISPROVED",
                verdict_summary="disproved",
            )

        monkeypatch.setattr(agent_orchestrator.HypothesisPlanner, "plan", _fake_plan)
        monkeypatch.setattr(
            agent_orchestrator.HypothesisInvestigator, "investigate", _fake_disprove
        )

        with TieredModelGateway(
            settings,
            target=repo,
            transport=httpx.MockTransport(lambda _r: httpx.Response(200)),
            sleep=lambda _: None,
        ) as gw:
            out_a = run_agent_investigation_stages(
                settings=settings,
                store=store_a,
                gateway=gw,
                sandbox=sandbox,
                verifier=EvidenceVerifier(),
                repo_fingerprint=staging.repo_fingerprint,
                rule_bundle_hash="a" * 64,
                findings=(),
                signals=(),
                quota=quota,
            )
        assert out_a.caseboard_report.early_stopped is False
        assert sum(1 for h in out_a.caseboard_report.hypotheses if h.status == "DISPROVED") == 4

        # Case B: 2 agent_map + 1 sink_radar DISPROVED with remaining OPEN -> DO early-stop!
        store_b = CaseboardStore(run_id="r_b", accessible_files=staging.model_accessible_files)
        origins = ["agent_map", "agent_map", "sink_radar", "sink_radar"]
        for i, orig in enumerate(origins):
            store_b.add_initial_hypothesis(
                title=f"H{i}",
                vuln_class="CWE-78",
                origin=orig,  # type: ignore[arg-type]
                planner_tier="high",
                priority=90 - i,
                attacker_premise="p",
                expected_failure="e",
                seed_files=[f"app/f{i}.py"],
                seed_anchors=[AnchorRef(file_path=f"app/f{i}.py", line_start=1, line_end=1)],
            )
        with TieredModelGateway(
            settings.model_copy(update={"cache_path": tmp_path / "ces_b.db"}),
            target=repo,
            transport=httpx.MockTransport(lambda _r: httpx.Response(200)),
            sleep=lambda _: None,
        ) as gw:
            out_b = run_agent_investigation_stages(
                settings=settings,
                store=store_b,
                gateway=gw,
                sandbox=sandbox,
                verifier=EvidenceVerifier(),
                repo_fingerprint=staging.repo_fingerprint,
                rule_bundle_hash="a" * 64,
                findings=(),
                signals=(),
                quota=quota,
            )
        assert out_b.caseboard_report.early_stopped is True
        assert sum(1 for h in out_b.caseboard_report.hypotheses if h.status == "DISPROVED") == 3
        assert (
            sum(1 for h in out_b.caseboard_report.hypotheses if h.status == "DROPPED_EARLY_STOP")
            == 1
        )
    finally:
        staging.cleanup()


def test_remaining_investigation_slots_counts_remaining_after_current(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from yasasa.pipeline import agent_orchestrator
    from yasasa.pipeline.hypothesis_planner import PlannerOutcome

    repo = tmp_path / "repo"
    (repo / "app").mkdir(parents=True)
    for i in range(3):
        (repo / "app" / f"f{i}.py").write_text("x = 1\n", encoding="utf-8")
    staging = create_staging_view(repo, excluded_dirs=(), allowed_extensions=(".py",))
    try:
        sandbox = StagingFileSandbox(staging.staging_dir, staging.model_accessible_files)
        store = CaseboardStore(run_id="r_slots", accessible_files=staging.model_accessible_files)
        for i in range(3):
            store.add_initial_hypothesis(
                title=f"Slot {i}",
                vuln_class="CWE-78",
                origin="yasa",
                planner_tier="high",
                priority=90 - i,
                attacker_premise="p",
                expected_failure="e",
                seed_files=[f"app/f{i}.py"],
                seed_anchors=[AnchorRef(file_path=f"app/f{i}.py", line_start=1, line_end=1)],
            )
        seen_slots: list[int | None] = []

        def _fake_plan(_self: object, **_kw: object) -> PlannerOutcome:
            return PlannerOutcome(enqueued=(), unselected=())

        def _fake_inv(
            _self: object,
            *,
            hypothesis: object,
            remaining_investigations: int | None = None,
            **_kw: object,
        ) -> HypothesisInvestigationResult:
            seen_slots.append(remaining_investigations)
            return HypothesisInvestigationResult(
                hypothesis_id=hypothesis.id,  # type: ignore[attr-defined]
                status="NEEDS_REVIEW",
                verdict_summary="ok",
            )

        monkeypatch.setattr(agent_orchestrator.HypothesisPlanner, "plan", _fake_plan)
        monkeypatch.setattr(agent_orchestrator.HypothesisInvestigator, "investigate", _fake_inv)

        settings = Settings(
            audit_profile="agent",
            strong=[Endpoint(base_url="http://127.0.0.1:9001/v1", model="strong-m")],  # type: ignore[arg-type]
            cache_path=tmp_path / "slots.db",
            max_llm_calls=40,
            max_total_tokens=100_000,
        )
        from dataclasses import replace

        base_quota = QuotaAllocation.compute(
            total_tokens=100_000, total_calls=40, enable_falsifier=False
        )
        tight_quota = replace(base_quota, max_investigations=2)
        with TieredModelGateway(
            settings,
            target=repo,
            transport=httpx.MockTransport(lambda _r: httpx.Response(200)),
            sleep=lambda _: None,
        ) as gw:
            run_agent_investigation_stages(
                settings=settings,
                store=store,
                gateway=gw,
                sandbox=sandbox,
                verifier=EvidenceVerifier(),
                repo_fingerprint=staging.repo_fingerprint,
                rule_bundle_hash="a" * 64,
                findings=(),
                signals=(),
                quota=tight_quota,
            )
        assert seen_slots == [1, 0]
    finally:
        staging.cleanup()


def test_orchestrator_warm_replay_hits_both_hypothesize_and_critic_cache(
    tmp_path: Path,
) -> None:
    from yasasa.runtime_diagnostics import DiagnosticsCollector, capture

    repo = tmp_path / "repo"
    (repo / "app").mkdir(parents=True)
    (repo / "app" / "run.py").write_text(
        "import subprocess\n\ndef run_cmd(user_cmd: str) -> None:\n"
        "    subprocess.run(user_cmd, shell=True)\n",
        encoding="utf-8",
    )
    staging = create_staging_view(repo, excluded_dirs=(), allowed_extensions=(".py",))
    try:
        sandbox = StagingFileSandbox(staging.staging_dir, staging.model_accessible_files)
        finding = NormalizedFinding(
            finding_id="1" * 16,
            checker_id="taint_flow_python_input",
            rule_name="cmd_exec",
            cwe_tag="CWE-78:CommandInjection",
            entrypoint_file="app/run.py",
            entrypoint_func="run_cmd",
            entrypoint_attr="HTTP",
            sink_file="app/run.py",
            sink_line=4,
            hops=[],
        )
        plan_payload = {
            "hypotheses": [
                {
                    "title": "Shell command injection in run_cmd",
                    "vuln_class": "CWE-78:CommandInjection",
                    "origin": "yasa",
                    "planner_tier": "critical",
                    "attacker_premise": "Untrusted user_cmd reaches subprocess.run with shell=True",
                    "expected_failure": "Arbitrary shell command execution",
                    "seed_file": "app/run.py",
                    "line_start": 3,
                    "line_end": 4,
                    "target_symbol": "run_cmd",
                    "source_ids": [f"ch_a:{finding.finding_id}"],
                }
            ],
            "unselected": [],
        }
        verdict_args = {
            "status": "CONFIRMED",
            "confidence": 0.92,
            "verdict_summary": (
                "Confirmed CWE-78 command injection: run_cmd passes user_cmd directly "
                "to subprocess.run(..., shell=True) without validation."
            ),
            "remediation_suggestion": (
                "Replace shell=True with an argv list and validate allowed commands "
                "against an explicit allowlist."
            ),
            "evidence": [
                {
                    "file_path": "app/run.py",
                    "start_line": 4,
                    "end_line": 4,
                    "symbol_or_quote": "    subprocess.run(user_cmd, shell=True)",
                    "reason": "Direct shell execution of caller-supplied command string.",
                }
            ],
            "checklist": [],
        }

        http_calls = 0

        def _handler(req: httpx.Request) -> httpx.Response:
            nonlocal http_calls
            http_calls += 1
            body = json.loads(req.content.decode("utf-8"))
            if body.get("tools"):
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
                                            "id": "call_submit_1",
                                            "type": "function",
                                            "function": {
                                                "name": "submit_hypothesis_verdict",
                                                "arguments": json.dumps(verdict_args),
                                            },
                                        }
                                    ],
                                },
                                "finish_reason": "tool_calls",
                            }
                        ],
                        "usage": {
                            "prompt_tokens": 120,
                            "completion_tokens": 90,
                            "total_tokens": 210,
                        },
                    },
                )
            return httpx.Response(
                200,
                json={
                    "choices": [
                        {
                            "message": {
                                "role": "assistant",
                                "content": json.dumps(plan_payload),
                            },
                            "finish_reason": "stop",
                        }
                    ],
                    "usage": {
                        "prompt_tokens": 80,
                        "completion_tokens": 70,
                        "total_tokens": 150,
                    },
                },
            )

        cache_path = tmp_path / "e2e_warm.db"
        settings = Settings(
            audit_profile="agent",
            strong=[Endpoint(base_url="http://127.0.0.1:9001/v1", model="strong-m")],  # type: ignore[arg-type]
            cache_path=cache_path,
            max_llm_calls=40,
            max_total_tokens=100_000,
        )
        quota = QuotaAllocation.compute(
            total_tokens=100_000, total_calls=40, enable_falsifier=False
        )

        cold_diag = DiagnosticsCollector("audit")
        with (
            capture(cold_diag),
            TieredModelGateway(
                settings,
                target=repo,
                transport=httpx.MockTransport(_handler),
                sleep=lambda _: None,
            ) as gw_cold,
        ):
            cold_out = run_agent_investigation_stages(
                settings=settings,
                store=CaseboardStore(
                    run_id="cold", accessible_files=staging.model_accessible_files
                ),
                gateway=gw_cold,
                sandbox=sandbox,
                verifier=EvidenceVerifier(),
                repo_fingerprint=staging.repo_fingerprint,
                rule_bundle_hash="a" * 64,
                findings=[finding],
                signals=(),
                quota=quota,
            )

        assert http_calls == 2  # 1 HYPOTHESIZE + 1 INVESTIGATE
        assert cold_out.planner_outcome.cache_hit is False
        assert len(cold_out.results) == 1
        assert cold_out.results[0].status == "CONFIRMED"
        assert cold_out.results[0].cache_hit is False

        warm_diag = DiagnosticsCollector("audit")
        with (
            capture(warm_diag),
            TieredModelGateway(
                settings,
                target=repo,
                transport=httpx.MockTransport(_handler),
                sleep=lambda _: None,
            ) as gw_warm,
        ):
            warm_out = run_agent_investigation_stages(
                settings=settings,
                store=CaseboardStore(
                    run_id="warm", accessible_files=staging.model_accessible_files
                ),
                gateway=gw_warm,
                sandbox=sandbox,
                verifier=EvidenceVerifier(),
                repo_fingerprint=staging.repo_fingerprint,
                rule_bundle_hash="a" * 64,
                findings=[finding],
                signals=(),
                quota=quota,
            )

        assert http_calls == 2  # ZERO additional HTTP calls on warm replay!
        assert warm_out.planner_outcome.cache_hit is True
        assert len(warm_out.results) == 1
        assert warm_out.results[0].status == "CONFIRMED"
        assert warm_out.results[0].cache_hit is True
        assert warm_out.verdicts[0].cache_hit is True
        assert any(
            e.stage == "OTHER" and e.event == "HIT" for e in warm_diag.records["cache_events"]
        )
        assert any(
            e.stage == "CRITIC" and e.event == "HIT" for e in warm_diag.records["cache_events"]
        )
    finally:
        staging.cleanup()
