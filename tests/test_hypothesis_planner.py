"""Tests for 0-Token Signal Scorer and Stage 4 HypothesisPlanner."""

from __future__ import annotations

import json
from pathlib import Path

import httpx

from yasasa.caseboard import CaseboardStore
from yasasa.config import Endpoint, Settings
from yasasa.gateway import TieredModelGateway
from yasasa.models import NormalizedFinding, compute_finding_id
from yasasa.pipeline.hypothesis_planner import (
    HypothesisPlanner,
    compute_priority,
)
from yasasa.pipeline.signal_scorer import score_repository_signals
from yasasa.runner.sink_fallback import FALLBACK_CHECKER_ID
from yasasa.runner.staging import create_staging_view
from yasasa.tools import StagingFileSandbox


def _finding(
    idx: int,
    *,
    checker_id: str,
    file_path: str,
    line: int,
    cwe: str = "CWE-918:SSRF",
) -> NormalizedFinding:
    return NormalizedFinding(
        finding_id=compute_finding_id(file_path, f"fn_{idx}", file_path, line, cwe),
        checker_id=checker_id,
        rule_name=f"rule_{idx}",
        cwe_tag=cwe,
        entrypoint_file=file_path,
        entrypoint_func=f"fn_{idx}",
        entrypoint_attr="HTTP",
        sink_file=file_path,
        sink_line=line,
        hops=[],
    )


def test_signal_scorer_caps_two_per_directory(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "api").mkdir(parents=True)
    (repo / "worker").mkdir(parents=True)
    for i in range(8):
        (repo / "api" / f"route_{i}.py").write_text(
            "@app.get('/run')\nimport subprocess\nsubprocess.run(cmd)\n", encoding="utf-8"
        )
    (repo / "worker" / "job.py").write_text("import os\nos.system(cmd)\n", encoding="utf-8")
    staging = create_staging_view(repo, excluded_dirs=(), allowed_extensions=(".py",))
    try:
        sandbox = StagingFileSandbox(staging.staging_dir, staging.model_accessible_files)
        signals = score_repository_signals(sandbox, archetype="web_api")
        api_signals = [s for s in signals if s.file_path.startswith("api/")]
        worker_signals = [s for s in signals if s.file_path.startswith("worker/")]
        assert len(api_signals) == 2
        assert len(worker_signals) == 1
        assert all(0 <= s.score <= 15 for s in signals)
    finally:
        staging.cleanup()


def test_priority_formula_and_tie_break() -> None:
    # critical(70) + yasa(15) + bonus(10) - penalty(0) = 95
    assert compute_priority("critical", "yasa", signal_bonus=10, same_dir_has_open=False) == 95
    # Clamped at 100
    assert compute_priority("critical", "yasa", signal_bonus=15, same_dir_has_open=False) == 100
    # Same-dir penalty subtracts 5
    assert compute_priority("high", "sink_radar", signal_bonus=8, same_dir_has_open=True) == 61
    # Minimum clamp 1
    assert compute_priority("medium", "agent_map", signal_bonus=0, same_dir_has_open=True) == 30


def test_planner_full_attribution_and_below_prefilter_cutoff(tmp_path: Path) -> None:
    ch_a = [
        _finding(1, checker_id="taint_flow_python_input", file_path="app/a.py", line=10),
        _finding(2, checker_id="taint_flow_python_input", file_path="app/b.py", line=20),
    ]
    ch_b = [
        _finding(10 + i, checker_id=FALLBACK_CHECKER_ID, file_path=f"s/f{i}.py", line=10 + i)
        for i in range(25)
    ]
    store = CaseboardStore(run_id="r1")

    plan_json = {
        "hypotheses": [
            {
                "title": "H1",
                "vuln_class": "CWE-918:SSRF",
                "origin": "yasa",
                "planner_tier": "critical",
                "attacker_premise": "p1",
                "expected_failure": "e1",
                "seed_file": "app/a.py",
                "line_start": 10,
                "line_end": 12,
                "source_ids": [f"ch_a:{ch_a[0].finding_id}"],
            },
            {
                "title": "H2",
                "vuln_class": "CWE-918:SSRF",
                "origin": "sink_radar",
                "planner_tier": "high",
                "attacker_premise": "p2",
                "expected_failure": "e2",
                "seed_file": "s/f0.py",
                "line_start": 10,
                "line_end": 12,
                "source_ids": [f"ch_b:{ch_b[0].finding_id}"],
            },
        ],
        "unselected": [
            {
                "source_id": f"ch_a:{ch_a[1].finding_id}",
                "reason": "MERGED",
                "merged_into_index": 0,
            }
        ],
    }

    def _handler(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "choices": [
                    {
                        "message": {"role": "assistant", "content": json.dumps(plan_json)},
                        "finish_reason": "stop",
                    }
                ],
                "usage": {"prompt_tokens": 80, "completion_tokens": 80, "total_tokens": 160},
            },
        )

    settings = Settings(
        strong=[Endpoint(base_url="http://127.0.0.1:9001/v1", model="strong-m")],  # type: ignore[arg-type]
        cache_path=tmp_path / "cache.db",
        max_llm_calls=5,
        max_total_tokens=10_000,
    )
    with TieredModelGateway(
        settings,
        target=tmp_path / "repo",
        transport=httpx.MockTransport(_handler),
        sleep=lambda _: None,
    ) as gw:
        outcome = HypothesisPlanner(gw).plan(
            store=store,
            archetype="web_api",
            entry_surfaces=(),
            trust_boundaries=(),
            findings=[*ch_a, *ch_b],
            signals=(),
        )
    assert not outcome.used_fallback
    assert len(outcome.enqueued) == 2
    cutoff = [u for u in outcome.unselected if u.reason == "BELOW_PREFILTER_CUTOFF"]
    merged = [u for u in outcome.unselected if u.reason == "MERGED"]
    assert len(cutoff) == 5  # Ch B items 21..25
    assert len(merged) == 1
    assert merged[0].merged_into_hypothesis_id == outcome.enqueued[0].id


def test_planner_failure_degrades_to_deterministic_top5(tmp_path: Path) -> None:
    ch_a = [
        _finding(i, checker_id="taint_flow_python_input", file_path=f"app/f{i}.py", line=5)
        for i in range(6)
    ]
    store = CaseboardStore(run_id="r1")

    def _bad(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(500, json={"error": "boom"})

    settings = Settings(
        strong=[Endpoint(base_url="http://127.0.0.1:9001/v1", model="strong-m")],  # type: ignore[arg-type]
        cache_path=tmp_path / "cache.db",
        max_llm_calls=5,
        max_total_tokens=10_000,
    )
    with TieredModelGateway(
        settings,
        target=tmp_path / "repo",
        transport=httpx.MockTransport(_bad),
        sleep=lambda _: None,
    ) as gw:
        outcome = HypothesisPlanner(gw).plan(
            store=store,
            archetype="web_api",
            entry_surfaces=(),
            trust_boundaries=(),
            findings=ch_a,
            signals=(),
        )
    assert outcome.used_fallback is True
    assert len(outcome.enqueued) == 5
    assert any(u.reason == "BELOW_PREFILTER_CUTOFF" for u in outcome.unselected)


def test_planner_rejects_traversal_and_inaccessible_seed_files(tmp_path: Path) -> None:
    ch_a = [
        _finding(1, checker_id="taint_flow_python_input", file_path="app/safe.py", line=5),
        _finding(2, checker_id="taint_flow_python_input", file_path="app/safe2.py", line=8),
    ]
    store = CaseboardStore(run_id="r_sec", accessible_files=["app/safe.py", "app/safe2.py"])

    plan_json = {
        "hypotheses": [
            {
                "title": "Traversal",
                "vuln_class": "CWE-22",
                "origin": "yasa",
                "planner_tier": "critical",
                "attacker_premise": "p",
                "expected_failure": "e",
                "seed_file": "../../etc/passwd",
                "line_start": 1,
                "line_end": 1,
                "source_ids": [f"ch_a:{ch_a[0].finding_id}"],
            },
            {
                "title": "Secret file",
                "vuln_class": "CWE-200",
                "origin": "yasa",
                "planner_tier": "high",
                "attacker_premise": "p",
                "expected_failure": "e",
                "seed_file": ".env",
                "line_start": 1,
                "line_end": 1,
                "source_ids": [f"ch_a:{ch_a[1].finding_id}"],
            },
        ],
        "unselected": [],
    }

    def _handler(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "choices": [
                    {
                        "message": {"role": "assistant", "content": json.dumps(plan_json)},
                        "finish_reason": "stop",
                    }
                ],
                "usage": {"prompt_tokens": 20, "completion_tokens": 20, "total_tokens": 40},
            },
        )

    settings = Settings(
        strong=[Endpoint(base_url="http://127.0.0.1:9001/v1", model="strong-m")],  # type: ignore[arg-type]
        cache_path=tmp_path / "cache.db",
        max_llm_calls=5,
        max_total_tokens=10_000,
    )
    with TieredModelGateway(
        settings,
        target=tmp_path / "repo",
        transport=httpx.MockTransport(_handler),
        sleep=lambda _: None,
    ) as gw:
        outcome = HypothesisPlanner(gw).plan(
            store=store,
            archetype="web_api",
            entry_surfaces=(),
            trust_boundaries=(),
            findings=ch_a,
            signals=(),
        )
    assert outcome.enqueued == ()
    assert store.hypotheses == []
    assert len(outcome.unselected) == 2


def test_planner_enforces_origin_and_never_leaves_merged_id_null(tmp_path: Path) -> None:
    from yasasa.pipeline.signal_scorer import SignalCandidate

    # NO Channel A (yasa) findings at all! Only 1 sink_radar and 3 signal_scorer signals.
    ch_b = [
        _finding(1, checker_id=FALLBACK_CHECKER_ID, file_path="app/sink.py", line=10),
    ]
    signals = [
        SignalCandidate(
            file_path="app/ssrf.py",
            line_start=13,
            line_end=15,
            vuln_class="CWE-918:SSRF",
            score=12,
            reason="httpx call",
        ),
        SignalCandidate(
            file_path="app/ssrf.py",
            line_start=20,
            line_end=22,
            vuln_class="CWE-918:SSRF",
            score=8,
            reason="duplicate area",
        ),
        SignalCandidate(
            file_path="app/unrelated.py",
            line_start=50,
            line_end=52,
            vuln_class="CWE-22:PathTraversal",
            score=5,
            reason="unmatched merged",
        ),
    ]
    store = CaseboardStore(run_id="r_orig")

    plan_json = {
        "hypotheses": [
            {
                # LLM falsely claims origin="yasa" for a signal_scorer item
                "title": "SSRF in ssrf.py",
                "vuln_class": "CWE-918:SSRF",
                "origin": "yasa",
                "planner_tier": "critical",
                "attacker_premise": "p",
                "expected_failure": "e",
                "seed_file": "app/ssrf.py",
                "line_start": 13,
                "line_end": 15,
                "source_ids": ["sig:0"],
            },
            {
                # LLM falsely claims origin="yasa" for a Channel B sink_radar item
                "title": "Sink fallback issue",
                "vuln_class": "CWE-918:SSRF",
                "origin": "yasa",
                "planner_tier": "high",
                "attacker_premise": "p",
                "expected_failure": "e",
                "seed_file": "app/sink.py",
                "line_start": 10,
                "line_end": 10,
                "source_ids": [f"ch_b:{ch_b[0].finding_id}"],
            },
        ],
        "unselected": [
            # MERGED with null index -> must resolve to ssrf.py hypothesis id
            {"source_id": "sig:1", "reason": "MERGED", "merged_into_index": None},
            # MERGED with invalid index & no matching hypothesis -> reclassify to LOW_RISK
            {"source_id": "sig:2", "reason": "MERGED", "merged_into_index": 99},
        ],
    }

    def _handler(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "choices": [
                    {
                        "message": {"role": "assistant", "content": json.dumps(plan_json)},
                        "finish_reason": "stop",
                    }
                ],
                "usage": {"prompt_tokens": 20, "completion_tokens": 20, "total_tokens": 40},
            },
        )

    settings = Settings(
        strong=[Endpoint(base_url="http://127.0.0.1:9001/v1", model="strong-m")],  # type: ignore[arg-type]
        cache_path=tmp_path / "cache.db",
        max_llm_calls=5,
        max_total_tokens=10_000,
    )
    with TieredModelGateway(
        settings,
        target=tmp_path / "repo",
        transport=httpx.MockTransport(_handler),
        sleep=lambda _: None,
    ) as gw:
        outcome = HypothesisPlanner(gw).plan(
            store=store,
            archetype="web_api",
            entry_surfaces=(),
            trust_boundaries=(),
            findings=ch_b,
            signals=signals,
        )

    by_file = {h.seed_files[0]: h for h in outcome.enqueued}
    assert by_file["app/ssrf.py"].origin == "agent_map"
    assert by_file["app/sink.py"].origin == "sink_radar"
    assert all(h.origin != "yasa" for h in outcome.enqueued)

    for u in outcome.unselected:
        if u.reason == "MERGED":
            assert u.merged_into_hypothesis_id is not None
    by_unsel_file = {u.file_path: u for u in outcome.unselected}
    assert by_unsel_file["app/ssrf.py"].reason == "MERGED"
    assert by_unsel_file["app/ssrf.py"].merged_into_hypothesis_id == by_file["app/ssrf.py"].id
    assert by_unsel_file["app/unrelated.py"].reason == "LOW_RISK"
    assert by_unsel_file["app/unrelated.py"].merged_into_hypothesis_id is None


def test_planner_origin_floor_reserves_up_to_two_instrumented_slots(tmp_path: Path) -> None:
    from yasasa.pipeline.signal_scorer import SignalCandidate

    ch_b = [
        _finding(
            1,
            checker_id=FALLBACK_CHECKER_ID,
            file_path="lib/runner.py",
            line=50,
            cwe="CWE-78:CommandInjection",
        ),
        _finding(
            2,
            checker_id=FALLBACK_CHECKER_ID,
            file_path="lib/fs.py",
            line=20,
            cwe="CWE-22:PathTraversal",
        ),
        _finding(
            3,
            checker_id=FALLBACK_CHECKER_ID,
            file_path="lib/net.py",
            line=80,
            cwe="CWE-918:SSRF",
        ),
    ]
    signals = [
        SignalCandidate(
            file_path=f"lib/heuristic_{i}.py",
            line_start=10 + i,
            line_end=12 + i,
            vuln_class="CWE-20:InputValidation",
            score=10 - i,
            reason="heuristic",
        )
        for i in range(5)
    ]
    store = CaseboardStore(run_id="r_floor")

    # LLM erroneously picks 5 agent_map heuristics and drops all 3 sink_radar leads
    plan_json = {
        "hypotheses": [
            {
                "title": f"Heuristic {i}",
                "vuln_class": "CWE-20:InputValidation",
                "origin": "agent_map",
                "planner_tier": "high" if i < 2 else "medium",
                "attacker_premise": "p",
                "expected_failure": "e",
                "seed_file": f"lib/heuristic_{i}.py",
                "line_start": 10 + i,
                "line_end": 12 + i,
                "source_ids": [f"sig:{i}"],
            }
            for i in range(5)
        ],
        "unselected": [],
    }

    def _handler(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "choices": [
                    {
                        "message": {"role": "assistant", "content": json.dumps(plan_json)},
                        "finish_reason": "stop",
                    }
                ],
                "usage": {"prompt_tokens": 20, "completion_tokens": 20, "total_tokens": 40},
            },
        )

    settings = Settings(
        strong=[Endpoint(base_url="http://127.0.0.1:9001/v1", model="strong-m")],  # type: ignore[arg-type]
        cache_path=tmp_path / "cache.db",
        max_llm_calls=5,
        max_total_tokens=10_000,
    )
    with TieredModelGateway(
        settings,
        target=tmp_path / "repo",
        transport=httpx.MockTransport(_handler),
        sleep=lambda _: None,
    ) as gw:
        outcome = HypothesisPlanner(gw).plan(
            store=store,
            archetype="library_protocol",
            entry_surfaces=(),
            trust_boundaries=(),
            findings=ch_b,
            signals=signals,
        )

    assert len(outcome.enqueued) == 5
    instrumented = [h for h in outcome.enqueued if h.origin in {"yasa", "sink_radar"}]
    assert len(instrumented) == 2
    promoted_files = {h.seed_files[0] for h in instrumented}
    assert promoted_files == {"lib/runner.py", "lib/net.py"}  # CWE-78 + CWE-918 outrank CWE-22
    bumped = [
        u
        for u in outcome.unselected
        if u.file_path.startswith("lib/heuristic_") and u.reason == "BELOW_PREFILTER_CUTOFF"
    ]
    assert len(bumped) == 2


def test_planner_cache_cold_store_and_warm_hit_zero_http(tmp_path: Path) -> None:
    from yasasa.runtime_diagnostics import DiagnosticsCollector, capture

    ch_a = [
        _finding(1, checker_id="taint_flow_python_input", file_path="app/a.py", line=10),
        _finding(2, checker_id="taint_flow_python_input", file_path="app/b.py", line=20),
    ]
    plan_json = {
        "hypotheses": [
            {
                "title": "SSRF in app/a.py",
                "vuln_class": "CWE-918:SSRF",
                "origin": "yasa",
                "planner_tier": "critical",
                "attacker_premise": "User URL reaches outbound request",
                "expected_failure": "Missing host allowlist",
                "seed_file": "app/a.py",
                "line_start": 10,
                "line_end": 12,
                "source_ids": [f"ch_a:{ch_a[0].finding_id}"],
            }
        ],
        "unselected": [
            {
                "source_id": f"ch_a:{ch_a[1].finding_id}",
                "reason": "LOW_RISK",
                "merged_into_index": None,
            }
        ],
    }

    http_calls = 0

    def _handler(_req: httpx.Request) -> httpx.Response:
        nonlocal http_calls
        http_calls += 1
        return httpx.Response(
            200,
            json={
                "choices": [
                    {
                        "message": {"role": "assistant", "content": json.dumps(plan_json)},
                        "finish_reason": "stop",
                    }
                ],
                "usage": {"prompt_tokens": 60, "completion_tokens": 50, "total_tokens": 110},
            },
        )

    cache_path = tmp_path / "planner_cache.db"
    settings = Settings(
        strong=[Endpoint(base_url="http://127.0.0.1:9001/v1", model="strong-m")],  # type: ignore[arg-type]
        cache_path=cache_path,
        max_llm_calls=10,
        max_total_tokens=20_000,
    )

    cold_diag = DiagnosticsCollector("audit")
    with (
        capture(cold_diag),
        TieredModelGateway(
            settings,
            target=tmp_path / "repo",
            transport=httpx.MockTransport(_handler),
            sleep=lambda _: None,
        ) as gw_cold,
    ):
        cold_store = CaseboardStore(run_id="cold", accessible_files=["app/a.py", "app/b.py"])
        cold_out = HypothesisPlanner(gw_cold).plan(
            store=cold_store,
            archetype="web_api",
            entry_surfaces=(),
            trust_boundaries=(),
            findings=ch_a,
            signals=(),
            repo_fingerprint="r" * 64,
            rule_bundle_hash="b" * 64,
        )

    assert cold_out.used_fallback is False
    assert cold_out.cache_hit is False
    assert http_calls == 1
    assert any(e.stage == "OTHER" and e.event == "MISS" for e in cold_diag.records["cache_events"])
    assert any(
        e.stage == "OTHER" and e.event == "STORED" for e in cold_diag.records["cache_events"]
    )

    warm_diag = DiagnosticsCollector("audit")
    with (
        capture(warm_diag),
        TieredModelGateway(
            settings,
            target=tmp_path / "repo",
            transport=httpx.MockTransport(_handler),
            sleep=lambda _: None,
        ) as gw_warm,
    ):
        warm_store = CaseboardStore(run_id="warm", accessible_files=["app/a.py", "app/b.py"])
        warm_out = HypothesisPlanner(gw_warm).plan(
            store=warm_store,
            archetype="web_api",
            entry_surfaces=(),
            trust_boundaries=(),
            findings=ch_a,
            signals=(),
            repo_fingerprint="r" * 64,
            rule_bundle_hash="b" * 64,
        )

    assert warm_out.used_fallback is False
    assert warm_out.cache_hit is True
    assert http_calls == 1  # zero extra HTTP calls on warm replay
    assert any(e.stage == "OTHER" and e.event == "HIT" for e in warm_diag.records["cache_events"])
    assert [(h.id, h.title, h.priority, h.attacker_premise) for h in warm_out.enqueued] == [
        (h.id, h.title, h.priority, h.attacker_premise) for h in cold_out.enqueued
    ]


def test_planner_cache_revalidates_accessible_paths_on_hit(tmp_path: Path) -> None:
    ch_a = [_finding(1, checker_id="taint_flow_python_input", file_path="app/a.py", line=10)]
    plan_json = {
        "hypotheses": [
            {
                "title": "SSRF in app/a.py",
                "vuln_class": "CWE-918:SSRF",
                "origin": "yasa",
                "planner_tier": "critical",
                "attacker_premise": "p",
                "expected_failure": "e",
                "seed_file": "app/a.py",
                "line_start": 10,
                "line_end": 12,
                "source_ids": [f"ch_a:{ch_a[0].finding_id}"],
            }
        ],
        "unselected": [],
    }

    def _handler(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "choices": [
                    {
                        "message": {"role": "assistant", "content": json.dumps(plan_json)},
                        "finish_reason": "stop",
                    }
                ],
                "usage": {"prompt_tokens": 40, "completion_tokens": 40, "total_tokens": 80},
            },
        )

    settings = Settings(
        strong=[Endpoint(base_url="http://127.0.0.1:9001/v1", model="strong-m")],  # type: ignore[arg-type]
        cache_path=tmp_path / "reval.db",
        max_llm_calls=5,
        max_total_tokens=10_000,
    )
    with TieredModelGateway(
        settings,
        target=tmp_path / "repo",
        transport=httpx.MockTransport(_handler),
        sleep=lambda _: None,
    ) as gw:
        store_cold = CaseboardStore(run_id="cold", accessible_files=["app/a.py"])
        cold_out = HypothesisPlanner(gw).plan(
            store=store_cold,
            archetype="web_api",
            entry_surfaces=(),
            trust_boundaries=(),
            findings=ch_a,
            signals=(),
            repo_fingerprint="r" * 64,
            rule_bundle_hash="b" * 64,
        )
        assert cold_out.cache_hit is False

        # Warm replay where app/a.py is no longer accessible -> must reject cached entry
        store_warm = CaseboardStore(run_id="warm", accessible_files=["app/other.py"])
        warm_out = HypothesisPlanner(gw).plan(
            store=store_warm,
            archetype="web_api",
            entry_surfaces=(),
            trust_boundaries=(),
            findings=ch_a,
            signals=(),
            repo_fingerprint="r" * 64,
            rule_bundle_hash="b" * 64,
        )
        assert warm_out.cache_hit is False
        assert warm_out.used_fallback is True
        assert warm_out.fallback_reason == "CACHE_REVERIFY_FAILED"
        assert gw.cache.excluded >= 1


def test_planner_cache_excludes_fallback_endpoint_and_invalid_seed(tmp_path: Path) -> None:
    ch_a = [_finding(1, checker_id="taint_flow_python_input", file_path="app/a.py", line=10)]
    valid_plan = {
        "hypotheses": [
            {
                "title": "SSRF",
                "vuln_class": "CWE-918:SSRF",
                "origin": "yasa",
                "planner_tier": "critical",
                "attacker_premise": "p",
                "expected_failure": "e",
                "seed_file": "app/a.py",
                "line_start": 10,
                "line_end": 12,
                "source_ids": [f"ch_a:{ch_a[0].finding_id}"],
            }
        ],
        "unselected": [],
    }
    calls = 0

    def _fallback_handler(req: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        if "9001" in str(req.url):
            return httpx.Response(500, json={"error": "primary down"})
        return httpx.Response(
            200,
            json={
                "choices": [
                    {
                        "message": {"role": "assistant", "content": json.dumps(valid_plan)},
                        "finish_reason": "stop",
                    }
                ],
                "usage": {"prompt_tokens": 30, "completion_tokens": 30, "total_tokens": 60},
            },
        )

    settings_fb = Settings(
        strong=[
            Endpoint(base_url="http://127.0.0.1:9001/v1", model="primary-m"),  # type: ignore[arg-type]
            Endpoint(base_url="http://127.0.0.1:9002/v1", model="backup-m"),  # type: ignore[arg-type]
        ],
        cache_path=tmp_path / "fb.db",
        max_llm_calls=10,
        max_total_tokens=20_000,
    )
    with TieredModelGateway(
        settings_fb,
        target=tmp_path / "repo",
        transport=httpx.MockTransport(_fallback_handler),
        sleep=lambda _: None,
    ) as gw_fb:
        out1 = HypothesisPlanner(gw_fb).plan(
            store=CaseboardStore(run_id="fb1", accessible_files=["app/a.py"]),
            archetype="web_api",
            entry_surfaces=(),
            trust_boundaries=(),
            findings=ch_a,
            signals=(),
            repo_fingerprint="r" * 64,
            rule_bundle_hash="b" * 64,
        )
        assert out1.used_fallback is False
        assert out1.cache_hit is False
        assert gw_fb.cache.excluded == 1
        first_calls = calls

        out2 = HypothesisPlanner(gw_fb).plan(
            store=CaseboardStore(run_id="fb2", accessible_files=["app/a.py"]),
            archetype="web_api",
            entry_surfaces=(),
            trust_boundaries=(),
            findings=ch_a,
            signals=(),
            repo_fingerprint="r" * 64,
            rule_bundle_hash="b" * 64,
        )
        assert out2.cache_hit is False
        assert calls > first_calls

    # Invalid seed_file in cold response must also be excluded from cache
    bad_seed_plan = {
        "hypotheses": [
            {
                "title": "Traversal",
                "vuln_class": "CWE-22",
                "origin": "yasa",
                "planner_tier": "high",
                "attacker_premise": "p",
                "expected_failure": "e",
                "seed_file": "../../etc/passwd",
                "line_start": 1,
                "line_end": 1,
                "source_ids": [f"ch_a:{ch_a[0].finding_id}"],
            }
        ],
        "unselected": [],
    }
    settings_bad = Settings(
        strong=[Endpoint(base_url="http://127.0.0.1:9001/v1", model="strong-m")],  # type: ignore[arg-type]
        cache_path=tmp_path / "bad_seed.db",
        max_llm_calls=5,
        max_total_tokens=10_000,
    )
    with TieredModelGateway(
        settings_bad,
        target=tmp_path / "repo",
        transport=httpx.MockTransport(
            lambda _r: httpx.Response(
                200,
                json={
                    "choices": [
                        {
                            "message": {"role": "assistant", "content": json.dumps(bad_seed_plan)},
                            "finish_reason": "stop",
                        }
                    ],
                    "usage": {"prompt_tokens": 20, "completion_tokens": 20, "total_tokens": 40},
                },
            )
        ),
        sleep=lambda _: None,
    ) as gw_bad:
        HypothesisPlanner(gw_bad).plan(
            store=CaseboardStore(run_id="bad1", accessible_files=["app/a.py"]),
            archetype="web_api",
            entry_surfaces=(),
            trust_boundaries=(),
            findings=ch_a,
            signals=(),
            repo_fingerprint="r" * 64,
            rule_bundle_hash="b" * 64,
        )
        assert gw_bad.cache.excluded == 1


def test_planner_cache_redaction_error_propagates_fail_closed(tmp_path: Path) -> None:
    import pytest

    from yasasa.security import RedactionError

    ch_a = [_finding(1, checker_id="taint_flow_python_input", file_path="app/a.py", line=10)]
    plan_json = {
        "hypotheses": [
            {
                "title": "SSRF",
                "vuln_class": "CWE-918:SSRF",
                "origin": "yasa",
                "planner_tier": "critical",
                "attacker_premise": "p",
                "expected_failure": "e",
                "seed_file": "app/a.py",
                "line_start": 10,
                "line_end": 12,
                "source_ids": [f"ch_a:{ch_a[0].finding_id}"],
            }
        ],
        "unselected": [],
    }
    settings = Settings(
        strong=[Endpoint(base_url="http://127.0.0.1:9001/v1", model="strong-m")],  # type: ignore[arg-type]
        cache_path=tmp_path / "redact.db",
        max_llm_calls=5,
        max_total_tokens=10_000,
    )
    with TieredModelGateway(
        settings,
        target=tmp_path / "repo",
        transport=httpx.MockTransport(
            lambda _r: httpx.Response(
                200,
                json={
                    "choices": [
                        {
                            "message": {"role": "assistant", "content": json.dumps(plan_json)},
                            "finish_reason": "stop",
                        }
                    ],
                    "usage": {"prompt_tokens": 20, "completion_tokens": 20, "total_tokens": 40},
                },
            )
        ),
        sleep=lambda _: None,
    ) as gw:
        orig_redact_json = gw.redact_json_text

        def _boom(_text: str) -> str:
            raise RedactionError("forced redaction failure")

        gw.redact_json_text = _boom  # type: ignore[method-assign]
        try:
            with pytest.raises(RedactionError, match="forced redaction failure"):
                HypothesisPlanner(gw).plan(
                    store=CaseboardStore(run_id="red", accessible_files=["app/a.py"]),
                    archetype="web_api",
                    entry_surfaces=(),
                    trust_boundaries=(),
                    findings=ch_a,
                    signals=(),
                    repo_fingerprint="r" * 64,
                    rule_bundle_hash="b" * 64,
                )
        finally:
            gw.redact_json_text = orig_redact_json  # type: ignore[method-assign]


def test_planner_cache_key_isolation(tmp_path: Path) -> None:
    from yasasa.pipeline.hypothesis_planner import build_hypothesis_plan_cache_key

    settings = Settings(
        strong=[Endpoint(base_url="http://127.0.0.1:9001/v1", model="strong-m")],  # type: ignore[arg-type]
        cache_path=tmp_path / "keys.db",
    )
    with TieredModelGateway(
        settings,
        target=tmp_path / "repo",
        transport=httpx.MockTransport(lambda _r: httpx.Response(200)),
        sleep=lambda _: None,
    ) as gw:
        k_base, _ = build_hypothesis_plan_cache_key(
            gw,
            repo_fingerprint="r" * 64,
            rule_bundle_hash="b" * 64,
            prompt="hello",
            max_output_tokens=2048,
            include_entrypoints=False,
        )
        k_ep, _ = build_hypothesis_plan_cache_key(
            gw,
            repo_fingerprint="r" * 64,
            rule_bundle_hash="b" * 64,
            prompt="hello",
            max_output_tokens=2048,
            include_entrypoints=True,
        )
        k_rule, _ = build_hypothesis_plan_cache_key(
            gw,
            repo_fingerprint="r" * 64,
            rule_bundle_hash="c" * 64,
            prompt="hello",
            max_output_tokens=2048,
            include_entrypoints=False,
        )
        assert k_base is not None
        assert k_base != k_ep
        assert k_base != k_rule
