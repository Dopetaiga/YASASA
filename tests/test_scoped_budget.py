"""Tests for Quota A/B ScopedBudgetView isolation and config/doctor strict validation."""

from __future__ import annotations

from pathlib import Path

import pytest
from pydantic import ValidationError

from yasasa.config import Settings, load_config, load_doctor_config
from yasasa.eval.config import load_experiment_config
from yasasa.gateway.budget import BudgetTracker, Usage
from yasasa.pipeline.scoped_budget import (
    QuotaAllocation,
    ScopedBudgetExceededError,
    ScopedBudgetView,
)


def test_quota_a_and_b_invariants() -> None:
    qa = QuotaAllocation.compute(total_tokens=100_000, total_calls=50, enable_falsifier=False)
    assert qa.profile == "quota_a"
    assert qa.map_quota.max_tokens == 10_000
    assert qa.hypothesize_quota.max_tokens == 10_000
    assert qa.investigate_total_quota.max_tokens == 80_000
    assert qa.per_hypothesis_quota.max_tokens == 10_000
    assert qa.per_hypothesis_quota.max_tokens * 8 == 80_000
    assert qa.falsifier_quota.max_tokens == 0

    qb = QuotaAllocation.compute(total_tokens=100_000, total_calls=50, enable_falsifier=True)
    assert qb.profile == "quota_b"
    assert qb.map_quota.max_tokens == 10_000
    assert qb.hypothesize_quota.max_tokens == 10_000
    assert qb.investigate_total_quota.max_tokens == 65_000
    assert qb.per_hypothesis_quota.max_tokens == 8_000
    assert qb.per_hypothesis_quota.max_tokens * 8 <= qb.investigate_total_quota.max_tokens
    assert qb.falsifier_quota.max_tokens == 15_000


def test_single_hypothesis_cap_never_trips_global_budget() -> None:
    tracker = BudgetTracker(max_llm_calls=20, max_total_tokens=10_000)
    h1 = ScopedBudgetView(tracker, name="H1", max_tokens=1_000, max_calls=2)
    h2 = ScopedBudgetView(tracker, name="H2", max_tokens=1_000, max_calls=2)

    with h1.activate():
        res = tracker.reserve(400, 200)
        tracker.settle("strong", res, Usage(400, 200, 600, False))
        assert h1.tokens_used == 600
        assert h1.calls_used == 1

        # Next call exceeds H1 token cap -> local exception ONLY
        with pytest.raises(ScopedBudgetExceededError):
            h1.check_reserve(500)

    assert h1.scope_tripped is True
    assert tracker.budget_tripped is False

    # H2 runs cleanly on the same global tracker
    with h2.activate():
        res2 = tracker.reserve(300, 200)
        tracker.settle("strong", res2, Usage(300, 200, 500, False))
        assert h2.tokens_used == 500
        assert h2.calls_used == 1
        assert h2.scope_tripped is False

    assert tracker.budget_tripped is False
    assert tracker.settled_tokens == 1_100


def test_scoped_call_cap_and_global_reserve_guard() -> None:
    tracker = BudgetTracker(max_llm_calls=10, max_total_tokens=10_000)
    h1 = ScopedBudgetView(tracker, name="H1", max_tokens=5_000, max_calls=1)

    with h1.activate():
        r = tracker.reserve(100, 100)
        tracker.settle("strong", r, Usage(100, 100, 200, False))
        with pytest.raises(ScopedBudgetExceededError, match="SCOPED_CALL_CAP_EXCEEDED"):
            h1.check_reserve(50)

    assert tracker.budget_tripped is False
    # Global reserve check accounts for falsifier pool
    inv = ScopedBudgetView(tracker, name="INV", max_tokens=9_000, max_calls=9)
    assert inv.can_start_work(min_tokens=1_000, reserve_global_tokens=9_000) is False
    assert inv.can_start_work(min_tokens=1_000, reserve_global_tokens=1_500) is True


def test_config_and_doctor_strict_validation_for_change10b_keys() -> None:
    s = Settings()
    assert s.audit_profile == "default"
    assert s.map_model_tier == "strong"
    assert s.enable_falsifier is False
    assert s.early_stop_disproved is True

    # Reject deprecated hunt profile
    with pytest.raises(ValidationError):
        load_config(cli={"audit_profile": "hunt"})

    # Accept valid overrides
    agent_s = load_config(
        cli={
            "audit_profile": "agent",
            "map_model_tier": "fast",
            "enable_falsifier": True,
            "early_stop_disproved": False,
        }
    )
    assert agent_s.audit_profile == "agent"
    assert agent_s.map_model_tier == "fast"
    assert agent_s.enable_falsifier is True
    assert agent_s.early_stop_disproved is False

    # doctor / mixed YAML strict env validation
    with pytest.raises(ValueError, match="YASASA_ENABLE_FALSIFIER"):
        load_experiment_config(environ={"YASASA_ENABLE_FALSIFIER": "maybe"})

    with pytest.raises(ValueError, match="YASASA_EARLY_STOP_DISPROVED"):
        load_experiment_config(environ={"YASASA_EARLY_STOP_DISPROVED": "nope"})

    parsed = load_doctor_config(
        environ={
            "YASASA_AUDIT_PROFILE": "agent",
            "YASASA_MAP_MODEL_TIER": "fast",
            "YASASA_ENABLE_FALSIFIER": "true",
            "YASASA_EARLY_STOP_DISPROVED": "0",
        }
    )
    assert parsed.audit_profile == "agent"
    assert parsed.map_model_tier == "fast"
    assert parsed.enable_falsifier is True
    assert parsed.early_stop_disproved is False


def test_cli_rejects_hunt_profile_and_doctor_rejects_bad_env(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from typer.testing import CliRunner

    from yasasa.cli import app

    runner = CliRunner()
    res = runner.invoke(
        app,
        [
            "audit",
            str(tmp_path),
            "--output",
            str(tmp_path.parent / "out"),
            "--audit-profile",
            "hunt",
        ],
    )
    assert res.exit_code == 2
    assert "CONFIG_ERROR" in res.output

    monkeypatch.setenv("YASASA_ENABLE_FALSIFIER", "maybe")
    doc_res = runner.invoke(app, ["doctor"])
    assert doc_res.exit_code == 2
    assert "YASASA_ENABLE_FALSIFIER" in doc_res.output


def test_scoped_budget_unregisters_listeners_and_small_call_invariant() -> None:
    tracker = BudgetTracker(max_llm_calls=50, max_total_tokens=100_000)
    for i in range(10):
        view = ScopedBudgetView(tracker, name=f"S{i}", max_tokens=1_000, max_calls=2)
        with view.activate():
            assert len(tracker._listeners) == 1
        assert len(tracker._listeners) == 0

    # Exception path also unregisters cleanly
    bad_view = ScopedBudgetView(tracker, name="ERR", max_tokens=1_000, max_calls=1)
    with pytest.raises(RuntimeError, match="boom"), bad_view.activate():
        assert len(tracker._listeners) == 1
        raise RuntimeError("boom")
    assert len(tracker._listeners) == 0

    # P2-7: small total_calls invariant holds whenever inv_calls >= max_investigations
    for total_calls in (12, 16, 20, 24, 30, 50):
        for enable_fal in (False, True):
            qa = QuotaAllocation.compute(
                total_tokens=10_000, total_calls=total_calls, enable_falsifier=enable_fal
            )
            if qa.investigate_total_quota.max_calls >= qa.max_investigations:
                assert (
                    qa.per_hypothesis_quota.max_calls * qa.max_investigations
                    <= qa.investigate_total_quota.max_calls
                )
